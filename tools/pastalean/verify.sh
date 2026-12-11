#!/usr/bin/env bash
# Proves every src module that imports src.contracts with PastaLean, in its pinned image, and checks
# that every deliberately broken control in tools/pastalean/controls is rejected.
# A module is proved only when it translates with no pyUnsupported placeholder, has a theorem, its
# result binder isn't named after anything its contracts mention, and Lean's `#print axioms` shows no
# sorryAx. An exit code of 0 alone proves nothing.
set -euo pipefail

IMAGE="pastalean:$(sed -n 's/^ARG PASTALEAN_COMMIT=//p' tools/pastalean/Dockerfile)"
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -t "$IMAGE" tools/pastalean

prove() {
  docker run --rm -v "$PWD/$1:/module.py:ro" -w /app "$IMAGE" bash -euo pipefail -c '
    mkdir /work
    # PastaLean only recognises its contracts under the top-level module name `contracts`
    sed "s/^from src.contracts import/from contracts import/" /module.py > /work/module.py
    (cd /work && pastalean translate module.py --prove-asserts --strict -o /work/module.lean)
    if grep -q pyUnsupported /work/module.lean; then echo "unsupported Python in the translation"; exit 1; fi
    theorems=$(sed -n "s/^theorem \([A-Za-z0-9_]*\).*/\1/p" /work/module.lean)
    [ -n "$theorems" ] || { echo "no spec to prove: add an Ensures"; exit 1; }
    # Reason: PastaLean names the result binder after the final `return <name>`; when the contracts
    # mention that name, it captures it and the spec silently changes (PastaLean issue #46)
    for binder in $(grep -o "⇓[A-Za-z_0-9]*" /work/module.lean | tr -d "⇓" | sort -u); do
      if grep -E "^\s*(Requires|Ensures)\(" /work/module.py | grep -qw "$binder"; then
        echo "result binder \`$binder\` is named in a contract: return a fresh local instead"; exit 1
      fi
    done
    for t in $theorems; do echo "#print axioms PastaLean.User.Root.$t" >> /work/module.lean; done
    lake env lean /work/module.lean | tee /work/axioms.txt | grep "depends on axioms\|does not depend"
    if grep -q sorryAx /work/axioms.txt; then echo "unproved: a theorem depends on sorryAx"; exit 1; fi
  '
}

mapfile -t modules < <(grep -rl --include='*.py' '^from src.contracts import' src || true)
for module in "${modules[@]}"; do
  echo "proving $module"
  prove "$module"
done

for control in tools/pastalean/controls/*.py; do
  [ -e "$control" ] || continue
  echo "rejecting $control"
  if prove "$control"; then echo "FAIL: broken control $control was proved, verification is unsound"; exit 1; fi
done
echo "verify ok"
