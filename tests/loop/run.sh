#!/usr/bin/env bash
# No-hardware loop: pay-server and emvpt (pcscd + vsmartcard-vpcd) in containers, pay-client's otium-hmac virtual card as
# the card. The card sets itself up through POST /cards and replenishes its single-use keys like the phone does.
# Passes when a tap is approved online, a replay of its authorisation request is declined, and after the owner revokes
# the card its next tap is declined as revoked (ARC 62).
# Run: tests/loop/run.sh   (PAY_CLIENT_DIR defaults to the checkout next to pay-server)
set -euo pipefail

LOOP_DIR=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$LOOP_DIR/../../.." && pwd)
PAY_CLIENT_DIR=${PAY_CLIENT_DIR:-$ROOT/pay-client}
# Reason: a pinned commit, since upstream tags no releases
EMVPT=https://github.com/mrautio/emvpt.git#5e79d724a12b7acc463ceb965295f220b3e53bd0
PAY_SERVER_URL=http://127.0.0.1:18000
# Reason: test tokens, the same ones compose.yml gives the loop's pay-server
OWNER_TOKEN=loop-owner-token
REGISTER_TOKEN=loop-register-token
DECLINED='{"arc":"3035","issuer_authentication_data":null}'
REVOKED_ARC='arc: "3632"'

work=$(mktemp -d)
compose() { docker compose -f "$LOOP_DIR/compose.yml" "$@"; }
cleanup() {
    # Reason: the launcher runs in its own process group, killing the group takes gradle's forked JVM down too
    if [ -n "${launcher:-}" ]; then kill -- "-$launcher" 2>/dev/null || true; fi
    compose down -t 1 >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
fail() {
    echo "FAIL: $*" >&2
    exit 1
}
tap() { timeout 60 docker compose -f "$LOOP_DIR/compose.yml" exec -T terminal tap || true; }

docker buildx build -q --load --build-context emvpt="$EMVPT" -t pay-loop-terminal "$LOOP_DIR" >/dev/null
# Reason: down first so a leftover pay-server never carries cards over, the loop always starts from card #1
compose down -t 1 >/dev/null 2>&1 || true
compose up -d --build --wait

setsid env PAY_OWNER_TOKEN="$OWNER_TOKEN" bash -c \
    'cd "$1" && exec ./gradlew -q :app:virtualCard --args="otium-hmac $2"' _ "$PAY_CLIENT_DIR" "$PAY_SERVER_URL" \
    >"$work/launcher.log" 2>&1 &
launcher=$!
# Reason: the first gradle run compiles for a while, so wait for the launcher's own signal instead of a fixed sleep
for _ in $(seq 240); do
    grep -q "card connected" "$work/launcher.log" && break
    kill -0 "$launcher" 2>/dev/null || fail "virtual card exited: $(cat "$work/launcher.log")"
    sleep 0.5
done
grep -q "card connected" "$work/launcher.log" || fail "virtual card never connected: $(cat "$work/launcher.log")"
pan=$(sed -n 's/^card \([0-9]\{16\}\)$/\1/p' "$work/launcher.log" | head -1)
[ -n "$pan" ] || fail "the virtual card printed no PAN: $(cat "$work/launcher.log")"
echo "card: $pan"

first=$(tap)
echo "$first"
grep -q "Purchase approved by the online authorisation" <<<"$first" || fail "tap was not approved"

request=$(sed -n 's/.*Online authorisation request: //p' <<<"$first")
[ -n "$request" ] || fail "no authorisation request in the tap's log"
replay=$(curl -fsS -X POST -H "Authorization: Bearer $REGISTER_TOKEN" -H "Content-Type: application/json" \
    -d "$request" "$PAY_SERVER_URL/authorisations")
echo "replay: $replay"
[ "$replay" = "$DECLINED" ] || fail "replayed tap was not declined"

curl -fsS -X POST -H "Authorization: Bearer $OWNER_TOKEN" "$PAY_SERVER_URL/cards/$pan/revoke"
second=$(tap)
echo "$second"
grep -q "$REVOKED_ARC" <<<"$second" || fail "tap after revocation was not declined as revoked"

echo "PASS: tap approved online, replay declined, revoked card declined"
