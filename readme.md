# [fastapi] ⚡

![](https://img.shields.io/gitlab/pipeline-status/engineering-with-ai/python-fastapi?branch=main&logo=gitlab)
![](https://gitlab.com/engineering-with-ai/python-fastapi/badges/main/coverage.svg)
![](https://img.shields.io/badge/3.13.2-gray?logo=python)
![](https://img.shields.io/badge/ty_checked-gray?logo=astral)
![](https://img.shields.io/badge/0.10.9-gray?logo=uv)
![](https://img.shields.io/badge/0.116.1-gray?logo=fastapi)
## Formal verification

Pure logic can be proved, not just tested, with [PastaLean](https://github.com/siddhartha-gadgil/PastaLean)
(Python to Lean 4). It's pinned in `tools/pastalean/Dockerfile`.

1. Write a pure function with plain types (int, bool, `int | None`, lists), no I/O and no pydantic.
2. Import the markers: `from src.contracts import Ensures, Requires, Result`. Put the `Requires` and `Ensures` calls first in the body.
3. End with `return <fresh local>` that the contracts never mention, and write literals rather than module constants in them. This works around PastaLean issue #46, where a captured name silently proves the wrong spec, and `poe verify` refuses modules that break the rule.
4. Add a broken twin to `tools/pastalean/controls/`: `poe verify` fails if it gets proved. A spec that a broken function passes is too weak.

```sh
uv run poe verify   # needs Docker; the first run builds the ~15 GB image, each module then takes ~20 s to minutes
```

A module counts as proved only when Lean's `#print axioms` shows no `sorryAx`. `pastalean translate` exits 0 even for false specs.
CI runs `verify` on main only, after `checks`. Verified here: `src/authorisation/tap_policy.py`, the limits and currency rules a tap must pass to be approved.
