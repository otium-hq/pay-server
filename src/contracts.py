"""
Contract markers PastaLean proves; CPython runs them as no-ops.

Write them as the first statements of a pure function. `poe verify` proves every module that
imports from here.

PastaLean issue #46: it names the result binder after the final `return <name>`, and if the
contracts mention that name the spec silently changes, so a wrong function can "prove". So end
with `return <fresh local>` the contracts never mention, and use literals rather than module
constants in them. `poe verify` refuses a module that breaks this rule.
"""


def Requires(expr: bool) -> bool:
    """Precondition the caller guarantees; assumed in the proof."""
    return True


def Ensures(expr: bool) -> bool:
    """Postcondition every return must meet; may use Result()."""
    return True


def Result() -> int:
    """The function's return value, only meaningful inside Ensures."""
    return 0
