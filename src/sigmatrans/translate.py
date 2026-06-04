"""Translate a Sigma detection into a target query language."""
from __future__ import annotations
import re
from typing import Any, Callable, Dict, List

# ---- per-backend leaf renderers ----------------------------------------------

def _spl(field: str, op: str, value: str) -> str:
    v = str(value)
    if op == "eq":        return f'{field}="{v}"'
    if op == "contains":  return f'{field}="*{v}*"'
    if op == "startswith":return f'{field}="{v}*"'
    if op == "endswith":  return f'{field}="*{v}"'
    if op == "re":        return f'match({field}, "{v}")'
    return f'{field}="{v}"'

def _kql(field: str, op: str, value: str) -> str:
    v = str(value).replace('"', '\\"')
    if op == "eq":        return f'{field} == "{v}"'
    if op == "contains":  return f'{field} contains "{v}"'
    if op == "startswith":return f'{field} startswith "{v}"'
    if op == "endswith":  return f'{field} endswith "{v}"'
    if op == "re":        return f'{field} matches regex "{v}"'
    return f'{field} == "{v}"'

def _dql(field: str, op: str, value: str) -> str:
    v = str(value).replace('"', '\\"')
    if op == "eq":        return f'{field} == "{v}"'
    if op == "contains":  return f'contains({field}, "{v}")'
    if op == "startswith":return f'startsWith({field}, "{v}")'
    if op == "endswith":  return f'endsWith({field}, "{v}")'
    if op == "re":        return f'matchesPhrase({field}, "{v}")'
    return f'{field} == "{v}"'

BACKENDS: Dict[str, Callable[[str, str, str], str]] = {"spl": _spl, "kql": _kql, "dql": _dql}

_MODIFIERS = {"contains", "startswith", "endswith", "re"}


def _leaf(field_spec: str, value: Any, leaf: Callable) -> str:
    parts = field_spec.split("|")
    field = parts[0]
    op = "eq"
    for mod in parts[1:]:
        if mod in _MODIFIERS:
            op = mod
    if isinstance(value, list):
        inner = " OR ".join(leaf(field, op, v) for v in value)
        return f"({inner})"
    return leaf(field, op, str(value))


def _render_selection(sel: Any, leaf: Callable) -> str:
    """A selection map is ANDed; a list selection is ORed."""
    if isinstance(sel, list):
        return "(" + " OR ".join(_render_selection(s, leaf) for s in sel) + ")"
    if isinstance(sel, dict):
        clauses = [_leaf(k, v, leaf) for k, v in sel.items()]
        return "(" + " AND ".join(clauses) + ")" if len(clauses) > 1 else clauses[0]
    return str(sel)


def _eval_condition(condition: str, selections: Dict[str, Any], leaf: Callable) -> str:
    rendered = {name: _render_selection(sel, leaf) for name, sel in selections.items()}

    def expand_of(m):
        qty, pattern = m.group(1), m.group(2)
        names = [n for n in rendered if re.fullmatch(pattern.replace("*", ".*"), n)]
        joined = " OR ".join(rendered[n] for n in names) if names else "FALSE"
        return f"({joined})"

    expr = condition
    expr = re.sub(r"\b(1|all)\s+of\s+([\w*]+)", expand_of, expr)
    # replace bare selection names with their rendered clause (function repl so
    # backslashes/group-like sequences in values are not interpreted)
    for name in sorted(rendered, key=len, reverse=True):
        expr = re.sub(rf"\b{re.escape(name)}\b", lambda m, r=rendered[name]: r, expr)
    # normalize boolean keywords to uppercase for the target
    expr = re.sub(r"\band\b", "AND", expr)
    expr = re.sub(r"\bor\b", "OR", expr)
    expr = re.sub(r"\bnot\b", "NOT", expr)
    return expr.strip()


def translate(rule, backend: str = "spl") -> str:
    if backend not in BACKENDS:
        raise ValueError(f"unknown backend {backend}; choose {list(BACKENDS)}")
    leaf = BACKENDS[backend]
    where = _eval_condition(rule.condition, rule.selections(), leaf)
    if backend == "spl":
        return f"search {where}"
    if backend == "kql":
        return f"{rule.logsource.get('product','events')}\n| where {where}"
    return f"fetch logs\n| filter {where}"
