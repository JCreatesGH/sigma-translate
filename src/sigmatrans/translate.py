"""Translate a Sigma detection into a target query language."""
from __future__ import annotations
import re
from typing import Any, Callable, Dict, List

# ---- per-backend leaf renderers ----------------------------------------------

# Numeric comparison ops emit an *unquoted* value; everything else is quoted.
_COMPARE = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}

def _spl(field: str, op: str, value: str) -> str:
    v = str(value).replace('"', '\\"')
    if op == "null":      return f'NOT {field}="*"'
    if op in _COMPARE:    return f'{field}{_COMPARE[op]}{v}'
    if op == "eq":        return f'{field}="{v}"'
    if op == "contains":  return f'{field}="*{v}*"'
    if op == "startswith":return f'{field}="{v}*"'
    if op == "endswith":  return f'{field}="*{v}"'
    if op == "re":        return f'match({field}, "{v}")'
    return f'{field}="{v}"'

def _kql(field: str, op: str, value: str) -> str:
    v = str(value).replace('"', '\\"')
    if op == "null":      return f'isnull({field})'
    if op in _COMPARE:    return f'{field} {_COMPARE[op]} {v}'
    if op == "eq":        return f'{field} == "{v}"'
    if op == "contains":  return f'{field} contains "{v}"'
    if op == "startswith":return f'{field} startswith "{v}"'
    if op == "endswith":  return f'{field} endswith "{v}"'
    if op == "re":        return f'{field} matches regex "{v}"'
    return f'{field} == "{v}"'

def _dql(field: str, op: str, value: str) -> str:
    v = str(value).replace('"', '\\"')
    if op == "null":      return f'isNull({field})'
    if op in _COMPARE:    return f'{field} {_COMPARE[op]} {v}'
    if op == "eq":        return f'{field} == "{v}"'
    if op == "contains":  return f'contains({field}, "{v}")'
    if op == "startswith":return f'startsWith({field}, "{v}")'
    if op == "endswith":  return f'endsWith({field}, "{v}")'
    if op == "re":        return f'matchesPhrase({field}, "{v}")'
    return f'{field} == "{v}"'

def _es(field: str, op: str, value: str) -> str:
    """Elasticsearch / Lucene query string syntax (Kibana, ELK SIEM)."""
    v = str(value)
    if op == "null":      return f'NOT {field}:*'
    if op in _COMPARE:    return f'{field}:{_COMPARE[op]}{v}'
    if op == "eq":        return f'{field}:"{v}"'
    if op == "contains":  return f'{field}:*{v}*'
    if op == "startswith":return f'{field}:{v}*'
    if op == "endswith":  return f'{field}:*{v}'
    if op == "re":        return f'{field}:/{v}/'
    return f'{field}:"{v}"'

def _aql(field: str, op: str, value: str) -> str:
    """IBM QRadar AQL — SQL-like, single-quoted strings, ILIKE for wildcards."""
    v = str(value).replace("'", "''")        # SQL-style single-quote escaping
    if op == "null":      return f'{field} IS NULL'
    if op in _COMPARE:    return f'{field} {_COMPARE[op]} {v}'
    if op == "eq":        return f"{field} = '{v}'"
    if op == "contains":  return f"{field} ILIKE '%{v}%'"
    if op == "startswith":return f"{field} ILIKE '{v}%'"
    if op == "endswith":  return f"{field} ILIKE '%{v}'"
    if op == "re":        return f"{field} IMATCHES '{v}'"
    return f"{field} = '{v}'"

BACKENDS: Dict[str, Callable[[str, str, str], str]] = {
    "spl": _spl, "kql": _kql, "dql": _dql, "es": _es, "aql": _aql,
}

# Field modifiers that change the comparison operator (Sigma `field|mod: value`).
_MODIFIERS = {"contains", "startswith", "endswith", "re", *_COMPARE}


def _leaf(field_spec: str, value: Any, leaf: Callable) -> str:
    parts = field_spec.split("|")
    field = parts[0]
    mods = parts[1:]
    op = "eq"
    for mod in mods:
        if mod in _MODIFIERS:
            op = mod
    if value is None:                       # `field: null` -> field-absent check
        return leaf(field, "null", "")
    if isinstance(value, list):
        # the `|all` modifier ANDs the values (e.g. CommandLine contains a *and* b)
        joiner = " AND " if "all" in mods else " OR "
        inner = joiner.join(leaf(field, op, str(v)) for v in value)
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

    # Rendered clauses are stashed behind collision-proof placeholders and only spliced
    # back in at the very end, so (a) a selection name never matches inside another
    # selection's rendered text and (b) the and/or/not keyword-casing pass below can't
    # corrupt a field *value* that happens to contain the word "and"/"or"/"not".
    placeholders: Dict[str, str] = {}

    def stash(text: str) -> str:
        token = f"\x00{len(placeholders)}\x00"
        placeholders[token] = text
        return token

    def expand_of(m: "re.Match") -> str:
        qty, pattern = m.group(1), m.group(2)
        if pattern == "them":
            names = list(rendered)
        else:
            regex = re.escape(pattern).replace(r"\*", ".*")
            names = [n for n in rendered if re.fullmatch(regex, n)]
        if not names:
            return stash("FALSE")
        joiner = " AND " if qty == "all" else " OR "
        return stash("(" + joiner.join(rendered[n] for n in names) + ")")

    # No trailing \b: a wildcard pattern can end in '*', which is not a word char.
    expr = re.sub(r"\b(1|all)\s+of\s+(them|[\w*]+)", expand_of, condition)

    # Replace remaining bare selection references (longest name first to avoid prefixes).
    for name in sorted(rendered, key=len, reverse=True):
        expr = re.sub(rf"\b{re.escape(name)}\b", lambda _m, t=stash(rendered[name]): t, expr)

    expr = re.sub(r"\band\b", "AND", expr)
    expr = re.sub(r"\bor\b", "OR", expr)
    expr = re.sub(r"\bnot\b", "NOT", expr)

    for token, text in placeholders.items():
        expr = expr.replace(token, text)
    return expr.strip()


def _apply_field_map(selections: Dict[str, Any], field_map: Dict[str, str]) -> Dict[str, Any]:
    """Rename Sigma fields to the target schema (the part before any `|modifier`)."""
    def remap_key(k: str) -> str:
        field, sep, mods = k.partition("|")
        return field_map.get(field, field) + (sep + mods if sep else "")

    def walk(sel: Any) -> Any:
        if isinstance(sel, list):
            return [walk(s) for s in sel]
        if isinstance(sel, dict):
            return {remap_key(k): walk(v) for k, v in sel.items()}
        return sel

    return {name: walk(sel) for name, sel in selections.items()}


def translate(rule, backend: str = "spl", field_map: Dict[str, str] = None) -> str:
    """Compile a rule's detection into `backend`. `field_map` renames Sigma fields to
    the target schema, e.g. `{"Image": "process.executable"}`."""
    if backend not in BACKENDS:
        raise ValueError(f"unknown backend {backend}; choose {list(BACKENDS)}")
    leaf = BACKENDS[backend]
    selections = rule.selections()
    if field_map:
        selections = _apply_field_map(selections, field_map)
    where = _eval_condition(rule.condition, selections, leaf)
    if backend == "spl":
        return f"search {where}"
    if backend == "kql":
        return f"{rule.logsource.get('product','events')}\n| where {where}"
    if backend == "es":
        return where
    if backend == "aql":
        return f"SELECT * FROM events WHERE {where}"
    return f"fetch logs\n| filter {where}"
