# sigma-translate

[![CI](https://github.com/JCreatesGH/sigma-translate/actions/workflows/ci.yml/badge.svg)](https://github.com/JCreatesGH/sigma-translate/actions)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Write a detection once in [Sigma](https://github.com/SigmaHQ/sigma), run it on every platform. `sigma-translate` compiles a Sigma rule's detection logic into **Splunk SPL**, **Microsoft KQL** (Sentinel/Defender), **Dynatrace DQL**, **Elasticsearch / Lucene** (Kibana, ELK SIEM), and **IBM QRadar AQL**.

![screenshot](assets/screenshot.png)

## Install

```bash
pip install sigmatrans
```

## CLI

Installing the package adds a `sigmatrans` command:

```bash
$ sigmatrans rule.yml --backend kql      # one backend
$ sigmatrans rule.yml --all              # every backend, labeled
$ cat rule.yml | sigmatrans -            # read from stdin
```

## Library

```python
from sigmatrans import load_rule, translate

rule = load_rule(open("rule.yml").read())
print(translate(rule, "spl"))   # Splunk
print(translate(rule, "kql"))   # Microsoft Sentinel / Defender
print(translate(rule, "dql"))   # Dynatrace
print(translate(rule, "es"))    # Elasticsearch / Lucene
print(translate(rule, "aql"))   # IBM QRadar
```

## Supported Sigma semantics

- **Field modifiers** — `contains`, `startswith`, `endswith`, `re`, mapped to each backend's idiom (`field="*x*"` in SPL, `field contains "x"` in KQL, `contains(field,"x")` in DQL, `field:*x*` in Lucene, `field ILIKE '%x%'` in AQL).
- **Numeric comparisons** — `field|lt`, `|lte`, `|gt`, `|gte` emit an unquoted comparison (`Count>=3`, `Count >= 3`, `Count:>=3`).
- **Null matches** — `field: null` compiles to a field-absent check per backend (`NOT field="*"`, `isnull(field)`, `isNull(field)`, `NOT field:*`) — not the literal string `"None"`.
- **Value lists** → OR by default; the **`|all`** modifier ANDs them (`CommandLine|contains|all: [a, b]` → contains a *and* b). **Map selections** → AND; **list selections** → OR.
- **Conditions** — `and` / `or` / `not`, named selection references, and the quantifiers `1 of …` (OR) and `all of …` (AND), including the `1 of them` / `all of them` and `1 of sel_*` wildcard forms.

```yaml
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: ['DownloadString', 'Invoke-WebRequest']
  filter:
    User: 'SYSTEM'
  condition: selection and not filter
```

→ `search (Image="*\powershell.exe" AND (CommandLine="*DownloadString*" OR …)) AND NOT User="SYSTEM"`

Selection clauses are spliced in only after boolean keywords are normalized, so a field
value that contains the word `and`/`or`/`not` is never mistaken for an operator.

## Field mapping

Sigma field names rarely match your platform's schema. Map them once and every backend
picks it up — in the library via `field_map`, or on the CLI with repeatable `--map`:

```python
translate(rule, "kql", field_map={"Image": "process.executable", "CommandLine": "process.command_line"})
```

```bash
$ sigmatrans rule.yml -b kql -m Image=process.executable -m CommandLine=process.command_line
```

## Development

```bash
pip install -e .[dev] && python -m pytest -q   # 27 tests
```

## License

MIT
