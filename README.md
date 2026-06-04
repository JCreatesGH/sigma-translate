# sigma-translate

[![CI](https://github.com/JCreatesGH/sigma-translate/actions/workflows/ci.yml/badge.svg)](https://github.com/JCreatesGH/sigma-translate/actions)
[![Python](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Write a detection once in [Sigma](https://github.com/SigmaHQ/sigma), run it on every platform. `sigma-translate` compiles a Sigma rule's detection logic into **Splunk SPL**, **Microsoft KQL** (Sentinel/Defender), and **Dynatrace DQL**.

![screenshot](assets/screenshot.png)

## Install

```bash
pip install sigmatrans
```

## Use it

```python
from sigmatrans import load_rule, translate

rule = load_rule(open("rule.yml").read())
print(translate(rule, "spl"))   # Splunk
print(translate(rule, "kql"))   # Microsoft Sentinel / Defender
print(translate(rule, "dql"))   # Dynatrace
```

## Supported Sigma semantics

- **Field modifiers** — `contains`, `startswith`, `endswith`, `re`, mapped to each backend's idiom (`field="*x*"` in SPL, `field contains "x"` in KQL, `contains(field,"x")` in DQL).
- **Value lists** → OR; **map selections** → AND; **list selections** → OR.
- **Conditions** — `and` / `or` / `not`, named selection references, and the `1 of sel_*` / `all of sel_*` quantifiers.

```yaml
detection:
  selection:
    Image|endswith: '\powershell.exe'
    CommandLine|contains: ['DownloadString', 'Invoke-WebRequest']
  filter:
    User: 'SYSTEM'
  condition: selection and not filter
```

→ `search (Image="*\powershell.exe" AND (CommandLine="*DownloadString*" OR …)) AND NOT (User="SYSTEM")`

## Development

```bash
python -m pytest -q   # 6 tests
```

## License

MIT
