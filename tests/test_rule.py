from pathlib import Path
from sigmatrans import load_rule

FIX = Path(__file__).parent / "fixtures" / "rule.yml"


def test_load_rule_fields():
    r = load_rule(FIX.read_text())
    assert r.title.startswith("Suspicious")
    assert r.logsource["product"] == "windows"
    assert r.condition == "selection and not filter"
    assert set(r.selections()) == {"selection", "filter"}
