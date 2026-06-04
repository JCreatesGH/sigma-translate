from pathlib import Path
from sigmatrans import load_rule, translate

FIX = Path(__file__).parent / "fixtures" / "rule.yml"
RULE = load_rule(FIX.read_text())


def test_spl_output():
    q = translate(RULE, "spl")
    assert q.startswith("search ")
    assert 'Image="*\\powershell.exe"' in q              # endswith -> *suffix
    assert 'CommandLine="*DownloadString*"' in q          # contains -> *x*
    assert " OR " in q                                    # CommandLine list
    assert "NOT" in q and 'User="SYSTEM"' in q


def test_kql_output():
    q = translate(RULE, "kql")
    assert "| where" in q
    assert 'Image endswith "\\powershell.exe"' in q
    assert 'CommandLine contains "Invoke-WebRequest"' in q


def test_dql_output():
    q = translate(RULE, "dql")
    assert q.startswith("fetch logs")
    assert 'endsWith(Image, "\\powershell.exe")' in q
    assert 'contains(CommandLine, "DownloadString")' in q


def test_one_of_expansion():
    rule = load_rule(
        "title: t\nlogsource: {product: x}\ndetection:\n"
        "  sel_a: {EventID: 1}\n  sel_b: {EventID: 2}\n  condition: 1 of sel_*\n")
    q = translate(rule, "spl")
    assert 'EventID="1"' in q and 'EventID="2"' in q and " OR " in q


def test_unknown_backend_raises():
    import pytest
    with pytest.raises(ValueError):
        translate(RULE, "nope")
