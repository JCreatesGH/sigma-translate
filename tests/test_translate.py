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


def _rule(condition: str):
    return load_rule(
        "title: t\nlogsource: {product: x}\ndetection:\n"
        "  sel_a: {EventID: 1}\n  sel_b: {EventID: 2}\n  filter: {User: SYSTEM}\n"
        f"  condition: {condition}\n")


def test_all_of_is_anded_not_ored():
    q = translate(_rule("all of sel_*"), "spl")
    assert ' AND ' in q and ' OR ' not in q
    assert 'EventID="1"' in q and 'EventID="2"' in q


def test_one_of_them_and_all_of_them():
    q1 = translate(_rule("1 of them"), "spl")
    assert " OR " in q1 and 'User="SYSTEM"' in q1   # `them` = every selection
    qall = translate(_rule("all of them"), "spl")
    assert " AND " in qall


def test_boolean_words_in_values_are_not_uppercased():
    rule = load_rule(
        "title: t\nlogsource: {product: x}\ndetection:\n"
        "  sel: {CommandLine|contains: 'command and control'}\n  condition: sel\n")
    q = translate(rule, "spl")
    assert '*command and control*' in q   # lowercase 'and' preserved inside the value


def test_elasticsearch_backend():
    q = translate(RULE, "es")
    assert 'Image:*\\powershell.exe' in q          # endswith -> *suffix (Lucene)
    assert 'CommandLine:*DownloadString*' in q     # contains
    assert "NOT" in q and 'User:"SYSTEM"' in q
