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


def _sel_rule(sel_body: str):
    return load_rule(
        "title: t\nlogsource: {product: x}\ndetection:\n"
        f"  sel: {{{sel_body}}}\n  condition: sel\n")


def test_null_value_is_an_absence_check_not_the_string_none():
    rule = _sel_rule("TargetFilename: null")
    assert translate(rule, "spl") == 'search NOT TargetFilename="*"'
    assert "isnull(TargetFilename)" in translate(rule, "kql")
    assert "isNull(TargetFilename)" in translate(rule, "dql")
    assert "NOT TargetFilename:*" in translate(rule, "es")
    assert "None" not in translate(rule, "spl")   # the old bug


def test_all_modifier_ands_the_values():
    rule = _sel_rule("CommandLine|contains|all: ['-enc', 'bypass']")
    q = translate(rule, "spl")
    assert 'CommandLine="*-enc*"' in q and 'CommandLine="*bypass*"' in q
    assert " AND " in q and " OR " not in q       # |all -> AND, not the default OR


def test_list_without_all_still_ors():
    rule = _sel_rule("CommandLine|contains: ['-enc', 'bypass']")
    assert " OR " in translate(rule, "spl")


def test_numeric_comparison_modifiers():
    rule = _sel_rule("Count|gte: 5")
    assert translate(rule, "spl") == "search Count>=5"        # unquoted numeric
    assert "Count >= 5" in translate(rule, "kql")
    assert "Count:>=5" in translate(rule, "es")
    assert "Count < 10" in translate(_sel_rule("Count|lt: 10"), "dql")


def test_qradar_aql_backend():
    q = translate(RULE, "aql")
    assert q.startswith("SELECT * FROM events WHERE ")
    assert "Image ILIKE '%\\powershell.exe'" in q            # endswith -> ILIKE '%suffix'
    assert "CommandLine ILIKE '%DownloadString%'" in q       # contains
    assert "User = 'SYSTEM'" in q and "NOT" in q


def test_aql_null_and_numeric_and_regex():
    assert "TargetFilename IS NULL" in translate(_sel_rule("TargetFilename: null"), "aql")
    assert "Count >= 5" in translate(_sel_rule("Count|gte: 5"), "aql")
    assert "Cmd IMATCHES 'foo.*'" in translate(_sel_rule("Cmd|re: 'foo.*'"), "aql")


def test_aql_escapes_single_quotes():
    q = translate(_sel_rule("User: \"O'Brien\""), "aql")
    assert "User = 'O''Brien'" in q                          # SQL-style '' escaping


def test_field_map_renames_fields_across_backends():
    rule = _sel_rule("Image|endswith: '\\powershell.exe'")
    fm = {"Image": "process.executable"}
    assert 'process.executable="*\\powershell.exe"' in translate(rule, "spl", fm)
    assert "process.executable endswith" in translate(rule, "kql", fm)
    assert "Image" not in translate(rule, "spl", fm)          # original name gone


def test_field_map_only_touches_mapped_fields():
    rule = _sel_rule("CommandLine|contains: 'x', Other: 'y'")
    q = translate(rule, "spl", {"CommandLine": "cmd"})
    assert 'cmd="*x*"' in q and 'Other="y"' in q             # unmapped field untouched
