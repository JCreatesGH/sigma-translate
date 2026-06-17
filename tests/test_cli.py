from pathlib import Path
import pytest
from sigmatrans.cli import main

FIX = str(Path(__file__).parent / "fixtures" / "rule.yml")


def test_cli_default_spl(capsys):
    code = main([FIX])
    assert code == 0
    out = capsys.readouterr().out
    assert out.startswith("search ")
    assert 'Image="*\\powershell.exe"' in out


def test_cli_backend_choice(capsys):
    assert main([FIX, "--backend", "es"]) == 0
    out = capsys.readouterr().out
    assert 'Image:*\\powershell.exe' in out


def test_cli_all_emits_every_backend(capsys):
    assert main([FIX, "--all"]) == 0
    out = capsys.readouterr().out
    for name in ("spl", "kql", "dql", "es"):
        assert f"# {name}" in out


def test_cli_missing_file_errors(capsys):
    assert main(["/nope/does-not-exist.yml"]) == 1
    assert "cannot read" in capsys.readouterr().err


def test_cli_rejects_unknown_backend():
    with pytest.raises(SystemExit):   # argparse choices -> SystemExit(2)
        main([FIX, "--backend", "bogus"])
