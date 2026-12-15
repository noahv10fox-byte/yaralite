import json
from pathlib import Path
from typing import Any

from yaralite import __version__
from yaralite.cli import main

RULES = """
rule suspicious_powershell : powershell
{
    meta:
        author = "Noah"
        severity = "high"
    strings:
        $ps = "powershell" nocase
        $enc = "-enc" nocase
        $iex = "Invoke-Expression" nocase
    condition:
        $ps and ($enc or $iex)
}
"""


def test_cli_scan_json(tmp_path: Path, capsys: Any) -> None:
    rules = tmp_path / "rules.yar"
    rules.write_text(RULES, encoding="utf-8")
    target = tmp_path / "sample.txt"
    target.write_text("powershell.exe -EncodedCommand AAA", encoding="utf-8")
    assert main(["scan", str(rules), str(target)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"] == "yaralite"
    assert payload["version"] == "0.1.0"
    assert payload["rules_loaded"] == 1
    assert payload["scanned_files"] == 1
    assert payload["errors"] == []
    match = payload["matches"][0]
    assert match["file"] == str(target)
    assert match["rule"] == "suspicious_powershell"
    assert match["tags"] == ["powershell"]
    assert match["meta"] == {"author": "Noah", "severity": "high"}
    assert [item["id"] for item in match["strings"]] == ["$ps", "$enc"]


def test_cli_scan_directory_and_no_matches(tmp_path: Path, capsys: Any) -> None:
    rules = tmp_path / "rules.yar"
    rules.write_text(RULES, encoding="utf-8")
    directory = tmp_path / "files"
    directory.mkdir()
    (directory / "a.txt").write_text("clean", encoding="utf-8")
    (directory / "b.txt").write_text("Invoke-Expression only", encoding="utf-8")
    assert main(["scan", str(rules), str(directory)]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scanned_files"] == 2
    assert payload["matches"] == []


def test_cli_missing_target_and_bad_rule_file(tmp_path: Path, capsys: Any) -> None:
    rules = tmp_path / "rules.yar"
    rules.write_text(RULES, encoding="utf-8")
    missing = tmp_path / "missing.txt"
    assert main(["scan", str(rules), str(missing)]) == 2
    captured = capsys.readouterr()
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["scanned_files"] == 0
    assert payload["errors"] == [{"path": str(missing), "error": "path does not exist"}]

    bad = tmp_path / "bad.yar"
    bad.write_text("not a rule", encoding="utf-8")
    assert main(["scan", str(bad), str(missing)]) == 2
    assert "expected a rule header" in capsys.readouterr().err

    assert main(["scan", str(tmp_path / "absent.yar"), str(missing)]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_version_and_missing_command(capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.1.0"
    assert "0.1.0" in capsys.readouterr().out

    try:
        main([])
    except SystemExit as exc:
        assert exc.code == 2
