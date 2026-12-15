from pathlib import Path
from typing import Any

import pytest

from yaralite.rules import RuleError, parse_rules
from yaralite.scanner import (
    find_string_matches,
    match_rule,
    scan_bytes,
    scan_files,
)


def test_text_ascii_nocase_and_wide_matching() -> None:
    rules = parse_rules(
        """
        rule text_case
        {
            strings:
                $a = "PowerShell" nocase
                $w = "cmd.exe" wide
                $both = "o" ascii wide
            condition:
                all of them
        }
        """
    )
    rule = rules[0]
    data = b"run powershell and c\x00m\x00d\x00.\x00e\x00x\x00e\x00 now"
    result = match_rule(rule, data)
    assert result is not None
    assert result["rule"] == "text_case"
    strings = result["strings"]
    assert strings[0]["id"] == "$a"
    assert strings[0]["offset"] == 4
    assert strings[0]["length"] == 10
    assert strings[0]["preview"] == "powershell"
    wide_hit = next(item for item in strings if item["id"] == "$w")
    assert wide_hit["offset"] == 19
    assert wide_hit["length"] == 14
    assert "c\\x00m\\x00d" in wide_hit["preview"]
    assert any(item["id"] == "$both" for item in strings)


def test_wide_only_and_nocase_wide() -> None:
    rules = parse_rules(
        """
        rule wide_rule
        {
            strings:
                $w = "AbC" wide nocase
            condition:
                $w
        }
        """
    )
    definition = rules[0].strings[0]
    assert find_string_matches(definition, b"abC".decode("ascii").encode("utf-16le")) == [(0, 6)]
    assert find_string_matches(definition, b"abc") == []


def test_hex_wildcards_and_nibble_wildcards() -> None:
    rules = parse_rules(
        """
        rule hex_rule
        {
            strings:
                $mz = { 4D 5A ?? 00 ?A }
            condition:
                $mz
        }
        """
    )
    definition = rules[0].strings[0]
    assert find_string_matches(definition, b"\x4d\x5a\x90\x00\x3a") == [(0, 5)]
    assert find_string_matches(definition, b"\x4d\x5a\x90\x00\x4b") == []
    assert find_string_matches(definition, b"XX\x4d\x5a\x01\x00\x0aYY") == [(2, 5)]
    assert find_string_matches(definition, b"short") == []


def test_regex_flags_and_offsets() -> None:
    rules = parse_rules(
        """
        rule regex_rule
        {
            strings:
                $u = /https?:\\/\\/[a-z.]+/i
                $multi = /line1.*line2/s
            condition:
                $u and $multi
        }
        """
    )
    definition_a, definition_b = rules[0].strings
    assert definition_a.regex is not None
    text = b"URL: HTTPS://Bad.Example/x\nline1\nline2"
    hits = find_string_matches(definition_a, text)
    assert hits == [(5, 19)]
    multiline = find_string_matches(definition_b, text)
    assert multiline == [(27, 11)]
    result = match_rule(rules[0], text)
    assert result is not None
    assert result["strings"][0]["id"] == "$u"
    assert result["strings"][0]["offset"] == 5


def test_condition_gating_and_unmatched_strings_omitted() -> None:
    rules = parse_rules(
        """
        rule gate
        {
            meta:
                severity = "high"
            strings:
                $a = "alpha"
                $b = "beta"
            condition:
                2 of them
        }
        """
    )
    assert match_rule(rules[0], b"alpha only") is None
    result = match_rule(rules[0], b"alpha and beta")
    assert result is not None
    assert result["meta"] == {"severity": "high"}
    assert [item["id"] for item in result["strings"]] == ["$a", "$b"]


def test_scan_bytes_and_empty_pattern_behavior() -> None:
    rules = parse_rules(
        """
        rule one
        {
            strings:
                $a = "one"
            condition:
                $a
        }
        rule two
        {
            strings:
                $b = "two"
            condition:
                $b
        }
        """
    )
    results = scan_bytes(rules, b"one two")
    assert [item["rule"] for item in results] == ["one", "two"]
    empty = parse_rules(
        """
        rule empty
        {
            strings:
                $a = ""
            condition:
                $a
        }
        """
    )
    assert scan_bytes(empty, b"anything") == []


def test_scan_files_recursive_missing_and_unreadable(tmp_path: Path) -> None:
    rules = parse_rules('rule hit\n{\nstrings:\n    $a = "evil"\ncondition:\n    $a\n}')
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_bytes(b"clean")
    (tmp_path / "sub" / "b.bin").write_bytes(b"\x00evil\x01")
    result = scan_files(rules, [str(tmp_path)])
    assert result["scanned_files"] == 2
    assert result["rules_loaded"] == 1
    assert result["errors"] == []
    assert len(result["matches"]) == 1
    match = result["matches"][0]
    assert match["file"].endswith("b.bin")
    assert match["rule"] == "hit"
    assert match["strings"][0]["offset"] == 1
    assert match["strings"][0]["preview"] == "evil"

    missing = scan_files(rules, [str(tmp_path / "nope")])
    assert missing["errors"] == [{"path": str(tmp_path / "nope"), "error": "path does not exist"}]
    assert missing["scanned_files"] == 0


def test_scan_files_unreadable(tmp_path: Path) -> None:
    directory = tmp_path / "dir"
    directory.mkdir()
    target = directory / "file.bin"
    target.write_bytes(b"evil")
    target.chmod(0)
    if target.stat().st_mode & 0o444:
        pytest.skip("running with permissions that ignore mode bits")
    rules = parse_rules('rule hit\n{\nstrings:\n    $a = "evil"\ncondition:\n    $a\n}')
    result = scan_files(rules, [str(directory)])
    assert result["scanned_files"] == 0
    assert result["errors"][0]["path"].endswith("file.bin")


def test_preview_escapes_binary_and_control_bytes() -> None:
    rules: Any = parse_rules(
        """
        rule binary
        {
            strings:
                $a = { 00 01 22 5C 41 }
            condition:
                $a
        }
        """
    )
    result = match_rule(rules[0], b'\x00\x01"\\A')
    assert result is not None
    assert result["strings"][0]["preview"] == "\\x00\\x01\\x22\\x5cA"


def test_parse_rule_condition_inline() -> None:
    rules = parse_rules('rule x\n{\nstrings:\n    $a = "a"\ncondition: $a\n}\n')
    assert match_rule(rules[0], b"a") is not None
    with pytest.raises(RuleError, match="missing condition"):
        parse_rules('rule x\n{\nstrings:\n    $a = "a"\ncondition:\n}')
