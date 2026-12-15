"""String matching, condition evaluation, and file scanning."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from yaralite.rules import Rule, StringDef, evaluate


def _preview(chunk: bytes) -> str:
    pieces: list[str] = []
    for byte in chunk[:64]:
        if 32 <= byte < 127 and byte not in (34, 92):
            pieces.append(chr(byte))
        else:
            pieces.append(f"\\x{byte:02x}")
    return "".join(pieces)


def _find_all(haystack: bytes, needle: bytes) -> list[int]:
    if not needle:
        return []
    positions: list[int] = []
    start = 0
    while True:
        found = haystack.find(needle, start)
        if found < 0:
            break
        positions.append(found)
        start = found + max(len(needle), 1)
    return positions


def _match_text(definition: StringDef, data: bytes) -> list[tuple[int, int]]:
    assert definition.text is not None
    variants: list[bytes] = []
    if definition.ascii:
        variants.append(definition.text.encode("utf-8"))
    if definition.wide:
        variants.append(definition.text.encode("utf-16le"))
    haystack = data.lower() if definition.nocase else data
    matches: list[tuple[int, int]] = []
    for pattern in variants:
        needle = pattern.lower() if definition.nocase else pattern
        for offset in _find_all(haystack, needle):
            matches.append((offset, len(pattern)))
    return sorted(set(matches))


def _match_hex(definition: StringDef, data: bytes) -> list[tuple[int, int]]:
    pattern = definition.hex_pattern
    length = len(pattern)
    if length == 0 or len(data) < length:
        return []
    matches: list[tuple[int, int]] = []
    for offset in range(len(data) - length + 1):
        for index, (value, mask) in enumerate(pattern):
            if (data[offset + index] & mask) != value:
                break
        else:
            matches.append((offset, length))
    return matches


def _match_regex(definition: StringDef, data: bytes) -> list[tuple[int, int]]:
    assert definition.regex is not None
    text = data.decode("latin-1")
    matches: list[tuple[int, int]] = []
    for match in definition.regex.finditer(text):
        matches.append((match.start(), match.end() - match.start()))
    return matches


def find_string_matches(definition: StringDef, data: bytes) -> list[tuple[int, int]]:
    """Return (offset, length) matches for one string definition."""

    if definition.kind == "text":
        return _match_text(definition, data)
    if definition.kind == "hex":
        return _match_hex(definition, data)
    return _match_regex(definition, data)


def match_rule(rule: Rule, data: bytes) -> dict[str, Any] | None:
    """Evaluate one rule against bytes; return a match report or None."""

    matched_ids: set[str] = set()
    matches: list[dict[str, Any]] = []
    for definition in rule.strings:
        positions = find_string_matches(definition, data)
        if not positions:
            continue
        matched_ids.add(definition.identifier)
        for offset, length in positions:
            matches.append(
                {
                    "id": definition.identifier,
                    "offset": offset,
                    "length": length,
                    "preview": _preview(data[offset : offset + length]),
                }
            )
    if not evaluate(rule.condition, matched_ids):
        return None
    matches.sort(key=lambda item: (item["offset"], item["id"], item["length"]))
    return {
        "rule": rule.name,
        "tags": list(rule.tags),
        "meta": dict(rule.meta),
        "strings": matches,
    }


def scan_bytes(rules: list[Rule], data: bytes) -> list[dict[str, Any]]:
    """Return all matching rules for one byte buffer."""

    results: list[dict[str, Any]] = []
    for rule in rules:
        result = match_rule(rule, data)
        if result is not None:
            results.append(result)
    return results


def _collect_files(targets: list[str]) -> tuple[list[Path], list[dict[str, str]]]:
    files: list[Path] = []
    errors: list[dict[str, str]] = []
    for raw_target in targets:
        path = Path(raw_target)
        if not path.exists():
            errors.append({"path": raw_target, "error": "path does not exist"})
            continue
        if path.is_dir():
            try:
                files.extend(sorted(item for item in path.rglob("*") if item.is_file()))
            except OSError as exc:
                errors.append({"path": raw_target, "error": str(exc)})
            continue
        files.append(path)
    return files, errors


def scan_files(rules: list[Rule], targets: list[str]) -> dict[str, Any]:
    """Scan files and directories recursively and return a JSON-ready result."""

    files, errors = _collect_files(targets)
    matches: list[dict[str, Any]] = []
    scanned = 0
    for file_path in files:
        try:
            data = file_path.read_bytes()
        except OSError as exc:
            errors.append({"path": str(file_path), "error": str(exc)})
            continue
        scanned += 1
        for match in scan_bytes(rules, data):
            matches.append({"file": str(file_path), **match})
    return {
        "rules_loaded": len(rules),
        "scanned_files": scanned,
        "matches": matches,
        "errors": errors,
    }
