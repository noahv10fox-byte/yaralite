"""Parser and evaluator for a practical subset of YARA rules."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


class RuleError(ValueError):
    """Raised when a rule file cannot be parsed or compiled."""


@dataclass(frozen=True)
class StringDef:
    identifier: str
    kind: str
    text: str | None = None
    ascii: bool = True
    wide: bool = False
    nocase: bool = False
    hex_pattern: tuple[tuple[int, int], ...] = ()
    regex: re.Pattern[str] | None = None


@dataclass(frozen=True)
class BoolLit:
    value: bool


@dataclass(frozen=True)
class StringRef:
    identifier: str


@dataclass(frozen=True)
class NotOp:
    child: Node


@dataclass(frozen=True)
class AndOp:
    children: tuple[Node, ...]


@dataclass(frozen=True)
class OrOp:
    children: tuple[Node, ...]


@dataclass(frozen=True)
class OfOp:
    mode: str
    count: int
    identifiers: tuple[str, ...]


Node = BoolLit | StringRef | NotOp | AndOp | OrOp | OfOp


@dataclass(frozen=True)
class Rule:
    name: str
    tags: tuple[str, ...]
    meta: dict[str, Any]
    strings: tuple[StringDef, ...]
    condition: Node


_RULE_HEADER_RE = re.compile(
    r"^\s*(?:(?:private|global)\s+)?rule\s+([A-Za-z_]\w*)"
    r"(?:\s*:\s*([A-Za-z0-9_\s]+?))?\s*(\{)?\s*$"
)
_STRING_ID_RE = re.compile(r"^\$[A-Za-z_]\w*$")
_META_KEY_RE = re.compile(r"^[A-Za-z_]\w*$")
_TOKEN_RE = re.compile(
    r"\s*(?:(?P<string>\$[A-Za-z_]\w*\*?)|(?P<number>\d+)|(?P<op>[(),])|(?P<word>[A-Za-z_]\w*))"
)
_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"'}


def _decode_quoted(text: str) -> tuple[str, str]:
    if not text.startswith('"'):
        raise RuleError("expected a quoted string")
    chars: list[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == '"':
            return "".join(chars), text[index + 1 :]
        if char == "\\":
            index += 1
            if index >= len(text):
                raise RuleError("unterminated escape sequence")
            escape = text[index]
            if escape in _ESCAPES:
                chars.append(_ESCAPES[escape])
                index += 1
            elif escape == "x":
                hex_part = text[index + 1 : index + 3]
                if len(hex_part) != 2 or not re.fullmatch(r"[0-9A-Fa-f]{2}", hex_part):
                    raise RuleError("invalid \\x escape")
                chars.append(chr(int(hex_part, 16)))
                index += 3
            else:
                raise RuleError(f"unsupported escape sequence \\{escape}")
            continue
        chars.append(char)
        index += 1
    raise RuleError("unterminated string literal")


def _parse_regex_literal(text: str) -> tuple[str, str]:
    if not text.startswith("/"):
        raise RuleError("expected regex literal")
    pattern_chars: list[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            if index + 1 >= len(text):
                raise RuleError("unterminated regex literal")
            pattern_chars.append(char)
            pattern_chars.append(text[index + 1])
            index += 2
            continue
        if char == "/":
            return "".join(pattern_chars), text[index + 1 :]
        pattern_chars.append(char)
        index += 1
    raise RuleError("unterminated regex literal")


def _parse_string_definition(line: str) -> StringDef:
    if "=" not in line:
        raise RuleError(f"invalid string definition: {line!r}")
    left, right = line.split("=", 1)
    identifier = left.strip()
    if not _STRING_ID_RE.match(identifier):
        raise RuleError(
            f"invalid string identifier {identifier!r}; named identifiers like $a are required"
        )
    value = right.strip()
    if not value:
        raise RuleError(f"missing value for string {identifier}")

    if value.startswith('"'):
        decoded, remainder = _decode_quoted(value)
        modifiers = remainder.split()
        allowed = {"ascii", "wide", "nocase"}
        unknown = [item for item in modifiers if item not in allowed]
        if unknown:
            raise RuleError(f"unsupported string modifier(s): {', '.join(unknown)}")
        wide = "wide" in modifiers
        ascii_flag = "ascii" in modifiers or not wide
        return StringDef(
            identifier=identifier,
            kind="text",
            text=decoded,
            ascii=ascii_flag,
            wide=wide,
            nocase="nocase" in modifiers,
        )

    if value.startswith("{"):
        end = value.find("}")
        if end == -1:
            raise RuleError(f"unterminated hex string for {identifier}")
        remainder = value[end + 1 :].strip()
        if remainder:
            raise RuleError(f"unexpected text after hex string for {identifier}: {remainder!r}")
        compact = re.sub(r"\s+", "", value[1:end])
        if not compact or len(compact) % 2 != 0 or not re.fullmatch(r"[0-9A-Fa-f?]+", compact):
            raise RuleError(f"invalid hex string for {identifier}")
        pattern: list[tuple[int, int]] = []
        for index in range(0, len(compact), 2):
            high_char = compact[index]
            low_char = compact[index + 1]
            value_byte = 0
            mask = 0
            if high_char != "?":
                value_byte |= int(high_char, 16) << 4
                mask |= 0xF0
            if low_char != "?":
                value_byte |= int(low_char, 16)
                mask |= 0x0F
            pattern.append((value_byte, mask))
        return StringDef(identifier=identifier, kind="hex", hex_pattern=tuple(pattern))

    if value.startswith("/"):
        pattern_text, remainder = _parse_regex_literal(value)
        flags_text = remainder.strip()
        if any(flag not in "is" for flag in flags_text):
            raise RuleError(f"unsupported regex modifier(s) for {identifier}: {flags_text!r}")
        flags = 0
        if "i" in flags_text:
            flags |= re.IGNORECASE
        if "s" in flags_text:
            flags |= re.DOTALL
        try:
            compiled = re.compile(pattern_text, flags)
        except re.error as exc:
            raise RuleError(f"invalid regex for {identifier}: {exc}") from exc
        return StringDef(identifier=identifier, kind="regex", regex=compiled)

    raise RuleError(f"unsupported string value for {identifier}")


def _parse_meta_value(raw: str) -> Any:
    value = raw.strip()
    if not value:
        raise RuleError("missing meta value")
    if value.startswith('"'):
        decoded, remainder = _decode_quoted(value)
        if remainder.strip():
            raise RuleError(f"unexpected text after meta string: {remainder!r}")
        return decoded
    if value == "true":
        return True
    if value == "false":
        return False
    if re.fullmatch(r"-?\d+", value):
        return int(value)
    raise RuleError(f"invalid meta value: {value!r}")


def _tokenize_condition(text: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    position = 0
    while position < len(text):
        if not text[position:].strip():
            break
        match = _TOKEN_RE.match(text, position)
        if not match:
            raise RuleError(f"invalid token in condition near {text[position : position + 20]!r}")
        position = match.end()
        kind = match.lastgroup
        assert kind is not None
        tokens.append((kind, match.group(kind)))
    return tokens


class _ConditionParser:
    def __init__(self, tokens: list[tuple[str, str]], string_ids: list[str]) -> None:
        self.tokens = tokens
        self.position = 0
        self.string_ids = string_ids
        self.string_id_set = set(string_ids)

    def _peek(self) -> tuple[str, str] | None:
        if self.position >= len(self.tokens):
            return None
        return self.tokens[self.position]

    def _consume(self) -> tuple[str, str]:
        token = self._peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        self.position += 1
        return token

    def _accept_word(self, word: str) -> bool:
        token = self._peek()
        if token is not None and token == ("word", word):
            self.position += 1
            return True
        return False

    def _expect_word(self, word: str) -> None:
        token = self._peek()
        if token != ("word", word):
            actual = token[1] if token else "end of condition"
            raise RuleError(f"expected {word!r} in condition, found {actual!r}")
        self.position += 1

    def _accept_op(self, op: str) -> bool:
        token = self._peek()
        if token is not None and token == ("op", op):
            self.position += 1
            return True
        return False

    def _expect_op(self, op: str) -> None:
        token = self._peek()
        if token != ("op", op):
            actual = token[1] if token else "end of condition"
            raise RuleError(f"expected {op!r} in condition, found {actual!r}")
        self.position += 1

    def parse(self) -> Node:
        node = self._parse_or()
        if self.position != len(self.tokens):
            raise RuleError(f"unexpected token {self.tokens[self.position][1]!r} in condition")
        return node

    def _parse_or(self) -> Node:
        nodes = [self._parse_and()]
        while self._accept_word("or"):
            nodes.append(self._parse_and())
        return nodes[0] if len(nodes) == 1 else OrOp(tuple(nodes))

    def _parse_and(self) -> Node:
        nodes = [self._parse_not()]
        while self._accept_word("and"):
            nodes.append(self._parse_not())
        return nodes[0] if len(nodes) == 1 else AndOp(tuple(nodes))

    def _parse_not(self) -> Node:
        if self._accept_word("not"):
            return NotOp(self._parse_not())
        return self._parse_primary()

    def _parse_primary(self) -> Node:
        token = self._peek()
        if token is None:
            raise RuleError("unexpected end of condition")
        kind, value = token
        if self._accept_op("("):
            node = self._parse_or()
            self._expect_op(")")
            return node
        if kind == "word":
            if value == "true":
                self.position += 1
                return BoolLit(True)
            if value == "false":
                self.position += 1
                return BoolLit(False)
            if value in ("any", "all"):
                self.position += 1
                selected = self._parse_selection()
                return OfOp(value, 0, selected)
            raise RuleError(f"unexpected word {value!r} in condition")
        if kind == "number":
            self.position += 1
            count = int(value)
            if count < 1:
                raise RuleError("of count must be at least 1")
            selected = self._parse_selection()
            return OfOp("count", count, selected)
        if kind == "string":
            self.position += 1
            if value.endswith("*"):
                raise RuleError("wildcard string selector is only supported after 'of'")
            if value not in self.string_id_set:
                raise RuleError(f"unknown string identifier {value} in condition")
            return StringRef(value)
        raise RuleError(f"unexpected token {value!r} in condition")

    def _parse_selection(self) -> tuple[str, ...]:
        self._expect_word("of")
        token = self._peek()
        if token == ("word", "them"):
            self.position += 1
            if not self.string_ids:
                raise RuleError("'them' used in a rule with no strings")
            return tuple(self.string_ids)
        self._expect_op("(")
        selected: list[str] = []
        while True:
            tok = self._peek()
            if tok is None or tok[0] != "string":
                actual = tok[1] if tok else "end of condition"
                raise RuleError(f"expected string identifier in of selector, found {actual!r}")
            self.position += 1
            selector = tok[1]
            if selector.endswith("*"):
                prefix = selector[:-1]
                matches = [item for item in self.string_ids if item.startswith(prefix)]
                if not matches:
                    raise RuleError(f"string selector {selector} matches no strings")
                selected.extend(matches)
            else:
                if selector not in self.string_id_set:
                    raise RuleError(f"unknown string identifier {selector} in selector")
                selected.append(selector)
            if self._accept_op(","):
                continue
            break
        self._expect_op(")")
        return tuple(dict.fromkeys(selected))


def evaluate(node: Node, matched: set[str]) -> bool:
    """Evaluate a parsed condition against the set of matched string IDs."""

    if isinstance(node, BoolLit):
        return node.value
    if isinstance(node, StringRef):
        return node.identifier in matched
    if isinstance(node, NotOp):
        return not evaluate(node.child, matched)
    if isinstance(node, AndOp):
        return all(evaluate(child, matched) for child in node.children)
    if isinstance(node, OrOp):
        return any(evaluate(child, matched) for child in node.children)
    if isinstance(node, OfOp):
        count = sum(1 for identifier in node.identifiers if identifier in matched)
        if node.mode == "any":
            return count > 0
        if node.mode == "all":
            return count == len(node.identifiers)
        return count >= node.count
    raise TypeError(f"unknown condition node: {type(node)!r}")


def _parse_condition(text: str, string_ids: list[str]) -> Node:
    tokens = _tokenize_condition(text)
    if not tokens:
        raise RuleError("empty condition")
    return _ConditionParser(tokens, string_ids).parse()


def parse_rules(text: str) -> list[Rule]:
    """Parse a rule file and return compiled Rule objects."""

    lines = text.splitlines()
    rules: list[Rule] = []
    names: set[str] = set()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        index += 1
        if not line or line.startswith("//"):
            continue
        header = _RULE_HEADER_RE.match(line)
        if not header:
            raise RuleError(f"line {index}: expected a rule header, got {line!r}")
        name = header.group(1)
        if name in names:
            raise RuleError(f"duplicate rule name: {name}")
        tags = tuple(header.group(2).split()) if header.group(2) else ()
        if not header.group(3):
            while index < len(lines) and (
                not lines[index].strip() or lines[index].strip().startswith("//")
            ):
                index += 1
            if index >= len(lines) or lines[index].strip() != "{":
                raise RuleError(f"line {index + 1}: expected '{{' after rule header")
            index += 1
        meta: dict[str, Any] = {}
        strings: list[StringDef] = []
        string_ids: list[str] = []
        condition_parts: list[str] = []
        section: str | None = None
        closed = False

        while index < len(lines):
            raw_line = lines[index]
            line_number = index + 1
            index += 1
            stripped = raw_line.strip()
            if section == "condition":
                if stripped == "}":
                    closed = True
                    break
                if stripped and not stripped.startswith("//"):
                    condition_parts.append(stripped)
                continue
            if not stripped or stripped.startswith("//"):
                continue
            if stripped.startswith("condition:"):
                section = "condition"
                remainder = stripped[len("condition:") :].strip()
                if remainder:
                    condition_parts.append(remainder)
                continue
            if stripped in ("meta:", "strings:"):
                section = stripped[:-1]
                continue
            if stripped == "}":
                closed = True
                break
            if section is None:
                raise RuleError(f"line {line_number}: content before a section")
            if section == "meta":
                if "=" not in stripped:
                    raise RuleError(f"line {line_number}: invalid meta entry {stripped!r}")
                key, raw_value = stripped.split("=", 1)
                key = key.strip()
                if not _META_KEY_RE.match(key):
                    raise RuleError(f"line {line_number}: invalid meta key {key!r}")
                try:
                    meta[key] = _parse_meta_value(raw_value)
                except RuleError as exc:
                    raise RuleError(f"line {line_number}: {exc}") from exc
                continue
            if section == "strings":
                try:
                    definition = _parse_string_definition(stripped)
                except RuleError as exc:
                    raise RuleError(f"line {line_number}: {exc}") from exc
                if definition.identifier in string_ids:
                    raise RuleError(
                        f"line {line_number}: duplicate string identifier {definition.identifier}"
                    )
                string_ids.append(definition.identifier)
                strings.append(definition)
                continue

        if not closed:
            raise RuleError(f"rule {name}: missing closing brace")
        if section != "condition" or not condition_parts:
            raise RuleError(f"rule {name}: missing condition section")
        try:
            condition = _parse_condition(" ".join(condition_parts), string_ids)
        except RuleError as exc:
            raise RuleError(f"rule {name}: {exc}") from exc
        rules.append(
            Rule(
                name=name,
                tags=tags,
                meta=meta,
                strings=tuple(strings),
                condition=condition,
            )
        )
        names.add(name)

    if not rules:
        raise RuleError("no rules found")
    return rules
