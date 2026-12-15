import pytest

from yaralite.rules import (
    BoolLit,
    OfOp,
    RuleError,
    evaluate,
    parse_rules,
)

SAMPLE_RULES = """
// Sample rules
rule demo : tag1 tag2
{
    meta:
        author = "Noah"
        score = 7
        active = true
    strings:
        $a = "powershell" nocase
        $b = "Invoke-Expression" wide
        $c = { 4D 5A ?? 00 ?A }
        $d = /hxxp:\\/\\/[a-z.]+/i
    condition:
        2 of them
}
"""


def _wrap(body: str) -> str:
    return "rule x\n{\n" + body + "\n}\n"


def test_parse_rule_with_meta_tags_and_string_types() -> None:
    rules = parse_rules(SAMPLE_RULES)
    assert len(rules) == 1
    rule = rules[0]
    assert rule.name == "demo"
    assert rule.tags == ("tag1", "tag2")
    assert rule.meta == {"author": "Noah", "score": 7, "active": True}
    assert [definition.identifier for definition in rule.strings] == ["$a", "$b", "$c", "$d"]
    first, second, third, fourth = rule.strings
    assert first.kind == "text"
    assert first.ascii is True
    assert first.wide is False
    assert first.nocase is True
    assert second.ascii is False
    assert second.wide is True
    assert third.kind == "hex"
    assert third.hex_pattern == (
        (0x4D, 0xFF),
        (0x5A, 0xFF),
        (0x00, 0x00),
        (0x00, 0xFF),
        (0x0A, 0x0F),
    )
    assert fourth.kind == "regex"
    assert fourth.regex is not None
    assert isinstance(rule.condition, OfOp)
    assert rule.condition.mode == "count"
    assert rule.condition.count == 2


def test_parse_condition_forms_and_precedence() -> None:
    rule = parse_rules(
        """
        rule conditions
        {
            strings:
                $a = "a"
                $b = "b"
                $c = "c"
            condition:
                not $c and ($a or $b) or 1 of ($a*)
        }
        """
    )[0]
    matched = {"$a"}
    assert evaluate(rule.condition, matched) is True
    assert evaluate(rule.condition, set()) is False
    assert evaluate(rule.condition, {"$c"}) is False
    assert evaluate(rule.condition, {"$c", "$a"}) is True


@pytest.mark.parametrize(
    ("condition", "matched", "expected"),
    [
        ("true", set(), True),
        ("false", set(), False),
        ("$a", {"$a"}, True),
        ("$a", set(), False),
        ("not $a", set(), True),
        ("all of them", {"$a", "$b", "$c"}, True),
        ("all of them", {"$a"}, False),
        ("any of them", {"$b"}, True),
        ("any of them", set(), False),
        ("2 of them", {"$a", "$b"}, True),
        ("2 of them", {"$a"}, False),
        ("any of ($a, $c)", {"$c"}, True),
        ("all of ($a, $c)", {"$a"}, False),
        ("any of ($a*)", {"$a"}, True),
        ("1 of ($a*)", {"$a"}, True),
        ("any of ($a*)", {"$b"}, False),
    ],
)
def test_evaluate_conditions(condition: str, matched: set[str], expected: bool) -> None:
    rule = parse_rules(
        f"""
        rule eval
        {{
            strings:
                $a = "alpha"
                $b = "beta"
                $c = "gamma"
            condition:
                {condition}
        }}
        """
    )[0]
    assert evaluate(rule.condition, matched) is expected


def test_bool_literal_node() -> None:
    assert evaluate(BoolLit(True), set()) is True


def test_basic_rule_errors() -> None:
    with pytest.raises(RuleError, match="expected a rule header"):
        parse_rules("rule x { condition: true }")
    with pytest.raises(RuleError, match="missing closing brace"):
        parse_rules("rule x\n{\ncondition: true")
    with pytest.raises(RuleError, match="duplicate rule name"):
        parse_rules("rule x {\ncondition: true\n}\nrule x {\ncondition: false\n}\n")
    with pytest.raises(RuleError, match="no rules found"):
        parse_rules("   ")
    with pytest.raises(RuleError, match="no rules found"):
        parse_rules("// just a comment\n")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('strings:\n    $a = "x"', "missing condition"),
        ('strings:\n    $a = "x"\ncondition: $missing', "unknown string identifier"),
        ('strings:\n    $a = "x"\ncondition: 0 of them', "at least 1"),
        ('strings:\n    $a = "x"\ncondition: $a*', "wildcard string selector"),
        ('strings:\n    $a = "x"\ncondition: any of ($z)', "unknown string identifier"),
        ('strings:\n    $a = "x"\ncondition: any of ($z*)', "matches no strings"),
        ('strings:\n    $a = "x"\ncondition: $a and', "unexpected end of condition"),
        ('strings:\n    $a = "x"\ncondition: $a $a', "unexpected token"),
        ('strings:\n    $a = "x"\ncondition: $a or )', "unexpected token"),
        ('strings:\n    $a = "x"\ncondition: ( $a', "expected '\\)'"),
        ('strings:\n    $a = "x"\ncondition: any $a', "expected 'of'"),
        ('strings:\n    $a = "x"\ncondition: 2 of $a', "expected '\\('"),
        ('strings:\n    $a = "x"\ncondition: all of ()', "expected string identifier"),
        ("condition:\n    $a", "unknown string identifier"),
        ('strings:\n    foo = "x"\ncondition: true', "invalid string identifier"),
        ('strings:\n    $ = "x"\ncondition: true', "invalid string identifier"),
        ('strings:\n    $a = "abc\ncondition: true', "unterminated string"),
        ('strings:\n    $a = "\\q"\ncondition: true', "unsupported escape"),
        ('strings:\n    $a = "\\x4"\ncondition: true', "invalid \\\\x escape"),
        ('strings:\n    $a = "a" badmod\ncondition: true', "unsupported string modifier"),
        ("strings:\n    $a = { 4D 5 }\ncondition: true", "invalid hex string"),
        ("strings:\n    $a = { 4D 5Z }\ncondition: true", "invalid hex string"),
        ("strings:\n    $a = { 4D 5A } extra\ncondition: true", "unexpected text after hex"),
        ("strings:\n    $a = /abc\ncondition: true", "unterminated regex"),
        ("strings:\n    $a = /abc/x\ncondition: true", "unsupported regex modifier"),
        ("strings:\n    $a = /[/\ncondition: true", "invalid regex"),
        ("strings:\n    $a = plain\ncondition: true", "unsupported string value"),
        ("meta:\n    k nope\ncondition: true", "invalid meta entry"),
        ('meta:\n    1k = "v"\ncondition: true', "invalid meta key"),
        ("meta:\n    k = nope\ncondition: true", "invalid meta value"),
        ('meta:\n    k = "v" extra\ncondition: true', "unexpected text after meta string"),
        ("content:\n    x\ncondition: true", "content before a section"),
        ('strings:\n    $a = "a"\n    $a = "b"\ncondition: true', "duplicate string identifier"),
        ("condition:\n    $a\n    $b", "unknown string identifier"),
    ],
)
def test_rule_body_errors(body: str, message: str) -> None:
    with pytest.raises(RuleError, match=message):
        parse_rules(_wrap(body))


def test_meta_trailing_junk_and_empty_sections() -> None:
    rules = parse_rules(
        """
        private rule p : t
        {
            meta:
                empty = ""
                note = "line\\nvalue"
            strings:
                $a = "a" ascii
                $b = "b" wide nocase
                $c = "c" ascii wide
            condition:
                any of them
        }
        """
    )
    assert rules[0].name == "p"
    assert rules[0].meta["empty"] == ""
    assert rules[0].meta["note"] == "line\nvalue"
    ascii_def, wide_def, both_def = rules[0].strings
    assert ascii_def.ascii is True and ascii_def.wide is False
    assert wide_def.ascii is False and wide_def.wide is True
    assert wide_def.nocase is True
    assert both_def.ascii is True and both_def.wide is True
