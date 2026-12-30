import pytest

from soc_agent_toolkit import mitre, sigma


def rule(detection, **extra):
    return sigma.parse_rule({"title": "t", "detection": detection, **extra})


def event(raw="", platform=None, **fields):
    return {"event": fields, "raw": raw, "platform": platform}


def matches(selection, **fields):
    return rule({"s": selection, "condition": "s"}).matches(event(**fields))


@pytest.mark.parametrize(
    ("selection", "value", "expected"),
    [
        ({"F": "abc"}, "ABC", True),
        ({"F": "abc"}, "xabc", False),
        ({"F": "a*c"}, "a--c", True),
        ({"F": "a?c"}, "abbc", False),
        ({"F": r"a\*c"}, "a*c", True),
        ({"F": r"a\*c"}, "abc", False),
        ({"F": r"C:\Win\x.exe"}, r"c:\win\X.EXE", True),
        ({"F": ["x", "y"]}, "y", True),
        ({"F|contains": "mid"}, "a MID b", True),
        ({"F|contains|all": ["a", "b"]}, "b and a", True),
        ({"F|contains|all": ["a", "z"]}, "b and a", False),
        ({"F|startswith": "ab"}, "abc", True),
        ({"F|endswith": ".exe"}, "a.exe.txt", False),
        ({"F|contains|cased": "Mid"}, "mid", False),
        ({"F|re": r"^\d+$"}, "123", True),
        ({"F|re|i": "abc"}, "xABCx", True),
        ({"F|re": "abc"}, "ABC", False),
        ({"F|cidr": "10.0.0.0/8"}, "10.9.9.9", True),
        ({"F|cidr": "10.0.0.0/8"}, "not-an-ip", False),
        ({"F|gte": 5}, "7", True),
        ({"F|lt": 5}, "n/a", False),
        ({"F": 4625}, "4625", True),
        ({"F|contains|windash": " -enc"}, "ps /enc x", True),
        ({"F|base64offset|contains": "whoami"}, "eHh3aG9hbWl5eQ==", True),
        ({"F|exists": True}, "x", True),
        ({"F": None}, "x", False),
    ],
)
def test_value_matching(selection, value, expected):
    assert matches(selection, F=value) is expected


def test_missing_field():
    assert matches({"F": None}, G=1)
    assert matches({"F|exists": False}, G=1)
    assert not matches({"F|contains": ""}, G=1)


def test_selection_shapes():
    assert matches([{"A": 1}, {"B": 2}], B=2)
    assert not matches({"A": 1, "B": 2}, B=2)
    assert rule({"k": ["foo", "bar"], "condition": "k"}).matches(event(raw="a BAR b"))
    assert not rule({"k": {"|all": ["foo", "bar"]}, "condition": "k"}).matches(event(raw="a bar b"))


@pytest.mark.parametrize(
    ("condition", "expected"),
    [
        ("a and b", False), ("a or b", True), ("a and not b", True), ("not (a or b)", False),
        ("b or a and b", False), ("(b or a) and a", True), ("1 of them", True), ("all of them", False),
        ("1 of sel_*", True), ("all of sel_*", False), ("a and not 1 of sel_y*", True), ("not not a", True),
    ],
)  # fmt: skip
def test_conditions(condition, expected):
    detection = {"a": {"F": 1}, "b": {"F": 2}, "sel_x": {"F": 1}, "sel_y": {"F": 2}, "condition": condition}
    assert rule(detection).matches(event(F=1)) is expected


@pytest.mark.parametrize(
    ("detection", "reason"),
    [
        ({"a": {"F": 1}, "condition": "a | count() > 5"}, "aggregations"),
        ({"a": {"F": 1}, "timeframe": "5m", "condition": "a"}, "timeframe"),
        ({"a": {"F|expand": "%x%"}, "condition": "a"}, "unsupported modifier"),
        ({"a": {"F|re": "("}, "condition": "a"}, "invalid regular expression"),
        ({"a": {"F": 1}, "condition": "b"}, "unknown selection"),
        ({"a": {"F": 1}, "condition": "a and"}, "ends unexpectedly"),
        ({"a": {"F": 1}, "condition": "(a"}, "ends unexpectedly"),
        ({"a": {"F": 1}}, "needs a condition"),
        ({"a": {}, "condition": "a"}, "empty selection"),
    ],
)
def test_unusable_rules_are_rejected_with_a_reason(detection, reason):
    with pytest.raises(sigma.SigmaError, match=reason):
        rule(detection)


def test_logsource_excludes_other_platforms():
    windows = rule({"k": ["x"], "condition": "k"}, logsource={"product": "windows"})
    assert not windows.matches(event(raw="x", platform="linux"))
    assert windows.matches(event(raw="x", platform="windows"))
    created = rule({"k": ["x"], "condition": "k"}, logsource={"product": "windows", "category": "process_creation"})
    assert not created.matches(event(raw="x", platform="windows", EventID=4624))


def test_builtin_rules_are_valid_and_current():
    ruleset = sigma.load_rules()
    assert ruleset.errors == []
    assert len(ruleset.rules) >= 30
    assert len({r.rule_id for r in ruleset.rules}) == len(ruleset.rules)
    for loaded in ruleset.rules:
        assert loaded.techniques, loaded.path
        assert all(mitre.technique(t) for t in loaded.techniques), loaded.path


def test_custom_directory_reports_bad_files(tmp_path):
    (tmp_path / "good.yml").write_text("title: g\ndetection: {a: {F: 1}, condition: a}\n")
    (tmp_path / "bad.yml").write_text("title: [\n")
    ruleset = sigma.load_rules([tmp_path], include_builtin=False)
    assert [r.title for r in ruleset.rules] == ["g"]
    assert "invalid YAML" in ruleset.errors[0][1]
    with pytest.raises(FileNotFoundError):
        sigma.load_rules([tmp_path / "missing"])
