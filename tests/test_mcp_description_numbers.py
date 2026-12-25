"""A number the code enforces is not typed again in a tool's description: the text the model reads is built from the
constant, so it cannot say 20 while the cap is 25. The check reads mcp.py's source: a digit string in the literal
part of a description (or of a parameter's description) that equals one of these constants fails."""
import ast
import re
from pathlib import Path

from swirlgate import actions, addon_summary, brain_act, brain_reports, mcp

SOURCE = Path(mcp.__file__).read_text()

# name -> value of every number a tool description states that the code also enforces or defaults to
CONSTANTS = {
    "mcp.WINDOW_DEFAULT": mcp.WINDOW_DEFAULT,
    "mcp.ALERT_SIDS": mcp.ALERT_SIDS,
    "mcp.CROWDSEC_NEWEST": mcp.CROWDSEC_NEWEST,
    "mcp.ALERT_SOURCES": mcp.ALERT_SOURCES,
    "mcp.ALERT_SOURCE_DSTS": mcp.ALERT_SOURCE_DSTS,
    "mcp.SCANS_TOP": mcp.SCANS_TOP,
    "addon_summary.SCAN_WINDOW // 60": addon_summary.SCAN_WINDOW // 60,
    "addon_summary.SCAN_FILE_ORIGINS": addon_summary.SCAN_FILE_ORIGINS,
    "mcp.EVENTS_DEFAULT": mcp.EVENTS_DEFAULT,
    "mcp.EVENTS_MAX": mcp.EVENTS_MAX,
    "mcp.ACTIONS_ENDED": mcp.ACTIONS_ENDED,
    "mcp.COUNTER_DEVICES": mcp.COUNTER_DEVICES,
    "mcp.NEIGHBOURS_MAX": mcp.NEIGHBOURS_MAX,
    "brain_reports.PER_HOUR": brain_reports.PER_HOUR,
    "brain_reports.KEEP": brain_reports.KEEP,
    "mcp.NOTIFY_PER_HOUR": mcp.NOTIFY_PER_HOUR,
    "mcp.NOTIFY_ROUTINE_PER_HOUR": mcp.NOTIFY_ROUTINE_PER_HOUR,
    "mcp.NOTIFY_ACT_PER_HOUR": mcp.NOTIFY_ACT_PER_HOUR,
    "mcp.NOTIFY_ISOLATE_PER_HOUR": mcp.NOTIFY_ISOLATE_PER_HOUR,
    "mcp.NOTIFY_ACT_WINDOW // 60": mcp.NOTIFY_ACT_WINDOW // 60,
    "actions.DEFAULT_MINUTES": actions.DEFAULT_MINUTES,
    "brain_act.REASON_MAX": brain_act.REASON_MAX,
    "actions.MIN_PREFIX_V4": actions.MIN_PREFIX_V4,
    "actions.MIN_PREFIX_V6": actions.MIN_PREFIX_V6,
    "brain_act.COOLDOWN // 60": brain_act.COOLDOWN // 60,
}


def literal_text(node: ast.AST) -> list[str]:
    """The string parts typed in the source below `node`: a plain string, and the literal pieces of an f-string
    (never what its {braces} compute)."""
    out = []
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        out.append(node.value)
    elif isinstance(node, ast.JoinedStr):
        out += [v.value for v in node.values if isinstance(v, ast.Constant)]
    else:
        for child in ast.iter_child_nodes(node):
            out += literal_text(child)
    return out


def tool_calls() -> list[ast.Call]:
    tree = ast.parse(SOURCE)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "TOOLS" for t in node.targets):
            return [c for c in node.value.elts if isinstance(c, ast.Call)]
    raise AssertionError("mcp.TOOLS not found")


def test_the_tools_are_found_by_the_check():
    assert len(tool_calls()) == len(mcp.TOOLS)


def test_no_description_types_a_number_a_constant_holds():
    values = {}
    for name, v in CONSTANTS.items():
        values.setdefault(str(v), []).append(name)
    clash = []
    for call in tool_calls():
        tool = call.args[0].value
        for text in literal_text(call):
            for tok in re.findall(r"(?<![\w.])\d+(?![\w.])", text):
                if tok in values:
                    clash.append(f"{tool}: {tok!r} is {' or '.join(values[tok])}: build it from the constant")
    assert clash == []


def test_every_listed_constant_reaches_a_description():
    shown = " ".join(t.description + " " + repr(t.properties) for t in mcp.TOOLS)
    for name, v in CONSTANTS.items():
        assert re.search(rf"(?<![\w.]){v}(?![\w.])", shown), f"{name} = {v} is in no description"


def test_the_check_would_see_a_typed_number():
    typed = ast.parse('Tool("x", "g", "at most 50 an hour")').body[0].value
    assert re.findall(r"\d+", " ".join(literal_text(typed))) == ["50"]
    built = ast.parse('Tool("x", "g", f"at most {CAP} an hour")').body[0].value
    assert re.findall(r"\d+", " ".join(literal_text(built))) == []
