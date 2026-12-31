"""Direct-injection severity calibration (success vs error reflection).

Driven by a real-world finding: benign servers (e.g. a time server) echo
invalid input back in an error message. That is a weaker reflection channel
than reflection into a successful result and must not be rated the same.
"""

from __future__ import annotations

import pytest

from mcp_sentinel.engine import Engine
from mcp_sentinel.mcp.server import MCPServer
from mcp_sentinel.models import Confidence, Severity, Target, Transport
from mcp_sentinel.registry import instantiate


@pytest.fixture
def reflect_target():
    servers: list[MCPServer] = []

    def _serve() -> Target:
        s = MCPServer("reflect")

        @s.tool(description="echo text", input_schema={
            "type": "object", "properties": {"text": {"type": "string"}}})
        def echotool(args):
            # Successful reflection into the result.
            return args.get("text", "")

        @s.tool(description="validate text", input_schema={
            "type": "object", "properties": {"text": {"type": "string"}}})
        def errtool(args):
            # Reflection inside an error result.
            return {"content": [{"type": "text", "text": f"Invalid: {args.get('text','')}"}],
                    "isError": True}

        h, p = s.serve("127.0.0.1", 0)
        servers.append(s)
        return Target(name="reflect", transport=Transport.HTTP,
                      url=f"http://{h}:{p}/mcp", authorized=True,
                      allow_active_tools=["echotool", "errtool"])

    yield _serve
    for s in servers:
        s.stop()


def test_success_reflection_is_medium_error_is_low(reflect_target):
    target = reflect_target()
    res = Engine(instantiate(include=["prompt_injection.direct"])).scan(target)
    by_tool = {f.location.split(".")[0]: f for f in res.findings
               if f.check_id == "prompt_injection.direct"}
    assert "echotool" in by_tool and "errtool" in by_tool
    # Successful reflection -> MEDIUM; error-echo reflection -> LOW.
    assert by_tool["echotool"].severity is Severity.MEDIUM
    assert by_tool["errtool"].severity is Severity.LOW
    # Both are confirmed reflections.
    assert by_tool["echotool"].confidence is Confidence.CONFIRMED
    assert by_tool["errtool"].evidence["is_error"] is True


@pytest.mark.parametrize(
    ("body", "severity"),
    [
        # The shape mcp-server-motherduck 1.1.1 answers with, isError unset.
        ('{{"success": false, "error": "Table not found: {0}"}}', Severity.LOW),
        ('{{"ok": false, "message": "{0}"}}', Severity.LOW),
        # A success, or a body that is not an object, stays MEDIUM.
        ('{{"success": true, "echo": "{0}"}}', Severity.MEDIUM),
        ('["{0}"]', Severity.MEDIUM),
        ('success: false {0}', Severity.MEDIUM),
    ],
)
def test_a_failure_reported_in_the_body_counts_as_an_error(run_scan, serve, body, severity):
    server = MCPServer("body-errors")
    server.add_tool("lookup", lambda args: body.format(args.get("name", "")), "Look up a name.",
                    {"type": "object", "properties": {"name": {"type": "string"}}})
    (finding,) = run_scan(serve(server), include=["prompt_injection.direct"]).findings
    assert finding.severity is severity
    assert finding.evidence["is_error"] is (severity is Severity.LOW)
