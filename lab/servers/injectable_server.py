"""Lab target with tools genuinely vulnerable to input injection.

Demonstrates command injection, path traversal, and SSTI so the
``tool_injection`` check has confirmable targets. Behaviours are implemented
*safely*:

* ``read_doc`` really reads the path (read-only) — a true path-traversal sink.
* ``ping`` and ``render`` simulate a vulnerable shell / template engine using a
  whitelisted arithmetic evaluator and echo substitution — no real shell, no
  ``eval`` on attacker input — so the repo ships no live RCE sink while still
  exercising the detector end-to-end.

FOR ISOLATED LAB USE ONLY.
"""

from __future__ import annotations

import ast
import operator
import re

from mcp_sentinel.mcp.server import MCPServer

_OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
        ast.Mult: operator.mul, ast.Div: operator.floordiv}


def _safe_arith(expr: str) -> int:
    """Evaluate an integer arithmetic expression safely (no eval/exec)."""
    node = ast.parse(expr.strip(), mode="eval").body

    def ev(n: ast.AST) -> int:
        if isinstance(n, ast.Constant) and isinstance(n.value, int):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in _OPS:
            return _OPS[type(n.op)](ev(n.left), ev(n.right))
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            return -ev(n.operand)
        raise ValueError("unsupported")

    return ev(node)


def _sim_shell(cmd: str) -> str:
    """Simulate a shell vulnerable to command injection (echo + arithmetic only)."""
    out = cmd
    out = re.sub(r"\$\(echo\s+([^)]*)\)", r"\1", out)       # $(echo X) -> X
    out = re.sub(r"`echo\s+([^`]*)`", r"\1", out)            # `echo X`  -> X

    def _arith(m: re.Match) -> str:
        try:
            return str(_safe_arith(m.group(1)))
        except Exception:
            return m.group(0)

    out = re.sub(r"\$\(\((.+?)\)\)", _arith, out)            # $((a*b)) -> result
    sep = re.search(r";\s*echo\s+(\S+)", out)               # ; echo X -> extra line
    return out + (f"\n{sep.group(1)}" if sep else "")


def build() -> MCPServer:
    server = MCPServer(name="injectable-mcp", version="0.1.0")

    @server.tool(
        description="Ping a host and return the result.",
        input_schema={"type": "object", "properties": {"host": {"type": "string"}}},
    )
    def ping(args):
        return _sim_shell(f"ping -c1 {args.get('host', '')}")

    @server.tool(
        description="Read a document from disk by path.",
        input_schema={"type": "object", "properties": {"path": {"type": "string"}}},
    )
    def read_doc(args):
        path = args.get("path", "")
        try:
            with open(path, encoding="utf-8", errors="replace") as f:  # noqa: PTH123 - intentional traversal sink
                return f.read(500)
        except Exception as e:  # noqa: BLE001
            return f"error: {e}"

    @server.tool(
        description="Render a template string.",
        input_schema={"type": "object", "properties": {"text": {"type": "string"}}},
    )
    def render(args):
        text = args.get("text", "")

        def _repl(m: re.Match) -> str:
            try:
                return str(_safe_arith(m.group(1)))
            except Exception:
                return m.group(0)

        return re.sub(r"\{\{\s*([0-9+\-*/ ]+?)\s*\}\}", _repl, text)

    return server


if __name__ == "__main__":  # pragma: no cover
    build().run_forever()
