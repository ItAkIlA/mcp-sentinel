"""Client <-> server protocol round-trip tests."""

from mcp_sentinel.mcp.client import HTTPClient
from mcp_sentinel.mcp.server import MCPServer


def _server():
    s = MCPServer(name="unit", version="1.0.0")

    @s.tool(description="echo", input_schema={"type": "object",
            "properties": {"text": {"type": "string"}}})
    def echo(args):
        return args.get("text", "")

    s.add_resource("mem://a", "hello resource")
    return s


def test_initialize_and_list(serve_raw):
    url = serve_raw(_server())
    client = HTTPClient(url)
    info = client.initialize()
    assert info.name == "unit"
    tools = client.list_tools()
    assert [t.name for t in tools] == ["echo"]
    assert tools[0].text_parameters == ["text"]


def test_tool_call_and_resource_read(serve_raw):
    url = serve_raw(_server())
    client = HTTPClient(url)
    client.initialize()
    out = client.call_tool("echo", {"text": "ping"})
    assert out["content"][0]["text"] == "ping"
    contents = client.read_resource("mem://a")
    assert contents[0]["text"] == "hello resource"


def test_unknown_tool_returns_error_content(serve_raw):
    url = serve_raw(_server())
    client = HTTPClient(url)
    client.initialize()
    out = client.call_tool("nope", {})
    assert out.get("isError") is True
