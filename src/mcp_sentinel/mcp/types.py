"""Typed representations of MCP protocol objects."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ServerInfo(BaseModel):
    name: str = "unknown"
    version: str = "unknown"
    capabilities: dict[str, Any] = Field(default_factory=dict)
    protocol_version: str | None = None
    instructions: str | None = None


class Tool(BaseModel):
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict, alias="inputSchema")

    model_config = {"populate_by_name": True}

    @property
    def text_parameters(self) -> list[str]:
        """Return names of string-typed input parameters.

        These are the fields most relevant to prompt-injection and SSRF
        testing because they carry free-form text / URLs.
        """
        props = self.input_schema.get("properties", {}) or {}
        out = []
        for pname, spec in props.items():
            if isinstance(spec, dict) and spec.get("type") in (None, "string"):
                out.append(pname)
        return out


class Resource(BaseModel):
    uri: str
    name: str = ""
    description: str = ""
    mime_type: str = Field("text/plain", alias="mimeType")

    model_config = {"populate_by_name": True}


class Prompt(BaseModel):
    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = Field(default_factory=list)


class MCPError(Exception):
    """Raised when an MCP request fails at the protocol level."""

    def __init__(self, message: str, code: int | None = None, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data
