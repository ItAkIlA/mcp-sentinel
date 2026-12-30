"""Typed representations of MCP protocol objects."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, field_validator


def _coerce_str(v: Any) -> str:
    """Tolerate ``None``/non-string metadata from untrusted servers."""
    if v is None:
        return ""
    return v if isinstance(v, str) else str(v)


def _coerce_dict(v: Any) -> dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _coerce_list(v: Any) -> list[Any]:
    return v if isinstance(v, list) else []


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
    # Behaviour hints (``readOnlyHint``, ``destructiveHint``, ...) as the server
    # declares them. Claims, not facts: only ever a reason to be more careful.
    annotations: dict[str, Any] = Field(default_factory=dict)

    model_config = {"populate_by_name": True}

    # A malicious/broken server may send null or wrongly-typed metadata.
    # Coerce rather than reject so enumeration (and detection) still proceeds;
    # malformed metadata is a signal, not a reason to crash the scan.
    _c_desc = field_validator("description", mode="before")(_coerce_str)
    _c_schema = field_validator("input_schema", mode="before")(_coerce_dict)
    _c_annotations = field_validator("annotations", mode="before")(_coerce_dict)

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

    _c_name = field_validator("name", mode="before")(_coerce_str)
    _c_desc = field_validator("description", mode="before")(_coerce_str)
    _c_mime = field_validator("mime_type", mode="before")(_coerce_str)


class Prompt(BaseModel):
    name: str
    description: str = ""
    arguments: list[dict[str, Any]] = Field(default_factory=list)

    _c_desc = field_validator("description", mode="before")(_coerce_str)
    _c_args = field_validator("arguments", mode="before")(_coerce_list)


def is_tool_listing(result: Any) -> bool:
    """True if ``result`` is a real ``tools/list`` result, not an empty body."""
    return isinstance(result, dict) and isinstance(result.get("tools"), list)


class MCPError(Exception):
    """Raised when an MCP request fails at the protocol level."""

    def __init__(self, message: str, code: int | None = None, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.data = data
