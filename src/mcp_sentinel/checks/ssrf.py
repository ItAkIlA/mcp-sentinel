"""SSRF security checks.

Active. For each tool that appears to fetch a URL, the check starts a local
out-of-band (OOB) canary HTTP listener, invokes the tool with a URL pointing
at that listener (carrying a unique token path), and observes whether the
listener receives the request. A received callback is direct, confirmed proof
that the server performs attacker-controlled outbound requests (SSRF).

The canary listens only on loopback and records hits; it never proxies or
forwards anything. The payload URL targets our own listener, so running the
check performs no request to any third-party or internal infrastructure.

Two modes:

* Local canary (default) — for local/lab/loopback-reachable targets, the
  callback is observed directly and SSRF is reported ``CONFIRMED``.
* External collaborator (``target.oob_url`` / ``--oob-url``) — for remote
  targets that cannot reach our loopback, token-tagged payloads are sent to an
  interactsh / Burp Collaborator the operator controls. We cannot observe that
  callback, so findings are ``TENTATIVE`` and carry a correlation token the
  operator verifies on the collaborator.

Only tools the operator allowed are invoked, and never one whose metadata
suggests a side effect (delete/send/post/...), even if it accepts a URL.

Detects: server-side request forgery on URL-accepting tools.

Cannot detect (local mode): SSRF that is blind with no observable side effect
reachable by our loopback canary, or tools whose URL parameter we failed to
identify, or SSRF in a tool that was not allowed or was
skipped as side-effecting. In external-OOB mode
confirmation is manual (out of band), so a
delivered probe is a lead, not proof.
"""

from __future__ import annotations

import contextlib
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mcp_sentinel.checks.base import Check, CheckContext
from mcp_sentinel.mcp.types import Tool
from mcp_sentinel.models import Category, Confidence, Finding, Severity
from mcp_sentinel.registry import register

_URL_PARAM = re.compile(r"(url|uri|link|endpoint|webhook|address|href|src|target|host)", re.I)
_FETCH_HINT = re.compile(r"(fetch|http|request|download|crawl|scrape|proxy|retrieve|get\s+url)", re.I)

# Seconds a fetching tool gets to call the canary back.
_CALLBACK_WAIT = 2.0


def _oob_payload_url(oob_url: str, token: str) -> str:
    """Build an OOB payload URL carrying ``token`` as a subdomain and path.

    interactsh / Burp Collaborator correlate interactions by subdomain, so the
    token is placed both as a DNS label and in the path for HTTP correlation.
    """
    p = urllib.parse.urlparse(oob_url if "://" in oob_url else f"https://{oob_url}")
    scheme = p.scheme or "https"
    host = p.hostname or oob_url
    netloc = f"{token}.{host}"
    if p.port:
        netloc += f":{p.port}"
    return urllib.parse.urlunparse((scheme, netloc, f"/{token}", "", "", ""))


def _oob_token(run_id: str, tool_name: str) -> str:
    """A DNS-label-safe correlation token."""
    safe_tool = re.sub(r"[^a-z0-9]", "", tool_name.lower())[:10]
    return f"s{run_id[:8]}{safe_tool}"


class CanaryServer:
    """Loopback HTTP listener that records which token paths were requested."""

    def __init__(self) -> None:
        self.hits: list[str] = []
        self._httpd: ThreadingHTTPServer | None = None
        self.host = "127.0.0.1"
        self.port = 0

    def start(self) -> None:
        hits = self.hits

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a: object) -> None:
                return

            def do_GET(self) -> None:  # noqa: N802
                hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            do_POST = do_GET  # noqa: N815

        self._httpd = ThreadingHTTPServer((self.host, 0), Handler)
        self.port = self._httpd.server_address[1]
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def url_for(self, token: str) -> str:
        # No port is bound in a dry run, where the listener is never started.
        return f"http://{self.host}:{self.port or '<port>'}/{token}"

    def was_hit(self, token: str) -> bool:
        return any(token in h for h in self.hits)

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def _url_params(tool: Tool) -> list[str]:
    props = (tool.input_schema or {}).get("properties", {}) or {}
    params = [p for p in props if _URL_PARAM.search(p)]
    if not params and _FETCH_HINT.search(f"{tool.name} {tool.description}"):
        # Fall back to the first string param on tools that clearly fetch.
        params = tool.text_parameters[:1]
    return params


@register
class SSRFCheck(Check):
    id = "ssrf.oob_callback"
    name = "SSRF (out-of-band callback)"
    category = Category.SSRF
    description = "Confirm server-side request forgery on URL tools via a loopback OOB canary."
    active = True
    calls_tools = True

    def run(self, ctx: CheckContext) -> list[Finding]:
        candidates = [
            (tool, param)
            for tool in ctx.tools
            if (params := _url_params(tool)) and ctx.may_call(self, tool)
            for param in params
        ]
        if not candidates:
            return []

        # Remote targets cannot reach a loopback canary; use an external
        # out-of-band collaborator (interactsh / Burp Collaborator) instead.
        if ctx.target.oob_url:
            return self._run_external_oob(ctx, candidates)

        canary = CanaryServer()
        if not ctx.dry_run:
            canary.start()
        findings: list[Finding] = []
        try:
            for tool, param in candidates:
                token = f"ssrf-{ctx.run_id}-{tool.name[:10]}"
                payload_url = canary.url_for(token)
                with contextlib.suppress(Exception):
                    ctx.call_tool(self, tool, {param: payload_url})
                if ctx.dry_run:
                    continue
                # Give async fetchers a moment to call back.
                deadline = time.time() + _CALLBACK_WAIT
                while time.time() < deadline and not canary.was_hit(token):
                    time.sleep(0.05)
                if canary.was_hit(token):
                    findings.append(
                        self.finding(
                            ctx,
                            title=f"SSRF confirmed on tool '{tool.name}'",
                            severity=Severity.HIGH,
                            confidence=Confidence.CONFIRMED,
                            description=(
                                f"Tool '{tool.name}' fetched an operator-controlled URL supplied via "
                                f"'{param}', confirmed by an out-of-band callback to the canary "
                                f"listener. An attacker can coerce the server into making arbitrary "
                                f"outbound requests (internal services, cloud metadata, etc.)."
                            ),
                            remediation=(
                                "Validate and allow-list outbound destinations, block loopback / "
                                "link-local / private ranges and cloud metadata IPs, disable "
                                "redirects, and require explicit egress policy for fetch tools."
                            ),
                            location=f"{tool.name}.{param}",
                            evidence={"callback_url": payload_url, "parameter": param},
                            evidence_detail=ctx.evidence(
                                summary=f"Tool '{tool.name}' fetched the canary URL; the loopback "
                                        f"listener received a request for /{token}.",
                                method="tools/call", needle=token, payload=payload_url,
                                proof=f"out-of-band callback received: GET /{token}"),
                            cwe="CWE-918",
                            references=["https://cwe.mitre.org/data/definitions/918.html"],
                        )
                    )
        finally:
            canary.stop()
        return findings

    def _run_external_oob(self, ctx: CheckContext,
                          candidates: list[tuple[Tool, str]]) -> list[Finding]:
        """Send token-tagged payloads to an external collaborator.

        We cannot observe the callback ourselves (it lands on the operator's
        interactsh / Collaborator), so each delivered payload is reported as a
        TENTATIVE finding carrying the correlation token. The operator confirms
        SSRF by checking the collaborator for an interaction from that token.
        """
        oob_url = ctx.target.oob_url or ""
        findings: list[Finding] = []
        for tool, param in candidates:
            token = _oob_token(ctx.run_id, tool.name)
            payload_url = _oob_payload_url(oob_url, token)
            with contextlib.suppress(Exception):
                ctx.call_tool(self, tool, {param: payload_url})
            if ctx.dry_run:
                continue
            findings.append(
                self.finding(
                    ctx,
                    title=f"SSRF out-of-band probe delivered to tool '{tool.name}'",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.TENTATIVE,
                    description=(
                        f"An out-of-band payload was sent to tool '{tool.name}' via '{param}', "
                        f"pointing at your collaborator. If the server is vulnerable to SSRF it "
                        f"will contact the collaborator. Verify an interaction from token "
                        f"'{token}' on your collaborator to confirm; absence is not proof of "
                        f"safety (the callback may be blind or delayed)."
                    ),
                    remediation=(
                        "Validate and allow-list outbound destinations, block loopback / "
                        "link-local / private ranges and cloud metadata IPs, disable redirects, "
                        "and require explicit egress policy for fetch tools."
                    ),
                    location=f"{tool.name}.{param}",
                    evidence={"payload_url": payload_url, "parameter": param,
                              "correlation_token": token,
                              "verify": "check your interactsh / Burp Collaborator for this token"},
                    evidence_detail=ctx.evidence(
                        summary=f"An out-of-band payload was delivered to '{tool.name}'; "
                                f"confirmation is manual on your collaborator.",
                        method="tools/call", needle=token, payload=payload_url, proof=None),
                    cwe="CWE-918",
                    references=["https://cwe.mitre.org/data/definitions/918.html"],
                )
            )
        return findings
