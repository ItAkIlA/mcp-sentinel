"""Self-contained HTML report generator (single file, no external assets)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, select_autoescape

from mcp_sentinel.models import CallStatus, Evidence, ScanResult, Severity

_SEV_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#b45309",
    "low": "#1d4ed8",
    "info": "#374151",
}

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MCP Sentinel Report - {{ target }}</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         margin: 0; background: #0b0f14; color: #e6edf3; line-height: 1.5; }
  .wrap { max-width: 1000px; margin: 0 auto; padding: 32px 20px 80px; }
  h1 { font-size: 1.6rem; margin: 0 0 4px; }
  .sub { color: #8b949e; font-size: .9rem; margin-bottom: 24px; }
  .cards { display: flex; flex-wrap: wrap; gap: 10px; margin: 20px 0 28px; }
  .card { flex: 1 1 120px; background: #11161d; border: 1px solid #1f2630; border-radius: 10px;
          padding: 14px; text-align: center; }
  .card .n { font-size: 1.8rem; font-weight: 700; }
  .card .l { font-size: .72rem; text-transform: uppercase; letter-spacing: .06em; color: #8b949e; }
  .finding { background: #11161d; border: 1px solid #1f2630; border-left-width: 5px;
             border-radius: 8px; padding: 16px 18px; margin: 12px 0; }
  .finding h3 { margin: 0 0 6px; font-size: 1.05rem; }
  .badges { margin: 6px 0 10px; }
  .badge { display: inline-block; font-size: .7rem; font-weight: 600; padding: 2px 8px;
           border-radius: 999px; margin-right: 6px; text-transform: uppercase; letter-spacing: .04em; }
  .meta { color: #8b949e; font-size: .82rem; margin: 6px 0; }
  .rem { background: #0d1b14; border: 1px solid #14301f; border-radius: 6px; padding: 8px 10px;
         margin-top: 8px; font-size: .9rem; }
  pre { background: #0b0f14; border: 1px solid #1f2630; border-radius: 6px; padding: 10px;
        overflow-x: auto; font-size: .78rem; color: #c9d4df; }
  a { color: #58a6ff; }
  .muted { color: #6e7681; }
  footer { margin-top: 40px; color: #6e7681; font-size: .78rem; }
  .sevdot { display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:6px;}
  details.proof { margin-top: 10px; }
  details.proof > summary { cursor: pointer; color: #c9d4df; font-size: .85rem; font-weight: 600; }
  .exch { border-left: 2px solid #1f2630; padding-left: 10px; margin: 10px 0; }
  .lbl { color: #8b949e; font-size: .72rem; text-transform: uppercase; letter-spacing: .05em;
         margin: 8px 0 2px; }
  table.calls { width: 100%; border-collapse: collapse; font-size: .8rem; margin-top: 8px; }
  table.calls th, table.calls td { text-align: left; vertical-align: top; padding: 4px 8px;
         border-bottom: 1px solid #1f2630; }
  table.calls td:nth-child(3) { word-break: break-all; }
</style>
</head>
<body>
<div class="wrap">
  <h1>MCP Sentinel &mdash; Security Assessment</h1>
  <div class="sub">
    Target: <strong>{{ target }}</strong> &middot;
    {{ transport }} &middot;
    generated {{ generated }} &middot;
    mcp-sentinel v{{ version }}
  </div>

  {% if not dry_run %}
  <div class="cards">
    {% for sev, n in counts.items() %}
    <div class="card" style="border-top:3px solid {{ colors[sev] }}">
      <div class="n">{{ n }}</div>
      <div class="l">{{ sev }}</div>
    </div>
    {% endfor %}
  </div>
  {% endif %}

  {% if dry_run %}
    <p class="muted"><strong>Dry run.</strong> The server was only asked what it offers: no check
    was run and no tool was called. The calls below are what a scan would send.</p>
  {% elif authorized %}
    <p class="muted">Active checks enabled (target attested as authorized).</p>
  {% else %}
    <p class="muted">Passive checks only &mdash; target was not marked authorized, so active
    (intrusive) checks were skipped.</p>
  {% endif %}

  {% if errors %}
  <div class="finding" style="border-left-color:#b45309">
    <h3>Scan notes</h3>
    {% for e in errors %}<div class="meta">{{ e }}</div>{% endfor %}
  </div>
  {% endif %}

  {% if calls or not_called %}
  <h2>{{ "Planned tool calls" if dry_run else "Tool calls" }} ({{ calls|length }})</h2>
  {% if not_called %}
  <div class="finding" style="border-left-color:#b45309">
    <h3>{{ "Tools that would not be tested" if dry_run else "Tools not tested" }}</h3>
    {% for tool, why in not_called.items() %}
    <div class="meta"><code>{{ tool }}</code> &mdash; {{ why }}</div>
    {% endfor %}
  </div>
  {% endif %}
  {% if calls %}
  <details><summary class="muted">Every tool call the active checks {{ "would send" if dry_run else "sent" }}</summary>
  <table class="calls">
    <tr><th>Tool</th><th>Check</th><th>Arguments</th><th>Exchange</th></tr>
    {% for c in calls %}
    <tr><td><code>{{ c.tool }}</code></td><td>{{ c.check_id }}</td>
      <td><code>{{ c.arguments|tojson }}</code></td>
      <td>{{ c.exchange_id or "" }}{% if c.error %} {{ c.error }}{% endif %}</td></tr>
    {% endfor %}
  </table>
  </details>
  {% endif %}
  {% endif %}

  {% if not dry_run %}<h2>Findings ({{ findings|length }})</h2>{% endif %}
  {% if not findings and not dry_run %}
    <p class="muted">No findings.</p>
  {% endif %}
  {% for f in findings %}
  <div class="finding" style="border-left-color: {{ colors[f.severity.value] }}">
    <h3>{{ f.title }}</h3>
    <div class="badges">
      <span class="badge" style="background:{{ colors[f.severity.value] }};color:#fff">{{ f.severity.value }}</span>
      <span class="badge" style="background:#1f2630;color:#c9d4df">{{ f.confidence.value }}</span>
      <span class="badge" style="background:#1f2630;color:#c9d4df">{{ f.category.value }}</span>
      {% if f.cwe %}<span class="badge" style="background:#1f2630;color:#c9d4df">{{ f.cwe }}</span>{% endif %}
    </div>
    {% if f.location %}<div class="meta">Location: <code>{{ f.location }}</code></div>{% endif %}
    <div class="meta">Check: <code>{{ f.check_id }}</code></div>
    <p>{{ f.description }}</p>
    <div class="rem"><strong>Remediation.</strong> {{ f.remediation }}</div>
    {% if f.evidence_view %}
    <details class="proof">
      <summary>Proof &mdash; {{ f.evidence_view.summary }}</summary>
      {% if f.evidence_view.payload %}<div class="lbl">Payload sent</div>
        <pre>{{ f.evidence_view.payload }}</pre>{% endif %}
      {% if f.evidence_view.proof %}<div class="lbl">Proof in response</div>
        <pre>{{ f.evidence_view.proof }}</pre>{% endif %}
      {% for ex in f.evidence_view.exchanges %}
      <div class="exch">
        <div class="lbl">Exchange {{ ex.id }} &middot; {{ ex.transport }} {{ ex.method }}{% if ex.http_status %} &middot; HTTP {{ ex.http_status }}{% endif %}</div>
        <div class="lbl">Request</div><pre>{{ ex.request_pretty }}</pre>
        {% if ex.headers_line %}<div class="meta">Request headers: <code>{{ ex.headers_line }}</code></div>{% endif %}
        {% if ex.response_pretty %}<div class="lbl">Response</div><pre>{{ ex.response_pretty }}</pre>{% endif %}
        {% if not ex.response_pretty and ex.error %}<div class="meta">Transport error: {{ ex.error }}</div>{% endif %}
      </div>
      {% else %}
      <div class="meta muted">Observation is not a single request/response.</div>
      {% endfor %}
    </details>{% endif %}
    {% if f.evidence %}<details><summary class="muted">Raw evidence</summary>
      <pre>{{ f.evidence_json }}</pre></details>{% endif %}
    {% if f.references %}<div class="meta">References:
      {% for r in f.references %}<a href="{{ r }}">{{ r }}</a>{% if not loop.last %}, {% endif %}{% endfor %}
    </div>{% endif %}
  </div>
  {% endfor %}

  <footer>
    Generated by MCP Sentinel. Findings are evidence for review, not a guarantee of
    exploitability. Active testing must only be performed against authorized targets.
  </footer>
</div>
</body>
</html>
"""


def _pretty_json(text: str | None) -> str:
    """Pretty-print a JSON body for display; leave non-JSON text untouched."""
    if not text:
        return ""
    try:
        return json.dumps(json.loads(text), indent=2)
    except (ValueError, TypeError):
        return text


def _as_text(value: object) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else json.dumps(value, default=str)


def _evidence_view(evidence: Evidence | None) -> dict | None:
    """Flatten an Evidence model into display-ready strings (already redacted)."""
    if evidence is None:
        return None
    return {
        "summary": evidence.summary,
        "payload": _as_text(evidence.payload),
        "proof": evidence.proof or "",
        "exchanges": [
            {
                "id": ex.get("id", ""),
                "transport": ex.get("transport", ""),
                "method": (ex.get("request") or {}).get("method", ""),
                "http_status": ex.get("http_status"),
                "request_pretty": json.dumps(ex.get("request"), indent=2, default=str),
                "headers_line": ", ".join(
                    f"{k}: {v}" for k, v in (ex.get("request_headers") or {}).items()),
                "response_pretty": _pretty_json(ex.get("response_body")),
                "error": ex.get("error") or "",
            }
            for ex in evidence.exchanges
        ],
    }


def render_html(result: ScanResult) -> str:
    result = result.redacted()
    env = Environment(autoescape=select_autoescape(["html", "xml"]))
    tmpl = env.from_string(_TEMPLATE)

    # Order findings by severity (critical first), stable within a bucket.
    order = {s: i for i, s in enumerate([
        Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO
    ])}
    findings = sorted(result.findings, key=lambda f: order[f.severity])

    # Attach a pretty evidence json string each finding can render.
    class _F:
        def __init__(self, f):
            self.__dict__.update(f.__dict__)
            self.severity = f.severity
            self.confidence = f.confidence
            self.category = f.category
            self.evidence_json = json.dumps(f.evidence, indent=2, default=str) if f.evidence else ""
            self.evidence_view = _evidence_view(f.evidence_detail)

    return tmpl.render(
        target=result.target.name,
        transport=result.target.transport.value,
        version=result.version,
        generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
        counts=result.severity_counts(),
        colors=_SEV_COLOR,
        findings=[_F(f) for f in findings],
        authorized=result.target.authorized,
        dry_run=result.dry_run,
        errors=result.errors,
        calls=[c for c in result.tool_calls if c.status is not CallStatus.REFUSED],
        not_called=result.tools_not_called(),
    )


def write_html_report(result: ScanResult, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(result), encoding="utf-8")
    return path
