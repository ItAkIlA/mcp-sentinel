"""JSON report generator.

Emits a machine-readable report suitable for CI gating, diffing between runs,
or ingestion by other tooling. The schema is the serialized
:class:`~mcp_sentinel.models.ScanResult` plus a small ``summary`` block.

Schema 1.1 adds ``evidence_detail`` to each finding: the payload sent, the
response field that proves it, and redacted snapshots of the JSON-RPC
exchange(s) it came from.

Schema 1.2 adds the call trace: ``result.tool_calls`` lists every tool call the
active checks sent and every tool they were refused, and ``summary.tool_calls``
sums it up. ``target.allow_active_tools`` is what the operator allowed. In a dry
run (``dry_run``), the calls are planned ones and there are no findings.
"""

from __future__ import annotations

import json
from pathlib import Path

from mcp_sentinel.models import ScanResult


def build_report_dict(result: ScanResult) -> dict:
    result = result.redacted()
    return {
        "schema_version": "1.2",
        "summary": {
            "target": result.target.name,
            "highest_severity": result.highest_severity.value if result.highest_severity else None,
            "total_findings": len(result.findings),
            "severity_counts": result.severity_counts(),
            "checks_run": [cr.check_id for cr in result.check_results if not cr.skipped_reason],
            "checks_skipped": {
                cr.check_id: cr.skipped_reason
                for cr in result.check_results
                if cr.skipped_reason
            },
            "dry_run": result.dry_run,
            "tool_calls": {
                "per_tool": result.calls_per_tool(),
                "not_called": result.tools_not_called(),
            },
            "errors": result.errors,
        },
        "result": json.loads(result.model_dump_json()),
    }


def write_json_report(result: ScanResult, path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(build_report_dict(result), indent=2, default=str), encoding="utf-8")
    return path
