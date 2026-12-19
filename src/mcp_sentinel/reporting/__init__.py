"""Report generators for scan results."""

from mcp_sentinel.reporting.html_report import write_html_report
from mcp_sentinel.reporting.json_report import write_json_report

__all__ = ["write_json_report", "write_html_report"]
