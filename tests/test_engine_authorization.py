"""The authorization gate: active checks must not run on unauthorized targets."""

from __future__ import annotations

from lab.servers import vulnerable_server


def test_active_checks_skipped_without_authorization(serve, run_scan):
    target = serve(vulnerable_server.build(), authorized=False, name="unauth")
    res = run_scan(target)

    skipped = {cr.check_id for cr in res.check_results if cr.skipped_reason}
    # Active checks are skipped.
    assert "ssrf.oob_callback" in skipped
    assert "prompt_injection.direct" in skipped
    assert "auth.enforcement" in skipped
    # Passive checks still run.
    ran = {cr.check_id for cr in res.check_results if not cr.skipped_reason}
    assert "discovery.enumerate" in ran
    assert "sensitive_data.exposure" in ran
    # No SSRF finding could have been produced.
    assert all(f.check_id != "ssrf.oob_callback" for f in res.findings)


def test_passive_only_flag(serve, run_scan):
    target = serve(vulnerable_server.build(), authorized=True, name="auth")
    res = run_scan(target, passive=True)
    active_ids = {"ssrf.oob_callback", "prompt_injection.direct", "auth.enforcement"}
    assert active_ids.isdisjoint({cr.check_id for cr in res.check_results})
