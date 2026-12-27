import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from httpx import ASGITransport, AsyncClient
from jsonschema import Draft202012Validator, FormatChecker

from app.handoffs.data_governance_dsar import (
    _FALLBACK_CONTRACT_SCHEMA,
    WORKFORCE_SIGNATURE_HEADER,
    WORKFORCE_TIMESTAMP_HEADER,
    InvalidWorkforceSignatureError,
    MissingWorkforceSignatureError,
    ReplayWindowError,
    build_workforce_headers,
    load_dsar_handoff_contract,
    resolve_contract_path,
    verify_workforce_signature,
)
from tests.conftest import AUDITOR_HEADERS, OFFICER_HEADERS, VIEWER_HEADERS, make_test_app

_TEST_WORKFORCE_SECRET = "phase3-workforce-signing-secret-at-least-32-bytes"


def _iso_future(days: int = 25) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat().replace("+00:00", "Z")


def _dpo_approval(
    *,
    approver_id: str = "dpo.priya@acme.org",
    approver_role: str = "dpo",
    ticket_id: str = "HITL-DPO-2026-01",
) -> dict[str, Any]:
    return {
        "approver_id": approver_id,
        "approver_role": approver_role,
        "approved_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "ticket_id": ticket_id,
        "rationale": "Verified subject identity and confirmed no active legal hold.",
    }


@pytest.mark.asyncio
async def test_dsar_contract_schema_parity_and_health_version(tmp_path: Path) -> None:
    contract_path = resolve_contract_path()
    assert contract_path is not None
    assert contract_path.name == "compliance_dsar_triggered.v1.json"

    disk_schema = json.loads(contract_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(disk_schema)
    assert disk_schema == load_dsar_handoff_contract()
    assert disk_schema == _FALLBACK_CONTRACT_SCHEMA

    test_app = make_test_app(tmp_path)
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        health = await client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["version"] == "1.1.0"

        contract_resp = await client.get(
            "/api/v1/handoffs/data-governance-dsar/contract",
            headers=VIEWER_HEADERS,
        )
        assert contract_resp.status_code == 200
        assert contract_resp.json() == disk_schema


def test_hmac_timestamp_signing_and_replay_verification() -> None:
    raw_body = b'{"event_type":"compliance.dsar.triggered.v1","delivery_id":"dlv-12345678"}'
    now_ts = 1_770_000_000
    headers = build_workforce_headers(raw_body, _TEST_WORKFORCE_SECRET, timestamp=now_ts)

    assert WORKFORCE_TIMESTAMP_HEADER in headers
    assert headers[WORKFORCE_TIMESTAMP_HEADER] == str(now_ts)
    assert headers[WORKFORCE_SIGNATURE_HEADER].startswith("v1=")

    verified_ts = verify_workforce_signature(
        raw_body,
        _TEST_WORKFORCE_SECRET,
        headers[WORKFORCE_TIMESTAMP_HEADER],
        headers[WORKFORCE_SIGNATURE_HEADER],
        now=now_ts + 45,
    )
    assert verified_ts == now_ts

    # Tampered body fails constant-time digest check
    with pytest.raises(InvalidWorkforceSignatureError):
        verify_workforce_signature(
            raw_body + b" ",
            _TEST_WORKFORCE_SECRET,
            headers[WORKFORCE_TIMESTAMP_HEADER],
            headers[WORKFORCE_SIGNATURE_HEADER],
            now=now_ts,
        )

    # Wrong secret fails verification
    with pytest.raises(InvalidWorkforceSignatureError):
        verify_workforce_signature(
            raw_body,
            "different-signing-secret-that-must-fail-32bytes",
            headers[WORKFORCE_TIMESTAMP_HEADER],
            headers[WORKFORCE_SIGNATURE_HEADER],
            now=now_ts,
        )

    # Stale timestamp outside 300s replay window fails
    with pytest.raises(ReplayWindowError):
        verify_workforce_signature(
            raw_body,
            _TEST_WORKFORCE_SECRET,
            headers[WORKFORCE_TIMESTAMP_HEADER],
            headers[WORKFORCE_SIGNATURE_HEADER],
            now=now_ts + 301,
        )

    # Missing or malformed headers fail
    with pytest.raises(MissingWorkforceSignatureError):
        verify_workforce_signature(raw_body, _TEST_WORKFORCE_SECRET, None, None, now=now_ts)

    with pytest.raises(InvalidWorkforceSignatureError):
        verify_workforce_signature(
            raw_body,
            _TEST_WORKFORCE_SECRET,
            str(now_ts),
            "sha256=deadbeef",
            now=now_ts,
        )


@pytest.mark.asyncio
async def test_dsar_handoff_ssrf_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    test_app = make_test_app(
        tmp_path,
        workforce_handoff_signing_secret=_TEST_WORKFORCE_SECRET,
        allow_private_handoff_targets=False,
    )
    transport = ASGITransport(app=test_app)

    base_payload = {
        "dsar_id": "DSAR-20260011",
        "subject_email": "alice.subject@example.org",
        "jurisdiction": "GDPR",
        "request_type": "access",
        "target_datastores": ["crm_postgres", "analytics_warehouse"],
        "sla_due_at": _iso_future(20),
        "identity_verified": True,
    }

    blocked_urls = [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://127.0.0.1:8080/api/v1/handoffs",
        "http://localhost:9000/handoffs",
        "http://10.0.0.15:8000/handoffs",
        "http://192.168.1.42/handoffs",
        "ftp://governance.example.com/handoffs",
        "https://user:secret@governance.example.com/handoffs",
    ]

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        for idx, bad_url in enumerate(blocked_urls):
            resp = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    **base_payload,
                    "delivery_id": f"dlv-ssrf-test-{idx:04d}",
                    "correlation_id": f"corr-ssrf-{idx:04d}",
                    "target_url": bad_url,
                },
            )
            assert resp.status_code == 400, (
                f"Expected SSRF 400 for {bad_url}, got {resp.status_code}"
            )

        # DNS rebinding / hostname resolving to private RFC1918 IP must also be blocked
        def _fake_getaddrinfo(host: str, port: int) -> list[Any]:
            return [(2, 1, 6, "", ("10.20.30.40", port))]

        monkeypatch.setattr(
            "app.handoffs.data_governance_dsar.socket.getaddrinfo",
            _fake_getaddrinfo,
        )
        dns_blocked = await client.post(
            "/api/v1/handoffs/data-governance-dsar/dispatch",
            headers=OFFICER_HEADERS,
            json={
                **base_payload,
                "delivery_id": "dlv-ssrf-dns-0001",
                "correlation_id": "corr-ssrf-dns-0001",
                "target_url": "https://rebind.example.com/api/v1/handoffs",
            },
        )
        assert dns_blocked.status_code == 400
        assert "Blocked SSRF" in dns_blocked.json()["detail"]


@pytest.mark.asyncio
async def test_dsar_erasure_409_legal_hold_and_dpo_hitl_gating(tmp_path: Path) -> None:
    test_app = make_test_app(
        tmp_path,
        workforce_handoff_signing_secret=_TEST_WORKFORCE_SECRET,
    )
    captured_requests: list[httpx.Request] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        captured_requests.append(request)
        verify_workforce_signature(
            request.content,
            _TEST_WORKFORCE_SECRET,
            request.headers.get(WORKFORCE_TIMESTAMP_HEADER),
            request.headers.get(WORKFORCE_SIGNATURE_HEADER),
        )
        return httpx.Response(
            200,
            json={"accepted": True, "workflow": "compliance-to-governance"},
        )

    mock_client = httpx.AsyncClient(transport=httpx.MockTransport(_mock_handler))
    test_app.state.handoff_http_client = mock_client

    transport = ASGITransport(app=test_app)
    try:
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Explicit legal_hold=True blocks erasure with 409 Conflict
            explicit_hold_resp = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_id": "DSAR-20260101",
                    "subject_email": "litigation@example.org",
                    "jurisdiction": "GDPR",
                    "request_type": "erasure",
                    "target_datastores": ["billing_ledger"],
                    "legal_hold": True,
                    "approval": _dpo_approval(),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert explicit_hold_resp.status_code == 409
            assert explicit_hold_resp.json()["detail"]["code"] == "legal_hold_blocked"
            assert (
                explicit_hold_resp.json()["detail"]["policy_rule"]
                == "DSAR_ERASURE_LEGAL_HOLD_BLOCKED"
            )

            # 2. DB-backed legal hold blocks erasure DSAR record dispatch with 409 Conflict
            hold_resp = await client.post(
                "/api/v1/privacy/legal-holds",
                headers=OFFICER_HEADERS,
                json={
                    "title": "Q4 Regulatory Preservation Order",
                    "matter_reference": "MATTER-2026-409",
                    "custodian_scope": ["erasure.user@example.org"],
                    "systems_scope": ["billing_ledger", "crm_postgres"],
                    "reason": "Pending regulatory subpoena.",
                },
            )
            assert hold_resp.status_code == 201
            hold_id = hold_resp.json()["id"]

            dsar_resp = await client.post(
                "/api/v1/privacy/dsars",
                headers=AUDITOR_HEADERS,
                json={
                    "request_type": "erasure",
                    "regulation": "GDPR",
                    "subject_email": "erasure.user@example.org",
                    "data_systems": ["billing_ledger"],
                    "notes": "Right to be forgotten request.",
                },
            )
            assert dsar_resp.status_code == 201
            dsar_record_id = dsar_resp.json()["id"]

            db_hold_blocked = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "approval": _dpo_approval(),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert db_hold_blocked.status_code == 409
            assert db_hold_blocked.json()["detail"]["code"] == "legal_hold_blocked"
            assert len(db_hold_blocked.json()["detail"]["blocking_holds"]) == 1

            # Release legal hold -> now erasure proceeds to DPO HITL gate
            rel_resp = await client.post(
                f"/api/v1/privacy/legal-holds/{hold_id}/release",
                headers=OFFICER_HEADERS,
                json={"reason": "Subpoena resolved by counsel."},
            )
            assert rel_resp.status_code == 200

            # 3. Missing DPO approval on erasure -> HTTP 409 HITL gate
            no_dpo = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert no_dpo.status_code == 409
            assert no_dpo.json()["detail"]["code"] == "hitl_approval_required"
            assert no_dpo.json()["detail"]["required_role"] == "dpo"

            # 4. Non-DPO approver role -> HTTP 409 HITL gate
            wrong_role = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "approval": _dpo_approval(approver_role="auditor"),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert wrong_role.status_code == 409

            # 5. Segregation of Duties violation (approver_id == initiator_id) -> HTTP 409
            sod_violation = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "initiator_id": "dpo.priya@acme.org",
                    "approval": _dpo_approval(approver_id="dpo.priya@acme.org"),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert sod_violation.status_code == 409
            assert "Segregation of Duties" in sod_violation.json()["detail"]["reason"]
            assert len(captured_requests) == 0

            # 6. Independent DPO approval succeeds, signs wire bytes, validates against schema
            approved = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "delivery_id": "dlv-erasure-approved-001",
                    "correlation_id": "corr-erasure-approved-001",
                    "approval": _dpo_approval(),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert approved.status_code == 200
            body = approved.json()
            assert body["delivery_status"] == "dispatched"
            assert body["idempotent_replay"] is False
            assert body["upstream_status_code"] == 200
            assert body["signed_headers"][WORKFORCE_SIGNATURE_HEADER].startswith("v1=")
            assert len(captured_requests) == 1

            # Verify event conforms strictly to Draft 2020-12 contract schema
            validator = Draft202012Validator(
                load_dsar_handoff_contract(), format_checker=FormatChecker()
            )
            assert list(validator.iter_errors(body["event"])) == []

            # 7. Idempotent replay by delivery_id and by correlation_id does NOT re-dispatch
            replay_by_delivery = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "delivery_id": "dlv-erasure-approved-001",
                    "correlation_id": "corr-different-999",
                    "approval": _dpo_approval(),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert replay_by_delivery.status_code == 200
            assert replay_by_delivery.json()["idempotent_replay"] is True
            assert len(captured_requests) == 1

            replay_by_corr = await client.post(
                "/api/v1/handoffs/data-governance-dsar/dispatch",
                headers=OFFICER_HEADERS,
                json={
                    "dsar_record_id": dsar_record_id,
                    "delivery_id": "dlv-brand-new-002",
                    "correlation_id": "corr-erasure-approved-001",
                    "approval": _dpo_approval(),
                    "target_url": "https://governance.example.com/api/v1/handoffs",
                },
            )
            assert replay_by_corr.status_code == 200
            assert replay_by_corr.json()["idempotent_replay"] is True
            assert len(captured_requests) == 1

            # Audit chain remains cryptographically valid after all handoffs & blocks
            chain_verify = await client.get(
                "/api/v1/evidence/audit-events/verify", headers=VIEWER_HEADERS
            )
            assert chain_verify.status_code == 200
            assert chain_verify.json()["valid"] is True
    finally:
        await mock_client.aclose()


@pytest.mark.asyncio
async def test_prometheus_metrics_endpoint_and_rate_limit_exemption(tmp_path: Path) -> None:
    test_app = make_test_app(
        tmp_path,
        rate_limit_enabled=True,
        rate_limit_requests_per_minute=2,
        workforce_handoff_signing_secret=_TEST_WORKFORCE_SECRET,
    )
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Dispatch one dry-run access DSAR handoff and one 409-blocked erasure handoff
        ok_handoff = await client.post(
            "/api/v1/handoffs/data-governance-dsar/dispatch",
            headers=OFFICER_HEADERS,
            json={
                "dsar_id": "DSAR-20260777",
                "subject_email": "access.user@example.org",
                "jurisdiction": "CCPA",
                "request_type": "access",
                "target_datastores": ["crm_postgres"],
                "dry_run": True,
            },
        )
        assert ok_handoff.status_code == 200
        assert ok_handoff.json()["delivery_status"] == "dry_run_signed"

        blocked_handoff = await client.post(
            "/api/v1/handoffs/data-governance-dsar/dispatch",
            headers=OFFICER_HEADERS,
            json={
                "dsar_id": "DSAR-20260778",
                "subject_email": "erasure.blocked@example.org",
                "jurisdiction": "GDPR",
                "request_type": "erasure",
                "target_datastores": ["billing_ledger"],
                "legal_hold": True,
            },
        )
        assert blocked_handoff.status_code == 409

        # Exhaust rate limit (2 req/min) on API routes
        limited = await client.get("/api/v1/controls", headers=OFFICER_HEADERS)
        assert limited.status_code == 429

        # Root /metrics MUST bypass rate limiting and expose Prometheus gauges & counters
        for _ in range(3):
            metrics_resp = await client.get("/metrics", headers=OFFICER_HEADERS)
            assert metrics_resp.status_code == 200
            assert "text/plain" in metrics_resp.headers["content-type"]
            text = metrics_resp.text
            assert 'compliance_auditor_info{service="ai-compliance-auditor",version="1.1.0"' in text
            assert "compliance_auditor_audit_chain_valid 1" in text
            assert "compliance_auditor_audit_chain_events_total" in text
            assert "compliance_auditor_dsar_legal_hold_blocked" in text
            assert "compliance_auditor_active_legal_holds" in text
            assert (
                'compliance_auditor_dsar_handoffs_total{request_type="access",'
                'jurisdiction="CCPA",status="dry_run_signed"} 1' in text
            )
            assert (
                'compliance_auditor_dsar_handoffs_total{request_type="erasure",'
                'jurisdiction="GDPR",status="legal_hold_blocked"} 1' in text
            )
