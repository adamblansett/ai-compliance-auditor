"""Thread-safe Prometheus metrics collector and text exposition renderer."""

from __future__ import annotations

import threading

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.db.models import AlertEvent, Control, DsarRequest, LegalHold
from app.evidence.chain import verify_audit_chain

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def _escape_label_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


class ComplianceMetrics:
    """In-memory Prometheus collector for DSAR handoffs and service telemetry."""

    DURATION_BUCKETS: tuple[float, ...] = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._dsar_handoffs: dict[tuple[str, str, str], int] = {}
        self._handoff_duration_buckets: dict[str, list[int]] = {}
        self._handoff_duration_sum: dict[str, float] = {}
        self._handoff_duration_count: dict[str, int] = {}

    def inc_dsar_handoff(
        self,
        *,
        request_type: str,
        jurisdiction: str,
        status: str,
    ) -> None:
        key = (request_type, jurisdiction, status)
        with self._lock:
            self._dsar_handoffs[key] = self._dsar_handoffs.get(key, 0) + 1

    def observe_dsar_handoff_duration(self, *, request_type: str, duration_seconds: float) -> None:
        duration = max(0.0, duration_seconds)
        with self._lock:
            buckets = self._handoff_duration_buckets.setdefault(
                request_type, [0] * len(self.DURATION_BUCKETS)
            )
            for idx, bound in enumerate(self.DURATION_BUCKETS):
                if duration <= bound:
                    buckets[idx] += 1
            self._handoff_duration_sum[request_type] = (
                self._handoff_duration_sum.get(request_type, 0.0) + duration
            )
            self._handoff_duration_count[request_type] = (
                self._handoff_duration_count.get(request_type, 0) + 1
            )

    def snapshot_handoffs(
        self,
    ) -> tuple[
        dict[tuple[str, str, str], int],
        dict[str, list[int]],
        dict[str, float],
        dict[str, int],
    ]:
        with self._lock:
            return (
                dict(self._dsar_handoffs),
                {k: list(v) for k, v in self._handoff_duration_buckets.items()},
                dict(self._handoff_duration_sum),
                dict(self._handoff_duration_count),
            )


async def render_prometheus_metrics(
    db: AsyncSession,
    *,
    settings: Settings,
    metrics: ComplianceMetrics,
) -> str:
    """Render Prometheus exposition format including DSAR handoff and audit-chain health."""
    audit_status = await verify_audit_chain(db)

    control_rows = (
        await db.execute(select(Control.status, func.count(Control.id)).group_by(Control.status))
    ).all()
    controls_by_status = {str(st): int(cnt) for st, cnt in control_rows}

    dsar_rows = (
        await db.execute(
            select(DsarRequest.status, func.count(DsarRequest.id)).group_by(DsarRequest.status)
        )
    ).all()
    dsars_by_status = {str(st): int(cnt) for st, cnt in dsar_rows}

    blocked_dsar_count = int(
        (
            await db.execute(
                select(func.count(DsarRequest.id)).where(DsarRequest.legal_hold_blocked.is_(True))
            )
        ).scalar_one()
        or 0
    )
    active_holds_count = int(
        (
            await db.execute(
                select(func.count(LegalHold.id)).where(LegalHold.status == "active")
            )
        ).scalar_one()
        or 0
    )
    open_alerts_count = int(
        (
            await db.execute(
                select(func.count(AlertEvent.id)).where(AlertEvent.status == "open")
            )
        ).scalar_one()
        or 0
    )

    handoffs, dur_buckets, dur_sum, dur_count = metrics.snapshot_handoffs()

    version = _escape_label_value(settings.app_version)
    service = _escape_label_value(settings.app_slug)
    env = _escape_label_value(settings.app_env)

    lines: list[str] = [
        "# HELP compliance_auditor_info Build and runtime metadata for AI Compliance Auditor.",
        "# TYPE compliance_auditor_info gauge",
        f'compliance_auditor_info{{service="{service}",version="{version}",environment="{env}"}} 1',
        "# HELP compliance_auditor_up Service availability gauge (1=up).",
        "# TYPE compliance_auditor_up gauge",
        f'compliance_auditor_up{{service="{service}"}} 1',
        "# HELP compliance_auditor_audit_chain_valid Audit chain integrity (1=valid, 0=tampered).",
        "# TYPE compliance_auditor_audit_chain_valid gauge",
        f"compliance_auditor_audit_chain_valid {1 if audit_status.valid else 0}",
        "# HELP compliance_auditor_audit_chain_events_total Total SHA-256 audit chain events.",
        "# TYPE compliance_auditor_audit_chain_events_total gauge",
        f"compliance_auditor_audit_chain_events_total {audit_status.total_events}",
        "# HELP compliance_auditor_dsar_legal_hold_blocked DSARs blocked by active legal holds.",
        "# TYPE compliance_auditor_dsar_legal_hold_blocked gauge",
        f"compliance_auditor_dsar_legal_hold_blocked {blocked_dsar_count}",
        "# HELP compliance_auditor_active_legal_holds Active legal holds blocking erasure.",
        "# TYPE compliance_auditor_active_legal_holds gauge",
        f"compliance_auditor_active_legal_holds {active_holds_count}",
        "# HELP compliance_auditor_open_alerts Currently open compliance drift alerts.",
        "# TYPE compliance_auditor_open_alerts gauge",
        f"compliance_auditor_open_alerts {open_alerts_count}",
        "# HELP compliance_auditor_controls_total Tracked compliance controls grouped by status.",
        "# TYPE compliance_auditor_controls_total gauge",
    ]
    for st, cnt in sorted(controls_by_status.items()):
        escaped = _escape_label_value(st)
        lines.append(f'compliance_auditor_controls_total{{status="{escaped}"}} {cnt}')

    lines.extend(
        [
            "# HELP compliance_auditor_dsars_total Tracked DSAR requests grouped by status.",
            "# TYPE compliance_auditor_dsars_total gauge",
        ]
    )
    for st, cnt in sorted(dsars_by_status.items()):
        lines.append(f'compliance_auditor_dsars_total{{status="{_escape_label_value(st)}"}} {cnt}')

    lines.extend(
        [
            "# HELP compliance_auditor_dsar_handoffs_total Signed DSAR handoffs emitted or gated.",
            "# TYPE compliance_auditor_dsar_handoffs_total counter",
        ]
    )
    for (req_type, jurisdiction, st), cnt in sorted(handoffs.items()):
        lines.append(
            "compliance_auditor_dsar_handoffs_total{"
            f'request_type="{_escape_label_value(req_type)}",'
            f'jurisdiction="{_escape_label_value(jurisdiction)}",'
            f'status="{_escape_label_value(st)}"'
            f"}} {cnt}"
        )

    lines.extend(
        [
            "# HELP compliance_auditor_dsar_handoff_duration_seconds DSAR handoff latency.",
            "# TYPE compliance_auditor_dsar_handoff_duration_seconds histogram",
        ]
    )
    for req_type in sorted(dur_count.keys()):
        escaped_type = _escape_label_value(req_type)
        buckets = dur_buckets[req_type]
        for idx, bound in enumerate(metrics.DURATION_BUCKETS):
            lines.append(
                "compliance_auditor_dsar_handoff_duration_seconds_bucket{"
                f'request_type="{escaped_type}",le="{bound}"}} {buckets[idx]}'
            )
        total_cnt = dur_count[req_type]
        lines.append(
            "compliance_auditor_dsar_handoff_duration_seconds_bucket{"
            f'request_type="{escaped_type}",le="+Inf"}} {total_cnt}'
        )
        lines.append(
            "compliance_auditor_dsar_handoff_duration_seconds_sum{"
            f'request_type="{escaped_type}"}} {dur_sum[req_type]:.6f}'
        )
        lines.append(
            "compliance_auditor_dsar_handoff_duration_seconds_count{"
            f'request_type="{escaped_type}"}} {total_cnt}'
        )

    return "\n".join(lines) + "\n"
