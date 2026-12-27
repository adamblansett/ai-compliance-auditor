"""API routes for Phase 3 signed Compliance-to-Data-Governance DSAR handoffs."""

from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import Actor, get_current_actor, require_roles, resolve_settings
from app.core.metrics import ComplianceMetrics
from app.db.session import get_db
from app.handoffs.data_governance_dsar import (
    DsarHandoffDispatchRequest,
    DsarHandoffDispatchResponse,
    DsarHandoffLedger,
    dispatch_dsar_handoff,
    load_dsar_handoff_contract,
)

router = APIRouter(prefix="/handoffs", tags=["handoffs"])


def _get_metrics(request: Request) -> ComplianceMetrics:
    metrics = getattr(request.app.state, "metrics", None)
    if isinstance(metrics, ComplianceMetrics):
        return metrics
    created = ComplianceMetrics()
    request.app.state.metrics = created
    return created


def _get_ledger(request: Request) -> DsarHandoffLedger:
    ledger = getattr(request.app.state, "dsar_handoff_ledger", None)
    if isinstance(ledger, DsarHandoffLedger):
        return ledger
    created = DsarHandoffLedger()
    request.app.state.dsar_handoff_ledger = created
    return created


@router.get("/data-governance-dsar/contract")
async def get_data_governance_dsar_contract(
    _: Actor = Depends(get_current_actor),
) -> dict[str, Any]:
    """Return the canonical Phase 3 `compliance_dsar_triggered.v1.json` JSON Schema contract."""
    return load_dsar_handoff_contract()


@router.post(
    "/data-governance-dsar/dispatch",
    response_model=DsarHandoffDispatchResponse,
)
async def dispatch_data_governance_dsar(
    payload: DsarHandoffDispatchRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    actor: Actor = Depends(require_roles("auditor", "compliance_officer", "admin")),
) -> DsarHandoffDispatchResponse:
    """Validate, gate (409 legal hold / DPO HITL), sign, and dispatch a DSAR handoff."""
    settings = resolve_settings(request)
    metrics = _get_metrics(request)
    ledger = _get_ledger(request)
    http_client = getattr(request.app.state, "handoff_http_client", None)
    return await dispatch_dsar_handoff(
        db,
        request_payload=payload,
        settings=settings,
        metrics=metrics,
        ledger=ledger,
        actor=actor,
        http_client=http_client,
    )
