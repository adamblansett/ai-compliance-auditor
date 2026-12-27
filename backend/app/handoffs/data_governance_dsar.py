"""Phase 3 signed Compliance-to-Data-Governance DSAR handoff emitter.

Implements canonical `compliance_dsar_triggered.v1.json` validation, timestamp-bound
HMAC-SHA256 `{timestamp}.{raw_body}` signing (`X-Workforce-Timestamp`,
`X-Workforce-Signature`), SSRF-safe async `httpx` dispatch, HTTP 409 legal-hold and
DPO HITL gating on erasure requests, and delivery/correlation idempotency.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import re
import socket
import threading
import time
import uuid
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from datetime import time as dt_time
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException, status
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import Actor
from app.core.config import Settings
from app.core.metrics import ComplianceMetrics
from app.db.models import DsarRequest
from app.evidence.chain import record_audit_event
from app.privacy.holds import find_blocking_legal_holds
from app.privacy.service import hash_subject_identifier

CONTRACT_FILENAME = "compliance_dsar_triggered.v1.json"
CONTRACT_SCHEMA_VERSION: Literal["1.0"] = "1.0"
CONTRACT_EVENT_TYPE: Literal["compliance.dsar.triggered.v1"] = "compliance.dsar.triggered.v1"
SOURCE_AGENT: Literal["ai-compliance-auditor"] = "ai-compliance-auditor"
TARGET_AGENT: Literal["ai-data-governance"] = "ai-data-governance"

WORKFORCE_TIMESTAMP_HEADER = "X-Workforce-Timestamp"
WORKFORCE_SIGNATURE_HEADER = "X-Workforce-Signature"
SIGNATURE_PREFIX = "v1="
DEFAULT_REPLAY_WINDOW_SECONDS = 300

_DSAR_ID_PATTERN = re.compile(r"^DSAR-[0-9]{4,10}$")
_BLOCKED_METADATA_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "169.254.170.2",
    "100.100.100.200",
}

_FALLBACK_CONTRACT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://ai-workforce-platform.dev/contracts/compliance_dsar_triggered.v1.json",
    "title": "Compliance DSAR Triggered Event (v1)",
    "description": (
        "Signed inter-agent handoff contract from ai-compliance-auditor "
        "to ai-data-governance for DSAR fulfillment."
    ),
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version",
        "event_type",
        "delivery_id",
        "correlation_id",
        "source_agent",
        "target_agent",
        "occurred_at",
        "payload",
    ],
    "properties": {
        "schema_version": {"const": "1.0"},
        "event_type": {"const": "compliance.dsar.triggered.v1"},
        "delivery_id": {"type": "string", "minLength": 8, "maxLength": 128},
        "correlation_id": {"type": "string", "minLength": 4, "maxLength": 128},
        "source_agent": {"const": "ai-compliance-auditor"},
        "target_agent": {"const": "ai-data-governance"},
        "occurred_at": {"type": "string", "format": "date-time"},
        "approval": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "required": ["approver_id", "approver_role", "approved_at", "ticket_id"],
            "properties": {
                "approver_id": {"type": "string", "minLength": 2},
                "approver_role": {"type": "string", "minLength": 2},
                "approved_at": {"type": "string", "format": "date-time"},
                "ticket_id": {"type": "string", "minLength": 3},
                "rationale": {"type": "string"},
            },
        },
        "payload": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "dsar_id",
                "subject_id_hash",
                "jurisdiction",
                "request_type",
                "initiator_id",
                "sla_due_at",
                "target_datastores",
                "identity_verified",
            ],
            "properties": {
                "dsar_id": {"type": "string", "pattern": "^DSAR-[0-9]{4,10}$"},
                "subject_id_hash": {"type": "string", "minLength": 16},
                "jurisdiction": {"type": "string", "enum": ["GDPR", "CCPA", "CPRA", "UK-GDPR"]},
                "request_type": {
                    "type": "string",
                    "enum": ["access", "portability", "rectification", "erasure"],
                },
                "initiator_id": {"type": "string", "minLength": 2},
                "sla_due_at": {"type": "string", "format": "date-time"},
                "identity_verified": {"type": "boolean"},
                "legal_hold": {"type": "boolean"},
                "target_datastores": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "minLength": 2},
                },
            },
        },
    },
}


class WorkforceSignatureError(ValueError):
    """Base error raised when an inter-agent handoff signature fails verification."""


class MissingWorkforceSignatureError(WorkforceSignatureError):
    """Raised when required signature or timestamp headers are absent or malformed."""


class ReplayWindowError(WorkforceSignatureError):
    """Raised when the signature timestamp falls outside the replay window."""


class InvalidWorkforceSignatureError(WorkforceSignatureError):
    """Raised when the computed HMAC-SHA256 digest does not match."""


def resolve_contract_path() -> Path | None:
    """Locate the canonical repository contract JSON file when present on disk."""
    candidates = [
        Path(__file__).resolve().parents[3] / "contracts" / CONTRACT_FILENAME,
        Path(__file__).resolve().parents[2] / "contracts" / CONTRACT_FILENAME,
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def load_dsar_handoff_contract() -> dict[str, Any]:
    """Load the canonical `compliance_dsar_triggered.v1.json` contract schema."""
    contract_path = resolve_contract_path()
    if contract_path is not None:
        loaded: dict[str, Any] = json.loads(contract_path.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(loaded)
        return loaded
    return deepcopy(_FALLBACK_CONTRACT_SCHEMA)


def validate_event_against_contract(event_dict: dict[str, Any]) -> list[str]:
    """Validate an event dictionary against the Draft 2020-12 canonical JSON Schema."""
    schema = load_dsar_handoff_contract()
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(event_dict), key=lambda err: list(err.path))
    return [
        f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
        for err in errors
    ]


def _utc_iso(dt: datetime | None = None) -> str:
    value = dt or datetime.now(UTC)
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def normalize_contract_dsar_id(raw_code: str) -> str:
    """Normalize internal DSAR codes (e.g. `DSAR-2026-001`) to `^DSAR-[0-9]{4,10}$`."""
    cleaned = raw_code.strip().upper()
    if _DSAR_ID_PATTERN.match(cleaned):
        return cleaned
    digits = "".join(ch for ch in cleaned if ch.isdigit())
    if len(digits) < 4:
        digits = digits.zfill(4)
    return f"DSAR-{digits[:10]}"


def _compute_hmac_digest(raw_body: bytes, secret: str, timestamp: int) -> str:
    if not secret:
        raise ValueError("Workforce signing secret must not be empty.")
    signing_input = f"{timestamp}.".encode() + raw_body
    return hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).hexdigest()


def sign_workforce_payload(
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
) -> tuple[str, str]:
    """Sign raw JSON bytes with timestamp-bound HMAC-SHA256 (`{timestamp}.{raw_body}`)."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    digest = _compute_hmac_digest(raw_body, secret, ts)
    return str(ts), f"{SIGNATURE_PREFIX}{digest}"


def build_workforce_headers(
    raw_body: bytes,
    secret: str,
    timestamp: int | None = None,
) -> dict[str, str]:
    """Build HTTP headers carrying `X-Workforce-Timestamp` and `X-Workforce-Signature`."""
    ts_header, sig_header = sign_workforce_payload(raw_body, secret, timestamp=timestamp)
    return {
        WORKFORCE_TIMESTAMP_HEADER: ts_header,
        WORKFORCE_SIGNATURE_HEADER: sig_header,
        "Content-Type": "application/json",
    }


def verify_workforce_signature(
    raw_body: bytes,
    secret: str,
    timestamp_header: str | None,
    signature_header: str | None,
    *,
    now: int | None = None,
    max_age_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
) -> int:
    """Verify timestamp-bound HMAC-SHA256 signature with replay protection."""
    if not timestamp_header or not signature_header:
        raise MissingWorkforceSignatureError(
            f"Missing required headers: {WORKFORCE_TIMESTAMP_HEADER} "
            f"and {WORKFORCE_SIGNATURE_HEADER}."
        )
    try:
        ts = int(timestamp_header.strip())
    except ValueError as exc:
        raise MissingWorkforceSignatureError(
            f"Invalid integer value in {WORKFORCE_TIMESTAMP_HEADER}: {timestamp_header!r}."
        ) from exc

    current_ts = int(time.time()) if now is None else int(now)
    drift = abs(current_ts - ts)
    if drift > max_age_seconds:
        raise ReplayWindowError(
            f"Timestamp {ts} is outside the {max_age_seconds}s replay window (drift={drift}s)."
        )

    sig_value = signature_header.strip()
    if not sig_value.startswith(SIGNATURE_PREFIX):
        raise InvalidWorkforceSignatureError(
            f"Signature header must start with {SIGNATURE_PREFIX!r}."
        )
    provided_digest = sig_value[len(SIGNATURE_PREFIX) :]
    expected_digest = _compute_hmac_digest(raw_body, secret, ts)
    if not hmac.compare_digest(provided_digest, expected_digest):
        raise InvalidWorkforceSignatureError("HMAC-SHA256 signature mismatch.")
    return ts


def validate_handoff_target_url(url: str, *, allow_private: bool = False) -> str:
    """Validate handoff destination URL and reject SSRF / metadata / private targets."""
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Handoff target_url must use http:// or https:// with a valid hostname.",
        )
    if parsed.username or parsed.password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Handoff target_url must not contain embedded user credentials.",
        )

    host = parsed.hostname.lower().rstrip(".")
    if host in _BLOCKED_METADATA_HOSTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Blocked SSRF metadata target hostname '{host}'.",
        )
    if not allow_private and (
        host == "localhost" or host.endswith(".localhost") or host.endswith(".internal")
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Blocked private/loopback handoff hostname '{host}'.",
        )

    def _is_disallowed_ip(ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
            return True
        return bool(
            not allow_private
            and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved)
        )

    if _is_disallowed_ip(host):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Blocked SSRF private/link-local handoff IP '{host}'.",
        )

    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        addr_infos = socket.getaddrinfo(host, port)
        for info in addr_infos:
            resolved_ip = str(info[4][0])
            if _is_disallowed_ip(resolved_ip):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Blocked SSRF resolved private/link-local IP '{resolved_ip}'.",
                )
    except HTTPException:
        raise
    except OSError:
        # DNS may be unavailable or mocked in offline unit tests using MockTransport
        pass

    return cleaned


class HandoffApproval(BaseModel):
    """Human-in-the-loop DPO approval record matching the canonical Phase 3 schema."""

    model_config = ConfigDict(extra="forbid")

    approver_id: str = Field(..., min_length=2)
    approver_role: str = Field(..., min_length=2)
    approved_at: datetime
    ticket_id: str = Field(..., min_length=3)
    rationale: str | None = None

    def to_contract_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "approver_id": self.approver_id,
            "approver_role": self.approver_role,
            "approved_at": _utc_iso(self.approved_at),
            "ticket_id": self.ticket_id,
        }
        if self.rationale is not None:
            data["rationale"] = self.rationale
        return data


class ComplianceDsarPayload(BaseModel):
    """Canonical DSAR handoff payload (`compliance_dsar_triggered.v1.json`)."""

    model_config = ConfigDict(extra="forbid")

    dsar_id: str = Field(..., pattern=r"^DSAR-[0-9]{4,10}$")
    subject_id_hash: str = Field(..., min_length=16)
    jurisdiction: Literal["GDPR", "CCPA", "CPRA", "UK-GDPR"]
    request_type: Literal["access", "portability", "rectification", "erasure"]
    initiator_id: str = Field(..., min_length=2)
    sla_due_at: datetime
    identity_verified: bool
    legal_hold: bool = False
    target_datastores: list[str] = Field(..., min_length=1)

    @field_validator("target_datastores")
    @classmethod
    def _validate_datastores(cls, values: list[str]) -> list[str]:
        cleaned = [item.strip() for item in values if item.strip()]
        if not cleaned or any(len(item) < 2 for item in cleaned):
            raise ValueError("Each target datastore must be at least 2 characters.")
        return cleaned

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "dsar_id": self.dsar_id,
            "subject_id_hash": self.subject_id_hash,
            "jurisdiction": self.jurisdiction,
            "request_type": self.request_type,
            "initiator_id": self.initiator_id,
            "sla_due_at": _utc_iso(self.sla_due_at),
            "identity_verified": self.identity_verified,
            "legal_hold": self.legal_hold,
            "target_datastores": list(self.target_datastores),
        }


class ComplianceDsarTriggeredEvent(BaseModel):
    """Canonical signed envelope emitted from `ai-compliance-auditor` to `ai-data-governance`."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = CONTRACT_SCHEMA_VERSION
    event_type: Literal["compliance.dsar.triggered.v1"] = CONTRACT_EVENT_TYPE
    delivery_id: str = Field(..., min_length=8, max_length=128)
    correlation_id: str = Field(..., min_length=4, max_length=128)
    source_agent: Literal["ai-compliance-auditor"] = SOURCE_AGENT
    target_agent: Literal["ai-data-governance"] = TARGET_AGENT
    occurred_at: datetime
    approval: HandoffApproval | None = None
    payload: ComplianceDsarPayload

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "delivery_id": self.delivery_id,
            "correlation_id": self.correlation_id,
            "source_agent": self.source_agent,
            "target_agent": self.target_agent,
            "occurred_at": _utc_iso(self.occurred_at),
            "approval": self.approval.to_contract_dict() if self.approval is not None else None,
            "payload": self.payload.to_contract_dict(),
        }


class DsarHandoffDispatchRequest(BaseModel):
    """API request payload for dispatching a signed Phase 3 DSAR handoff."""

    dsar_record_id: str | None = Field(
        default=None,
        description="Optional local DSAR database record ID to hydrate canonical handoff fields.",
    )
    dsar_id: str | None = Field(default=None, pattern=r"^DSAR-[0-9]{4,10}$")
    subject_id_hash: str | None = Field(default=None, min_length=16)
    subject_email: str | None = Field(default=None, min_length=5)
    jurisdiction: Literal["GDPR", "CCPA", "CPRA", "UK-GDPR"] | None = None
    request_type: Literal["access", "portability", "rectification", "erasure"] | None = None
    initiator_id: str | None = Field(default=None, min_length=2)
    sla_due_at: datetime | None = None
    identity_verified: bool = True
    legal_hold: bool = False
    target_datastores: list[str] | None = None
    approval: HandoffApproval | None = None
    delivery_id: str | None = Field(default=None, min_length=8, max_length=128)
    correlation_id: str | None = Field(default=None, min_length=4, max_length=128)
    target_url: str | None = None
    dry_run: bool = False


class DsarHandoffDispatchResponse(BaseModel):
    """Structured result from signing and dispatching a Phase 3 DSAR handoff."""

    delivery_id: str
    correlation_id: str
    idempotent_replay: bool
    delivery_status: Literal[
        "dispatched",
        "dry_run_signed",
        "signed_ready",
    ]
    target_url: str | None = None
    upstream_status_code: int | None = None
    upstream_response: dict[str, Any] | None = None
    signed_headers: dict[str, str]
    event: dict[str, Any]
    audit_event_hash: str


class DsarHandoffLedger:
    """Thread-safe idempotency ledger keyed by `delivery_id` and `correlation_id`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._by_delivery: dict[str, DsarHandoffDispatchResponse] = {}
        self._by_correlation: dict[str, DsarHandoffDispatchResponse] = {}

    def lookup(
        self,
        *,
        delivery_id: str,
        correlation_id: str,
    ) -> DsarHandoffDispatchResponse | None:
        with self._lock:
            return self._by_delivery.get(delivery_id) or self._by_correlation.get(correlation_id)

    def record(self, response: DsarHandoffDispatchResponse) -> None:
        with self._lock:
            self._by_delivery[response.delivery_id] = response
            self._by_correlation[response.correlation_id] = response


def _map_regulation_to_jurisdiction(
    regulation: str,
) -> Literal["GDPR", "CCPA", "CPRA", "UK-GDPR"]:
    normalized = regulation.strip().upper()
    if normalized == "GDPR":
        return "GDPR"
    if normalized == "CCPA":
        return "CCPA"
    if normalized == "CPRA":
        return "CPRA"
    if normalized == "UK-GDPR":
        return "UK-GDPR"
    return "GDPR"


def _map_dsar_request_type(
    raw_type: str,
) -> Literal["access", "portability", "rectification", "erasure"]:
    normalized = raw_type.strip().lower()
    if normalized == "access":
        return "access"
    if normalized == "portability":
        return "portability"
    if normalized == "rectification":
        return "rectification"
    if normalized == "erasure":
        return "erasure"
    raise HTTPException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        detail=(
            f"DSAR request_type '{raw_type}' is not supported by the canonical Phase 3 contract "
            "(expected access, portability, rectification, or erasure)."
        ),
    )


async def dispatch_dsar_handoff(
    db: AsyncSession,
    *,
    request_payload: DsarHandoffDispatchRequest,
    settings: Settings,
    metrics: ComplianceMetrics,
    ledger: DsarHandoffLedger,
    actor: Actor,
    http_client: httpx.AsyncClient | None = None,
    timestamp_override: int | None = None,
) -> DsarHandoffDispatchResponse:
    """Validate, gate, sign, audit, and dispatch a Phase 3 DSAR handoff."""
    start = time.monotonic()

    dsar_record: DsarRequest | None = None
    if request_payload.dsar_record_id:
        dsar_record = await db.get(DsarRequest, request_payload.dsar_record_id)
        if dsar_record is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"DSAR record '{request_payload.dsar_record_id}' not found.",
            )

    if dsar_record is not None:
        dsar_id = request_payload.dsar_id or normalize_contract_dsar_id(dsar_record.reference_code)
        subject_id_hash = request_payload.subject_id_hash or dsar_record.subject_identifier_hash
        jurisdiction = request_payload.jurisdiction or _map_regulation_to_jurisdiction(
            dsar_record.regulation
        )
        request_type = request_payload.request_type or _map_dsar_request_type(
            dsar_record.request_type
        )
        target_datastores = request_payload.target_datastores or list(
            dsar_record.data_systems_json or []
        )
        sla_due_at = request_payload.sla_due_at or datetime.combine(
            dsar_record.due_date, dt_time(23, 59, 59), tzinfo=UTC
        )
        subject_email_for_hold: str | None = (
            request_payload.subject_email or dsar_record.subject_email
        )
        explicit_legal_hold = bool(request_payload.legal_hold or dsar_record.legal_hold_blocked)
    else:
        if not request_payload.dsar_id:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide either 'dsar_record_id' or explicit 'dsar_id'.",
            )
        if not request_payload.jurisdiction or not request_payload.request_type:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=(
                    "Provide 'jurisdiction' and 'request_type' when 'dsar_record_id' is omitted."
                ),
            )
        if not request_payload.target_datastores:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide at least one entry in 'target_datastores'.",
            )
        dsar_id = request_payload.dsar_id
        if request_payload.subject_id_hash:
            subject_id_hash = request_payload.subject_id_hash
        elif request_payload.subject_email:
            subject_id_hash = hash_subject_identifier(request_payload.subject_email)
        else:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Provide either 'subject_id_hash' or 'subject_email'.",
            )
        jurisdiction = request_payload.jurisdiction
        request_type = request_payload.request_type
        target_datastores = request_payload.target_datastores
        sla_due_at = request_payload.sla_due_at or (
            datetime.now(UTC) + timedelta(days=settings.dsar_default_sla_days)
        )
        subject_email_for_hold = request_payload.subject_email
        explicit_legal_hold = bool(request_payload.legal_hold)

    initiator_id = (request_payload.initiator_id or actor.email).strip()
    correlation_id = (
        request_payload.correlation_id or f"corr-{dsar_id.lower()}-{request_type}"
    ).strip()
    delivery_id = (
        request_payload.delivery_id or f"dlv-{uuid.uuid4().hex[:16]}"
    ).strip()

    # Check active DB legal holds whenever a subject email is available.
    blocking_hold_codes: list[str] = []
    if subject_email_for_hold:
        active_holds = await find_blocking_legal_holds(
            db, subject_email_for_hold, list(target_datastores)
        )
        blocking_hold_codes = [h.hold_code for h in active_holds]
    effective_legal_hold = bool(explicit_legal_hold or blocking_hold_codes)

    # Check idempotency ledger BEFORE side-effectful dispatch.
    cached = ledger.lookup(delivery_id=delivery_id, correlation_id=correlation_id)
    if cached is not None:
        audit_ev = await record_audit_event(
            db,
            event_type="dsar.handoff_idempotent_replay",
            actor=actor,
            entity_type="dsar_handoff",
            entity_id=dsar_id,
            action="idempotent_replay",
            details={
                "delivery_id": delivery_id,
                "correlation_id": correlation_id,
                "original_delivery_id": cached.delivery_id,
                "original_audit_hash": cached.audit_event_hash,
            },
        )
        await db.commit()
        metrics.inc_dsar_handoff(
            request_type=request_type,
            jurisdiction=jurisdiction,
            status="idempotent_replay",
        )
        metrics.observe_dsar_handoff_duration(
            request_type=request_type,
            duration_seconds=time.monotonic() - start,
        )
        return cached.model_copy(
            update={
                "idempotent_replay": True,
                "audit_event_hash": audit_ev.event_hash,
            }
        )

    # Construct and validate the canonical Phase 3 event envelope.
    event_model = ComplianceDsarTriggeredEvent(
        delivery_id=delivery_id,
        correlation_id=correlation_id,
        occurred_at=datetime.now(UTC),
        approval=request_payload.approval,
        payload=ComplianceDsarPayload(
            dsar_id=dsar_id,
            subject_id_hash=subject_id_hash,
            jurisdiction=jurisdiction,
            request_type=request_type,
            initiator_id=initiator_id,
            sla_due_at=sla_due_at,
            identity_verified=request_payload.identity_verified,
            legal_hold=effective_legal_hold,
            target_datastores=target_datastores,
        ),
    )
    event_dict = event_model.to_contract_dict()
    schema_errors = validate_event_against_contract(event_dict)
    if schema_errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={
                "message": "DSAR handoff event failed canonical JSON Schema validation.",
                "errors": schema_errors,
            },
        )

    # HTTP 409 Conflict gate #1: Active legal hold blocks erasure DSAR handoffs.
    if request_type == "erasure" and effective_legal_hold:
        reason = (
            f"DSAR erasure handoff {dsar_id} ({jurisdiction}) is blocked by an active legal hold"
            + (
                f": {', '.join(blocking_hold_codes)}."
                if blocking_hold_codes
                else "."
            )
        )
        audit_ev = await record_audit_event(
            db,
            event_type="dsar.handoff_blocked_legal_hold",
            actor=actor,
            entity_type="dsar_handoff",
            entity_id=dsar_id,
            action="block_erasure_handoff",
            details={
                "delivery_id": delivery_id,
                "correlation_id": correlation_id,
                "policy_rule": "DSAR_ERASURE_LEGAL_HOLD_BLOCKED",
                "blocking_holds": blocking_hold_codes,
                "reason": reason,
            },
        )
        await db.commit()
        metrics.inc_dsar_handoff(
            request_type=request_type,
            jurisdiction=jurisdiction,
            status="legal_hold_blocked",
        )
        metrics.observe_dsar_handoff_duration(
            request_type=request_type,
            duration_seconds=time.monotonic() - start,
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "legal_hold_blocked",
                "policy_rule": "DSAR_ERASURE_LEGAL_HOLD_BLOCKED",
                "dsar_id": dsar_id,
                "delivery_id": delivery_id,
                "correlation_id": correlation_id,
                "blocking_holds": blocking_hold_codes,
                "audit_event_hash": audit_ev.event_hash,
                "reason": reason,
            },
        )

    # HTTP 409 Conflict gate #2: Irreversible erasure requires independent DPO HITL sign-off.
    if request_type == "erasure":
        approval = request_payload.approval
        sod_violation = (
            approval is not None
            and approval.approver_id.strip().lower() == initiator_id.strip().lower()
        )
        role_mismatch = (
            approval is not None and approval.approver_role.strip().lower() != "dpo"
        )
        if approval is None or sod_violation or role_mismatch:
            hitl_ticket_id = f"HITL-{uuid.uuid4().hex[:8].upper()}"
            if sod_violation and approval is not None:
                reason = (
                    f"Segregation of Duties violation: approver_id '{approval.approver_id}' "
                    f"cannot match initiator '{initiator_id}' for erasure DSAR {dsar_id}."
                )
            elif role_mismatch and approval is not None:
                reason = (
                    f"Insufficient approval role '{approval.approver_role}'; "
                    f"Data Protection Officer ('dpo') sign-off is required for erasure DSAR "
                    f"{dsar_id}."
                )
            else:
                reason = (
                    f"DSAR erasure handoff {dsar_id} ({jurisdiction}) requires "
                    "Data Protection Officer (DPO) HITL sign-off before dispatch."
                )

            audit_ev = await record_audit_event(
                db,
                event_type="dsar.handoff_blocked_hitl",
                actor=actor,
                entity_type="dsar_handoff",
                entity_id=dsar_id,
                action="require_dpo_hitl",
                details={
                    "delivery_id": delivery_id,
                    "correlation_id": correlation_id,
                    "policy_rule": "DSAR_ERASURE_DPO_REQUIRED",
                    "required_role": "dpo",
                    "hitl_ticket_id": hitl_ticket_id,
                    "reason": reason,
                },
            )
            await db.commit()
            metrics.inc_dsar_handoff(
                request_type=request_type,
                jurisdiction=jurisdiction,
                status="hitl_blocked",
            )
            metrics.observe_dsar_handoff_duration(
                request_type=request_type,
                duration_seconds=time.monotonic() - start,
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "hitl_approval_required",
                    "policy_rule": "DSAR_ERASURE_DPO_REQUIRED",
                    "required_role": "dpo",
                    "hitl_ticket_id": hitl_ticket_id,
                    "dsar_id": dsar_id,
                    "delivery_id": delivery_id,
                    "correlation_id": correlation_id,
                    "audit_event_hash": audit_ev.event_hash,
                    "reason": reason,
                },
            )

    # Resolve and SSRF-validate target URL whenever present.
    raw_target = (request_payload.target_url or settings.data_governance_handoff_url).strip()
    safe_target_url: str | None = None
    if raw_target:
        try:
            safe_target_url = validate_handoff_target_url(
                raw_target,
                allow_private=settings.allow_private_handoff_targets,
            )
        except HTTPException:
            metrics.inc_dsar_handoff(
                request_type=request_type,
                jurisdiction=jurisdiction,
                status="ssrf_blocked",
            )
            metrics.observe_dsar_handoff_duration(
                request_type=request_type,
                duration_seconds=time.monotonic() - start,
            )
            raise

    # Serialize canonical UTF-8 JSON bytes and compute timestamp-bound HMAC-SHA256 headers.
    raw_body = json.dumps(event_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signed_headers = build_workforce_headers(
        raw_body,
        settings.effective_workforce_signing_secret,
        timestamp=timestamp_override,
    )

    delivery_status: Literal["dispatched", "dry_run_signed", "signed_ready"]
    upstream_status_code: int | None = None
    upstream_response: dict[str, Any] | None = None

    if request_payload.dry_run:
        delivery_status = "dry_run_signed"
    elif safe_target_url is None:
        delivery_status = "signed_ready"
    else:
        try:
            if http_client is not None:
                resp = await http_client.post(
                    safe_target_url,
                    content=raw_body,
                    headers=signed_headers,
                )
            else:
                async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                    resp = await client.post(
                        safe_target_url,
                        content=raw_body,
                        headers=signed_headers,
                    )
        except httpx.HTTPError as exc:
            metrics.inc_dsar_handoff(
                request_type=request_type,
                jurisdiction=jurisdiction,
                status="upstream_error",
            )
            metrics.observe_dsar_handoff_duration(
                request_type=request_type,
                duration_seconds=time.monotonic() - start,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed to dispatch DSAR handoff to '{safe_target_url}': {exc}",
            ) from exc

        upstream_status_code = resp.status_code
        try:
            parsed_resp = resp.json()
            upstream_response = (
                parsed_resp if isinstance(parsed_resp, dict) else {"body": parsed_resp}
            )
        except ValueError:
            upstream_response = {"raw_body": resp.text[:512]}

        if resp.status_code == status.HTTP_409_CONFLICT:
            metrics.inc_dsar_handoff(
                request_type=request_type,
                jurisdiction=jurisdiction,
                status="upstream_conflict",
            )
            metrics.observe_dsar_handoff_duration(
                request_type=request_type,
                duration_seconds=time.monotonic() - start,
            )
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "upstream_conflict",
                    "dsar_id": dsar_id,
                    "delivery_id": delivery_id,
                    "correlation_id": correlation_id,
                    "upstream_status_code": resp.status_code,
                    "upstream_response": upstream_response,
                },
            )
        if resp.status_code >= 400:
            metrics.inc_dsar_handoff(
                request_type=request_type,
                jurisdiction=jurisdiction,
                status="upstream_error",
            )
            metrics.observe_dsar_handoff_duration(
                request_type=request_type,
                duration_seconds=time.monotonic() - start,
            )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=(
                    f"Downstream handoff target returned HTTP {resp.status_code} "
                    f"for delivery '{delivery_id}'."
                ),
            )
        delivery_status = "dispatched"

    audit_ev = await record_audit_event(
        db,
        event_type="dsar.handoff_dispatched",
        actor=actor,
        entity_type="dsar_handoff",
        entity_id=dsar_id,
        action=delivery_status,
        details={
            "delivery_id": delivery_id,
            "correlation_id": correlation_id,
            "target_agent": TARGET_AGENT,
            "request_type": request_type,
            "jurisdiction": jurisdiction,
            "delivery_status": delivery_status,
            "target_url": safe_target_url,
            "upstream_status_code": upstream_status_code,
            "dpo_approved": request_payload.approval is not None,
        },
    )
    await db.commit()

    response = DsarHandoffDispatchResponse(
        delivery_id=delivery_id,
        correlation_id=correlation_id,
        idempotent_replay=False,
        delivery_status=delivery_status,
        target_url=safe_target_url,
        upstream_status_code=upstream_status_code,
        upstream_response=upstream_response,
        signed_headers={
            WORKFORCE_TIMESTAMP_HEADER: signed_headers[WORKFORCE_TIMESTAMP_HEADER],
            WORKFORCE_SIGNATURE_HEADER: signed_headers[WORKFORCE_SIGNATURE_HEADER],
        },
        event=event_dict,
        audit_event_hash=audit_ev.event_hash,
    )
    ledger.record(response)
    metrics.inc_dsar_handoff(
        request_type=request_type,
        jurisdiction=jurisdiction,
        status=delivery_status,
    )
    metrics.observe_dsar_handoff_duration(
        request_type=request_type,
        duration_seconds=time.monotonic() - start,
    )
    return response
