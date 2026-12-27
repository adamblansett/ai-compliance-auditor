import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.v1.router import api_v1_router
from app.core.auth import Actor
from app.core.config import Settings, get_settings, validate_production_security
from app.core.metrics import (
    PROMETHEUS_CONTENT_TYPE,
    ComplianceMetrics,
    render_prometheus_metrics,
)
from app.core.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from app.core.telemetry import TelemetryMiddleware
from app.db.session import build_engine, build_session_factory, ensure_db_initialized, get_db
from app.handoffs.data_governance_dsar import DsarHandoffLedger
from app.llm.router import LLMRouter
from app.seed.demo_data import seed_demo_dataset


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    await ensure_db_initialized(application)
    cfg: Settings = application.state.settings
    if cfg.seed_demo_data:
        async with application.state.session_factory() as session:
            await seed_demo_dataset(
                session,
                llm_router=application.state.llm_router,
                settings=cfg,
                actor=Actor(
                    email="system-seed@acme-compliance.local",
                    role="admin",
                    auth_method="lifespan",
                ),
                reset=False,
            )
    try:
        yield
    finally:
        await application.state.db_engine.dispose()


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application."""
    cfg = settings_override or get_settings()
    validate_production_security(cfg)

    engine = build_engine(cfg.database_url)
    session_factory = build_session_factory(engine)

    application = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Open-source, self-hosted AI compliance and regulatory auditor for SOC 2, "
            "HIPAA, and GDPR data governance checks, policy scanning, signed Phase 3 DSAR "
            "handoffs, and audit trail compilation."
        ),
        lifespan=_lifespan,
    )
    application.state.settings = cfg
    application.state.db_engine = engine
    application.state.session_factory = session_factory
    application.state.db_init_lock = asyncio.Lock()
    application.state.db_initialized = False
    application.state.llm_router = LLMRouter(cfg)
    application.state.metrics = ComplianceMetrics()
    application.state.dsar_handoff_ledger = DsarHandoffLedger()

    @application.get("/metrics", include_in_schema=False)
    async def prometheus_metrics(
        request: Request,
        db: AsyncSession = Depends(get_db),
    ) -> PlainTextResponse:
        """Expose Prometheus text exposition metrics for DSAR handoffs and audit-chain health."""
        body = await render_prometheus_metrics(
            db,
            settings=request.app.state.settings,
            metrics=request.app.state.metrics,
        )
        return PlainTextResponse(content=body, media_type=PROMETHEUS_CONTENT_TYPE)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.add_middleware(RateLimitMiddleware, settings=cfg)
    application.add_middleware(SecurityHeadersMiddleware, settings=cfg)
    application.add_middleware(TelemetryMiddleware, settings=cfg)
    application.include_router(api_v1_router, prefix=cfg.api_v1_prefix)
    return application


app = create_app()
