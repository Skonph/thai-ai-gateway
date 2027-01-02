"""FastAPI application entrypoint for Thai Enterprise AI Security, Compliance & FinOps Gateway."""

import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from fastapi.responses import FileResponse

from . import __version__
from .api import create_admin_router, create_gateway_router
from .pipeline import GatewayPipeline
from .security.transport_guard import TransportGuardMiddleware

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(
    db_path: str | None = None,
    store: Any | None = None,
    provider_invoker: Any | None = None,
) -> FastAPI:
    if store is not None:
        pipeline = GatewayPipeline(store=store, provider_invoker=provider_invoker)
    else:
        resolved_db = db_path or os.getenv("GATEWAY_DB_PATH", "./data/gateway.db")
        pipeline = GatewayPipeline(db_path=resolved_db, provider_invoker=provider_invoker)

    app = FastAPI(
        title="Thai Enterprise AI Security, Compliance & FinOps Gateway",
        version=__version__,
        description="Customizable PII/PDPA Gateway, Thailand CCA B.E. 2560 & Criminal Code Sec. 112 Guardrails, Frontier Threat Packs, Resilient Ensembling & Observability.",
    )
    app.state.pipeline = pipeline
    app.add_middleware(TransportGuardMiddleware)

    app.include_router(create_gateway_router(pipeline))
    app.include_router(create_admin_router(pipeline))

    @app.get("/", include_in_schema=False)
    def admin_console():
        return FileResponse(STATIC_DIR / "admin.html")

    return app


app = create_app()
