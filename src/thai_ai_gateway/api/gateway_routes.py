"""OpenAI-compatible Inference & Health Endpoints."""

import os
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from ..pipeline import GatewayPipeline, GatewayPipelineError


class ChatMessageIn(BaseModel):
    role: str
    content: str


class RagChunkIn(BaseModel):
    doc_id: str = ""
    source: str = ""
    content: str = ""
    score: float = 1.0


class ChatCompletionsRequest(BaseModel):
    model: str = "auto"
    messages: List[ChatMessageIn]
    system_prompt: str = ""
    rag_chunks: List[RagChunkIn] = Field(default_factory=list)
    acl_groups: Optional[List[str]] = None
    classification: str = "general"
    temperature: float = 0.2
    max_tokens: int = 700
    cache_control: Optional[str] = None
    routing_strategy: Optional[str] = None
    routing_objective: Optional[str] = None
    prompt_template_id: Optional[str] = None
    template_vars: Optional[Dict[str, Any]] = None
    require_citations: bool = False
    quality_mode: Optional[str] = None
    response_schema: Optional[Dict[str, Any]] = None


class McpAuthorizeRequest(BaseModel):
    server_name: str
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    approval_id: Optional[str] = None
    claimed_roles: Optional[List[str]] = None


class McpToolCallRequest(McpAuthorizeRequest):
    simulated_output: Optional[Any] = None


def create_gateway_router(pipeline: GatewayPipeline) -> APIRouter:
    router = APIRouter()

    @router.get("/health")
    def health() -> Dict[str, str]:
        return {"status": "ok", "service": "thai-ai-gateway"}

    @router.get("/ready")
    def ready() -> Dict[str, Any]:
        # Verify SQLite connectivity cleanly
        ous = pipeline.store.list_ous()
        return {"status": "ready", "ous_configured": len(ous)}

    @router.get("/metrics", response_class=PlainTextResponse)
    def prometheus_metrics(x_admin_key: str = Header(default="")) -> PlainTextResponse:
        require_auth = os.getenv("METRICS_REQUIRE_ADMIN_KEY", "true").strip().lower() in ("1", "true", "yes")
        if require_auth:
            expected = os.getenv("ADMIN_API_KEY", "tgw-admin-change-me-in-prod")
            if not x_admin_key or x_admin_key != expected:
                raise HTTPException(status_code=401, detail="Invalid or missing X-Admin-Key for /metrics")
        return PlainTextResponse(
            content=pipeline.monitor.render_prometheus_metrics(),
            media_type="text/plain; version=0.0.4",
        )

    @router.get("/v1/models")
    def list_models() -> Dict[str, Any]:
        models = [
            {"id": m_id, "object": "model", "owned_by": meta["provider"], "tier": meta["tier"]}
            for m_id, meta in pipeline.pricing.models.items()
        ]
        models.insert(0, {"id": "auto", "object": "model", "owned_by": "thai-ai-gateway", "tier": "policy-routed"})
        return {"object": "list", "data": models}

    @router.post("/v1/chat/completions")
    def chat_completions(
        req: ChatCompletionsRequest,
        request: Request,
        authorization: str = Header(default=""),
    ) -> Dict[str, Any]:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        try:
            return pipeline.process_chat(
                authorization_header=authorization,
                messages=[{"role": m.role, "content": m.content} for m in req.messages],
                system_prompt=req.system_prompt,
                rag_chunks=[c.model_dump() for c in req.rag_chunks],
                acl_groups=req.acl_groups,
                classification=req.classification,
                requested_model=req.model,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                cache_control=req.cache_control,
                routing_strategy=req.routing_strategy,
                routing_objective=req.routing_objective,
                prompt_template_id=req.prompt_template_id,
                template_vars=req.template_vars,
                require_citations=req.require_citations,
                quality_mode=req.quality_mode,
                response_schema=req.response_schema,
                source_ip=client_ip,
                endpoint="/v1/chat/completions",
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @router.post("/v1/mcp/authorize")
    def mcp_authorize(
        req: McpAuthorizeRequest,
        request: Request,
        authorization: str = Header(default=""),
        x_caller_roles: str = Header(default=""),
    ) -> Dict[str, Any]:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        header_roles = [r.strip() for r in x_caller_roles.split(",") if r.strip()] if x_caller_roles else None
        roles = req.claimed_roles or header_roles
        try:
            return pipeline.authorize_mcp_tool(
                authorization_header=authorization,
                server_name=req.server_name,
                tool_name=req.tool_name,
                arguments=req.arguments,
                approval_id=req.approval_id,
                claimed_roles=roles,
                source_ip=client_ip,
                endpoint="/v1/mcp/authorize",
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @router.post("/v1/mcp/tools/call")
    def mcp_tools_call(
        req: McpToolCallRequest,
        request: Request,
        authorization: str = Header(default=""),
        x_caller_roles: str = Header(default=""),
    ) -> Dict[str, Any]:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        header_roles = [r.strip() for r in x_caller_roles.split(",") if r.strip()] if x_caller_roles else None
        roles = req.claimed_roles or header_roles
        try:
            return pipeline.call_mcp_tool(
                authorization_header=authorization,
                server_name=req.server_name,
                tool_name=req.tool_name,
                arguments=req.arguments,
                approval_id=req.approval_id,
                claimed_roles=roles,
                simulated_output=req.simulated_output,
                enforce_simulation_gate=True,
                source_ip=client_ip,
                endpoint="/v1/mcp/tools/call",
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    return router
