"""OpenAI-compatible Inference & Health Endpoints."""

import json
import os
import uuid
from typing import Any, Dict, Iterator, List, Optional, Union

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse, StreamingResponse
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
    stream: bool = False
    tools: Optional[List[Dict[str, Any]]] = None
    tool_choice: Optional[Any] = None
    function_name: Optional[str] = None


class IngestPrepareRequest(BaseModel):
    content: str = Field(..., min_length=1, max_length=200_000)
    doc_id: str = Field(default="", max_length=128)
    source: str = Field(default="", max_length=512)
    strategy: str = "hierarchical"
    chunk_size: int = Field(default=550, ge=50, le=8000)
    chunk_overlap: int = Field(default=90, ge=0, le=2000)
    semantic_threshold: float = Field(default=0.35, ge=0.0, le=0.95)
    redact_pii: bool = True
    screen_compliance: bool = True


class UserFeedbackRequest(BaseModel):
    event_id: str = Field(..., min_length=1, max_length=128)
    task_completed: bool
    rating: Optional[int] = Field(default=None, ge=1, le=5)
    outcome_category: str = Field(default="resolved", max_length=64)
    correction_note: str = Field(default="", max_length=1000)
    function_name: Optional[str] = Field(default=None, max_length=64)


class EmbeddingsRequest(BaseModel):
    input: Union[str, List[str]]
    model: str = "thai-embed-384-local"


class AnthropicMessageIn(BaseModel):
    role: str
    content: Union[str, List[Dict[str, Any]]]


class AnthropicMessagesRequest(BaseModel):
    model: str = "auto"
    messages: List[AnthropicMessageIn]
    system: Union[str, List[Dict[str, Any]]] = ""
    max_tokens: int = 700
    temperature: float = 0.2
    stream: bool = False
    tools: Optional[List[Dict[str, Any]]] = None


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
        x_gateway_function: str = Header(default=""),
    ) -> Any:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        kwargs = dict(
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
            tools=req.tools,
            tool_choice=req.tool_choice,
            function_name=(req.function_name or x_gateway_function or None),
            source_ip=client_ip,
            endpoint="/v1/chat/completions",
        )
        try:
            if req.stream:
                chunk_iter = pipeline.stream_chat(authorization_header=authorization, **kwargs)
                # Prime first chunk inside try block so 401/403 raise clean HTTP errors before 200 SSE
                first_chunk = next(chunk_iter, None)

                def _sse_gen() -> Iterator[str]:
                    if first_chunk is not None:
                        yield f"data: {json.dumps(first_chunk, ensure_ascii=False)}\n\n"
                    for item in chunk_iter:
                        yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
                    yield "data: [DONE]\n\n"

                return StreamingResponse(_sse_gen(), media_type="text/event-stream")

            return pipeline.process_chat(authorization_header=authorization, **kwargs)
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @router.post("/v1/embeddings")
    def embeddings(
        req: EmbeddingsRequest,
        request: Request,
        authorization: str = Header(default=""),
    ) -> Dict[str, Any]:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        inputs = [req.input] if isinstance(req.input, str) else list(req.input)
        try:
            return pipeline.process_embeddings(
                authorization_header=authorization,
                inputs=inputs,
                model=req.model,
                source_ip=client_ip,
                endpoint="/v1/embeddings",
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @router.post("/v1/messages")
    def anthropic_messages(
        req: AnthropicMessagesRequest,
        request: Request,
        authorization: str = Header(default=""),
        x_api_key: str = Header(default=""),
    ) -> Any:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        auth_header = authorization or (f"Bearer {x_api_key}" if x_api_key else "")

        def _extract_text(content: Union[str, List[Dict[str, Any]]]) -> str:
            if isinstance(content, str):
                return content
            return "\n".join(str(b.get("text", "")) for b in content if isinstance(b, dict) and b.get("type") in ("text", None))

        from ..security.privacy_egress import resolve_effective_privacy_egress, strip_anthropic_cache_control

        eff_privacy = resolve_effective_privacy_egress(pipeline.store.get_policy("privacy_egress"))
        eff_system = strip_anthropic_cache_control(req.system) if eff_privacy["disable_provider_prompt_caching"] else req.system
        eff_msgs = [
            (strip_anthropic_cache_control(m.content) if eff_privacy["disable_provider_prompt_caching"] else m.content)
            for m in req.messages
        ]
        sys_text = _extract_text(eff_system)
        norm_msgs = [{"role": m.role, "content": _extract_text(c)} for m, c in zip(req.messages, eff_msgs)]
        try:
            if req.stream:
                msg_id = f"msg_{uuid.uuid4().hex[:16]}"
                chunk_iter = pipeline.stream_chat(
                    authorization_header=auth_header,
                    messages=norm_msgs,
                    system_prompt=sys_text,
                    requested_model=req.model,
                    temperature=req.temperature,
                    max_tokens=req.max_tokens,
                    tools=req.tools,
                    source_ip=client_ip,
                    endpoint="/v1/messages",
                )
                first_chunk = next(chunk_iter, None)

                def _anth_sse() -> Iterator[str]:
                    yield f"event: message_start\ndata: {json.dumps({'type': 'message_start', 'message': {'id': msg_id, 'type': 'message', 'role': 'assistant', 'model': req.model}})}\n\n"
                    seq = [first_chunk] if first_chunk is not None else []
                    for c in seq:
                        txt = (c["choices"][0].get("delta") or {}).get("content") or ""
                        if txt:
                            yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': txt}}, ensure_ascii=False)}\n\n"
                    for c in chunk_iter:
                        txt = (c["choices"][0].get("delta") or {}).get("content") or ""
                        if txt:
                            yield f"event: content_block_delta\ndata: {json.dumps({'type': 'content_block_delta', 'index': 0, 'delta': {'type': 'text_delta', 'text': txt}}, ensure_ascii=False)}\n\n"
                    yield "event: message_stop\ndata: {\"type\": \"message_stop\"}\n\n"

                return StreamingResponse(_anth_sse(), media_type="text/event-stream")

            res = pipeline.process_chat(
                authorization_header=auth_header,
                messages=norm_msgs,
                system_prompt=sys_text,
                requested_model=req.model,
                temperature=req.temperature,
                max_tokens=req.max_tokens,
                tools=req.tools,
                source_ip=client_ip,
                endpoint="/v1/messages",
            )
            choice = res["choices"][0]
            stop_reason = "end_turn" if choice["finish_reason"] == "stop" else choice["finish_reason"]
            return {
                "id": f"msg_{uuid.uuid4().hex[:16]}",
                "type": "message",
                "role": "assistant",
                "model": res["model"],
                "content": [{"type": "text", "text": choice["message"]["content"]}],
                "stop_reason": stop_reason,
                "usage": {
                    "input_tokens": res["usage"]["prompt_tokens"],
                    "output_tokens": res["usage"]["completion_tokens"],
                },
                "governance": res["governance"],
            }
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

    @router.post("/v1/ingest/prepare")
    def ingest_prepare(
        req: IngestPrepareRequest,
        request: Request,
        authorization: str = Header(default=""),
    ) -> Dict[str, Any]:
        client_ip = request.headers.get("x-forwarded-for", "").split(",")[0].strip() or (
            request.client.host if request.client else "unknown"
        )
        try:
            return pipeline.prepare_ingestion_chunks(
                authorization_header=authorization,
                content=req.content,
                doc_id=req.doc_id,
                source=req.source,
                strategy=req.strategy,
                chunk_size=req.chunk_size,
                chunk_overlap=req.chunk_overlap,
                semantic_threshold=req.semantic_threshold,
                redact_pii=req.redact_pii,
                screen_compliance=req.screen_compliance,
                source_ip=client_ip,
                endpoint="/v1/ingest/prepare",
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    @router.post("/v1/feedback")
    def submit_feedback(
        req: UserFeedbackRequest,
        authorization: str = Header(default=""),
    ) -> Dict[str, Any]:
        try:
            return pipeline.record_user_feedback(
                authorization_header=authorization,
                event_id=req.event_id,
                task_completed=req.task_completed,
                rating=req.rating,
                outcome_category=req.outcome_category,
                correction_note=req.correction_note,
                function_name=req.function_name,
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    return router
