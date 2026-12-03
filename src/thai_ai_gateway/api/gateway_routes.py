"""OpenAI-compatible Inference & Health Endpoints."""

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Header, HTTPException, Request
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
                source_ip=client_ip,
                endpoint="/v1/chat/completions",
            )
        except GatewayPipelineError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.message)

    return router
