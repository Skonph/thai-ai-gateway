"""FastAPI routers for OpenAI-compatible inference and Enterprise Admin Control Plane."""

from .admin_routes import create_admin_router
from .gateway_routes import create_gateway_router

__all__ = ["create_gateway_router", "create_admin_router"]
