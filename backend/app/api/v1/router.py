from fastapi import APIRouter
from . import health, history, scan

api_router = APIRouter()

api_router.include_router(scan.router, tags=["Scanning"])
api_router.include_router(history.router, tags=["History"])
api_router.include_router(health.router, tags=["Health"])
