"""Temporary server half, requiring the Gateway's own authenticated synthetic owner."""

from fastapi import APIRouter, HTTPException, Request, Response

from scripts.ha4 import diagnostics, fixtures
from .summary import compact

router = APIRouter()


@router.get("/summary")
async def read(request: Request, response: Response):
    session = getattr(request.state, "session", None)
    if getattr(session, "provider", None) != "basic" or getattr(session, "user_id", None) != "fixture":
        raise HTTPException(403)
    response.headers["Cache-Control"] = "no-store"
    return compact(diagnostics.panel(now=fixtures.NOW)["diagnostics"])
