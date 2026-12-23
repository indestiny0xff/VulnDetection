"""Log of every LLM call, persisted in the database.

One row per model turn (use-case, CVE, provider/model, tokens, duration, ok /
error, and a short request/response excerpt). :func:`run_turn` wraps a client's
``turn`` so every call site records itself with a single line, and the Activity
view can show the calls grouped by use-case.
"""

from __future__ import annotations

import datetime as dt
import logging
import time
from typing import Any

from . import db

log = logging.getLogger(__name__)

_EXCERPT = 4000  # cap stored request/response text so the DB stays small


def record(use_case: str, *, cve_id: str = "", provider: str = "", model: str = "",
           input_tokens: int = 0, output_tokens: int = 0, duration_ms: int = 0,
           ok: bool = True, error: str = "", request: str = "", response: str = "") -> None:
    try:
        db.execute(
            "INSERT INTO llm_calls(ts,use_case,cve_id,provider,model,input_tokens,"
            "output_tokens,duration_ms,ok,error,request,response) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (dt.datetime.now(dt.timezone.utc).isoformat(), use_case, cve_id or "",
             provider or "", model or "", int(input_tokens or 0), int(output_tokens or 0),
             int(duration_ms or 0), 1 if ok else 0, (error or "")[:_EXCERPT],
             (request or "")[:_EXCERPT], (response or "")[:_EXCERPT]),
        )
    except Exception:
        log.exception("failed to log LLM call (%s)", use_case)


async def run_turn(client, system, messages, tools, max_tokens, *,
                   use_case: str, cve_id: str = "", request: str = ""):
    """Call ``client.turn(...)`` and log the result (success or failure).

    Returns the :class:`LLMReply` on success; re-raises on failure after logging.
    ``request`` is an optional short description of the prompt for the log."""
    t0 = time.monotonic()
    try:
        reply = await client.turn(system, messages, tools, max_tokens=max_tokens)
    except Exception as exc:
        record(use_case, cve_id=cve_id, provider=getattr(client, "provider", ""),
               model=getattr(client, "model", ""),
               duration_ms=int((time.monotonic() - t0) * 1000), ok=False,
               error=str(exc), request=request)
        raise
    record(use_case, cve_id=cve_id, provider=getattr(client, "provider", ""),
           model=reply.model or getattr(client, "model", ""),
           input_tokens=reply.input_tokens, output_tokens=reply.output_tokens,
           duration_ms=int((time.monotonic() - t0) * 1000), ok=True,
           request=request, response=reply.text)
    return reply


def list_calls(use_case: str | None = None, cve_id: str | None = None,
               limit: int = 200) -> list[dict[str, Any]]:
    where, params = [], []
    if use_case:
        where.append("use_case=?"); params.append(use_case)
    if cve_id:
        where.append("cve_id=?"); params.append(cve_id)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    params.append(int(limit))
    rows = db.query(
        "SELECT id,ts,use_case,cve_id,provider,model,input_tokens,output_tokens,"
        "duration_ms,ok,error,request,response FROM llm_calls" + clause +
        " ORDER BY id DESC LIMIT ?", tuple(params))
    for r in rows:
        r["ok"] = bool(r["ok"])
    return rows


def use_cases() -> list[dict[str, Any]]:
    """Distinct use-cases with their call counts (for the Activity tabs)."""
    return db.query(
        "SELECT use_case, COUNT(*) AS count FROM llm_calls GROUP BY use_case ORDER BY count DESC")


def clear(use_case: str | None = None) -> int:
    if use_case:
        cur = db.execute("DELETE FROM llm_calls WHERE use_case=?", (use_case,))
    else:
        cur = db.execute("DELETE FROM llm_calls", ())
    return cur.rowcount if cur else 0
