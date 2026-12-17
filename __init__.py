"""Hermes Agent directory plugin entrypoint for solscope."""

from __future__ import annotations

import logging
import math
from typing import Any

if __package__:
    from . import rpc, schemas, tools
else:
    import rpc, schemas, tools

logger = logging.getLogger("hermes.plugins.solscope")


def _safe_timeout_seconds(ctx: Any, default: float) -> float:
    """Read and validate timeout_seconds from plugin config without raising."""
    try:
        raw = ctx.get_config("timeout_seconds", default)
    except Exception as exc:
        logger.warning(
            "Failed to read timeout_seconds config (%s); using default %.1fs.",
            type(exc).__name__,
            default,
        )
        return default

    if raw is None:
        return default
    if isinstance(raw, bool):
        logger.warning("Invalid boolean timeout_seconds config; using default %.1fs.", default)
        return default
    if isinstance(raw, (int, float, str)):
        try:
            value = float(raw)
        except (TypeError, ValueError):
            logger.warning("Non-numeric timeout_seconds config; using default %.1fs.", default)
            return default
        if math.isfinite(value) and value > 0.0:
            return value

    logger.warning("Invalid timeout_seconds config; using default %.1fs.", default)
    return default


def register(ctx: Any) -> None:
    """Register the read-only solscope tools and unload cleanup with Hermes."""
    default_timeout = float(rpc.DEFAULT_TIMEOUT_SECONDS)
    timeout_seconds = _safe_timeout_seconds(ctx, default_timeout)
    tools.configure_runtime(timeout_seconds=timeout_seconds)

    registered_names: list[str] = []
    for schema in schemas.ALL_SCHEMAS:
        tool_name = schema["name"]
        ctx.register_tool(
            name=tool_name,
            toolset="solscope",
            schema=schema,
            handler=tools.TOOL_HANDLERS[tool_name],
        )
        registered_names.append(tool_name)

    ctx.on_unload(rpc.reset_client)
    logger.debug(
        "Registered solscope plugin tools %s (timeout_seconds=%.2fs).",
        registered_names,
        timeout_seconds,
    )


__all__ = ["register"]
