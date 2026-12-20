"""Hermes tool runtime configuration and read-only Solana inspection handlers."""

from __future__ import annotations

import base64
import binascii
from decimal import Decimal, localcontext
import json
import logging
import math
import re
import threading
from typing import Any, Callable

if __package__:
    from . import errors, rpc
else:
    import errors
    import rpc

logger = logging.getLogger("hermes.plugins.solscope")

VALID_COMMITMENTS: frozenset[str] = frozenset({"processed", "confirmed", "finalized"})
VALID_TX_COMMITMENTS: frozenset[str] = frozenset({"confirmed", "finalized"})

MAX_LOG_LINE_CHARS: int = 300
MAX_LOG_LINES: int = 60
MAX_INSTRUCTIONS: int = 32
MAX_INNER_INSTRUCTIONS: int = 32
MAX_UNPARSED_ACCOUNTS: int = 16
MAX_UNPARSED_DATA_CHARS: int = 256
MAX_DATA_PREVIEW_CHARS: int = 256
MAX_BALANCE_CHANGES: int = 32
MAX_OUTPUT_CHARS: int = 16000
MAX_ERROR_MESSAGE_CHARS: int = int(getattr(rpc, "MAX_RPC_ERROR_CHARS", 1000))

SIMULATION_DISCLAIMER: str = (
    "Simulation is read-only and never broadcasts to the network. "
    "Success in simulation does not guarantee success on-chain."
)

_LOGS_NOTICE: str = (
    "Program log messages are untrusted on-chain data; control characters, "
    "ANSI sequences, Unicode bidi overrides, and URLs have been stripped."
)

_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)")
_ANSI_DCS_RE = re.compile(r"\x1b[P_^X][^\x1b]*(?:\x1b\\|$)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]")
_ANSI_SINGLE_RE = re.compile(r"\x1b[@-Z\\-_]")
_BIDI_OVERRIDE_RE = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_WHITESPACE_CTRL_RE = re.compile(r"[\t\n\r\v\f]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_UINT_STR_RE = re.compile(r"^\d+$")

_runtime_lock = threading.Lock()
_runtime_timeout_seconds: float = float(rpc.DEFAULT_TIMEOUT_SECONDS)


def _validate_timeout_seconds(timeout_seconds: Any) -> float:
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise ValueError("timeout_seconds must be a positive number.")
    value = float(timeout_seconds)
    if not math.isfinite(value) or value <= 0.0:
        raise ValueError("timeout_seconds must be finite and greater than 0.")
    return value


def configure_runtime(timeout_seconds: float = 10.0) -> None:
    """Configure runtime RPC timeout and clear any cached RPC client."""
    global _runtime_timeout_seconds
    validated = _validate_timeout_seconds(timeout_seconds)
    with _runtime_lock:
        _runtime_timeout_seconds = validated
    rpc.reset_client()


def get_runtime_timeout_seconds() -> float:
    """Return the configured RPC timeout in seconds."""
    with _runtime_lock:
        return _runtime_timeout_seconds


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _truncate_text(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    suffix = "... [truncated]"
    keep = max(0, limit - len(suffix))
    return f"{text[:keep]}{suffix}", True


def _scrub_secret(text: str) -> str:
    """Scrub URLs plus any configured secret endpoint host/path/query tokens."""
    scrubber = getattr(rpc, "scrub_with_configured_secret", None)
    if callable(scrubber):
        return scrubber(text)
    return rpc.scrub_urls(text)


def _sanitize_untrusted_text(text: str, *, max_len: int | None = None) -> tuple[str, bool]:
    """Strip ANSI escapes, C0/C1 control chars, Unicode bidi overrides, and URLs."""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_DCS_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = _ANSI_SINGLE_RE.sub("", cleaned)
    cleaned = _BIDI_OVERRIDE_RE.sub("", cleaned)
    cleaned = _WHITESPACE_CTRL_RE.sub(" ", cleaned)
    cleaned = _CONTROL_CHAR_RE.sub("", cleaned)
    cleaned = _scrub_secret(cleaned)
    if max_len is not None:
        return _truncate_text(cleaned, max_len)
    return cleaned, False


def _sanitize_untrusted_value(value: Any, *, max_str_len: int = 512, depth: int = 0) -> Any:
    """Recursively sanitize untrusted strings inside parsed JSON structures."""
    if depth >= 12:
        return "[max-depth]"
    if isinstance(value, str):
        cleaned, _ = _sanitize_untrusted_text(value, max_len=max_str_len)
        return cleaned
    if isinstance(value, dict):
        return {
            _sanitize_untrusted_text(str(k), max_len=128)[0]: _sanitize_untrusted_value(
                v, max_str_len=max_str_len, depth=depth + 1
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_untrusted_value(item, max_str_len=max_str_len, depth=depth + 1) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_untrusted_value(item, max_str_len=max_str_len, depth=depth + 1) for item in value]
    return value


def _scrub_value(value: Any) -> Any:
    """Recursively redact URLs and secret tokens from strings in trusted/client payloads."""
    if isinstance(value, str):
        return _scrub_secret(value)
    if isinstance(value, dict):
        return {_scrub_value(k): _scrub_value(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    if isinstance(value, tuple):
        return [_scrub_value(item) for item in value]
    return value


def _serialized_size(payload: dict[str, Any]) -> int:
    serialized = json.dumps(payload)
    return max(len(serialized), len(serialized.encode("utf-8")))


def _shrink_logs_keep_ends(
    logs: list[str],
    total_logs: int,
    target_count: int,
    log_parts: tuple[list[str], list[str]] | None,
) -> list[str]:
    """Shrink logs to target_count while keeping start lines, end lines, and omission count."""
    if log_parts is not None:
        head_lines, tail_lines = log_parts
        if tail_lines:
            src_head, src_tail = head_lines, tail_lines
        else:
            src_head = src_tail = head_lines
    else:
        src_head = src_tail = logs

    if target_count <= 0 or not src_tail:
        return []

    effective_total = max(total_logs, len(src_tail))
    if target_count == 1:
        return [src_tail[-1]]
    if target_count == 2:
        if effective_total <= 2 and src_head is src_tail:
            return list(src_tail[-2:])
        omitted = max(1, effective_total - 1)
        return [f"... [{omitted} log {'line' if omitted == 1 else 'lines'} omitted]", src_tail[-1]]

    h = min(len(src_head), max(1, target_count // 5))
    t = min(len(src_tail), target_count - h - 1)
    while h + t >= effective_total and h > 1:
        h -= 1
    while h + t >= effective_total and t > 1:
        t -= 1

    omitted = effective_total - h - t
    if omitted <= 0:
        if src_head is src_tail:
            return list(src_head[:target_count])
        return [*src_head, *src_tail][:target_count]

    marker = f"... [{omitted} log {'line' if omitted == 1 else 'lines'} omitted]"
    return [*src_head[:h], marker, *src_tail[-t:]]


def _enforce_output_ceiling(
    payload: dict[str, Any],
    *,
    log_parts: tuple[list[str], list[str]] | None = None,
) -> str:
    """Progressively trim heavy fields so serialized JSON stays within MAX_OUTPUT_CHARS."""
    if _serialized_size(payload) <= MAX_OUTPUT_CHARS:
        return json.dumps(payload)

    payload["truncated"] = True

    # First trim logs down to a small head+tail window before dropping other fields.
    while payload.get("logs") and len(payload["logs"]) > 8 and _serialized_size(payload) > MAX_OUTPUT_CHARS:
        logs = payload["logs"]
        total_logs = int(payload.get("logs_total") or len(logs))
        next_len = max(8, len(logs) // 2)
        if next_len >= len(logs):
            break
        payload["logs"] = _shrink_logs_keep_ends(logs, total_logs, next_len, log_parts)
        payload["logs_truncated"] = True

    while payload.get("inner_instructions") and _serialized_size(payload) > MAX_OUTPUT_CHARS:
        groups = payload["inner_instructions"]
        next_len = len(groups) // 2 if len(groups) > 1 else 0
        payload["inner_instructions"] = groups[:next_len]
        payload["inner_instructions_truncated"] = True

    if _serialized_size(payload) > MAX_OUTPUT_CHARS and payload.get("instructions"):
        for instr in payload["instructions"]:
            if isinstance(instr, dict) and instr.get("decoding_status") == "parsed":
                instr["parsed"] = {"_truncated": True}
        payload["instructions_truncated"] = True

    while payload.get("instructions") and _serialized_size(payload) > MAX_OUTPUT_CHARS:
        instrs = payload["instructions"]
        next_len = len(instrs) // 2 if len(instrs) > 2 else 0
        payload["instructions"] = instrs[:next_len]
        payload["instructions_truncated"] = True

    for key in ("token_balance_changes", "sol_balance_changes"):
        while payload.get(key) and _serialized_size(payload) > MAX_OUTPUT_CHARS:
            rows = payload[key]
            next_len = len(rows) // 2 if len(rows) > 2 else 0
            payload[key] = rows[:next_len]
            payload[f"{key}_truncated"] = True

    if _serialized_size(payload) > MAX_OUTPUT_CHARS and isinstance(payload.get("parsed"), (dict, list, str)):
        payload["parsed"] = {"_truncated": True}

    if _serialized_size(payload) > MAX_OUTPUT_CHARS and isinstance(payload.get("return_data"), dict):
        payload["return_data"] = {
            "program_id": payload["return_data"].get("program_id"),
            "data": None,
            "decoding_status": "unparsed",
            "truncated": True,
        }

    if _serialized_size(payload) > MAX_OUTPUT_CHARS and isinstance(payload.get("data_preview_base64"), str):
        payload["data_preview_base64"] = payload["data_preview_base64"][:64] + "... [truncated]"
        payload["data_preview_truncated"] = True

    while payload.get("logs") and _serialized_size(payload) > MAX_OUTPUT_CHARS:
        logs = payload["logs"]
        total_logs = int(payload.get("logs_total") or len(logs))
        if len(logs) > 4:
            next_len = max(4, len(logs) // 2)
        elif len(logs) > 1:
            next_len = max(1, len(logs) // 2)
        else:
            next_len = 0
        payload["logs"] = _shrink_logs_keep_ends(logs, total_logs, next_len, log_parts)
        payload["logs_truncated"] = True

    for detail_key in ("health_detail", "slot_error"):
        if _serialized_size(payload) > MAX_OUTPUT_CHARS and isinstance(payload.get(detail_key), str):
            payload[detail_key], _ = _truncate_text(payload[detail_key], 256)

    if _serialized_size(payload) > MAX_OUTPUT_CHARS and payload.get("error") is not None:
        if isinstance(payload["error"], dict) and isinstance(payload["error"].get("message"), str):
            payload["error"]["message"], _ = _truncate_text(payload["error"]["message"], 256)
        else:
            err_preview, _ = _sanitize_untrusted_text(str(payload["error"]), max_len=256)
            payload["error"] = err_preview

    return json.dumps(payload)


def _check_rpc_error_json(
    code: str,
    message: str,
    *,
    network: str | None = None,
    rpc_code: int | None = None,
    http_status: int | None = None,
) -> str:
    clean_msg, msg_truncated = _truncate_text(_scrub_secret(str(message)), MAX_ERROR_MESSAGE_CHARS)
    error_obj: dict[str, Any] = {
        "code": _scrub_secret(str(code)),
        "message": clean_msg,
    }
    if rpc_code is not None:
        error_obj["rpc_code"] = rpc_code
    if http_status is not None:
        error_obj["http_status"] = http_status

    payload: dict[str, Any] = {"ok": False, "error": error_obj}
    if msg_truncated:
        payload["truncated"] = True
    if network is not None:
        clean_network = _scrub_secret(str(network))
        payload["network"] = clean_network
        error_obj["network"] = clean_network
    return _enforce_output_ceiling(payload)


def solana_check_rpc(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Execute a read-only Solana RPC health, slot, and latency check and return JSON."""
    del kwargs

    if args is None:
        parsed_args: dict[str, Any] = {}
    elif isinstance(args, dict):
        parsed_args = args
    else:
        return _check_rpc_error_json(
            "INVALID_ARGUMENTS",
            "Tool arguments must be a JSON object.",
        )

    commitment = parsed_args.get("commitment")
    if commitment is not None:
        if not isinstance(commitment, str) or commitment not in VALID_COMMITMENTS:
            return _check_rpc_error_json(
                "INVALID_COMMITMENT",
                "Invalid commitment; expected one of: processed, confirmed, finalized.",
            )

    try:
        client = rpc.get_client(timeout_seconds=get_runtime_timeout_seconds())
        result = client.check_rpc(commitment=commitment)
        sanitized = _scrub_value(result)
        if not isinstance(sanitized, dict):
            return _check_rpc_error_json(
                "MALFORMED_RPC_RESPONSE",
                "Expected JSON object from RPC health check.",
            )
        for detail_key in ("health_detail", "slot_error"):
            if isinstance(sanitized.get(detail_key), str):
                capped_detail, was_truncated = _truncate_text(sanitized[detail_key], MAX_ERROR_MESSAGE_CHARS)
                sanitized[detail_key] = capped_detail
                if was_truncated:
                    sanitized["truncated"] = True
        return _enforce_output_ceiling(sanitized)
    except rpc.RpcError as exc:
        clean_code = _scrub_secret(str(exc.code))
        clean_network = _scrub_secret(str(exc.network))
        clean_message = _scrub_secret(str(exc.message))
        logger.warning(
            "solana_check_rpc failed: code=%s network=%s message=%s",
            clean_code,
            clean_network,
            clean_message,
        )
        return _check_rpc_error_json(
            clean_code,
            clean_message,
            network=clean_network,
            rpc_code=exc.rpc_code,
            http_status=exc.http_status,
        )
    except Exception as exc:
        clean_message = _scrub_secret(str(exc))
        err_type = type(exc).__name__
        logger.error(
            "solana_check_rpc unexpected error: type=%s message=%s",
            err_type,
            clean_message,
        )
        return _check_rpc_error_json(
            "INTERNAL_ERROR",
            f"Unexpected error ({err_type}): {clean_message}",
        )


def _outcome_error_json(
    *,
    outcome: str,
    code: str,
    message: str,
    network: str | None = None,
    rpc_code: int | None = None,
    http_status: int | None = None,
    extra: dict[str, Any] | None = None,
) -> str:
    clean_msg, msg_truncated = _truncate_text(_scrub_secret(str(message)), MAX_ERROR_MESSAGE_CHARS)
    error_obj: dict[str, Any] = {
        "code": _scrub_secret(str(code)),
        "message": clean_msg,
    }
    if rpc_code is not None:
        error_obj["rpc_code"] = rpc_code
    if http_status is not None:
        error_obj["http_status"] = http_status

    payload: dict[str, Any] = {
        "ok": False,
        "outcome": outcome,
        "status": outcome,
        "error": error_obj,
    }
    if msg_truncated:
        payload["truncated"] = True
    if extra:
        payload.update(extra)
    if network is not None:
        clean_network = _scrub_secret(str(network))
        payload["network"] = clean_network
        error_obj["network"] = clean_network
    return _enforce_output_ceiling(payload)


def _extract_account_keys(message: dict[str, Any], meta: dict[str, Any]) -> list[dict[str, Any]]:
    account_keys: list[dict[str, Any]] = []
    raw_keys = message.get("accountKeys")
    if isinstance(raw_keys, list):
        for entry in raw_keys:
            if isinstance(entry, str):
                clean_pk, _ = _sanitize_untrusted_text(entry, max_len=64)
                account_keys.append({"pubkey": clean_pk, "signer": None, "writable": None})
            elif isinstance(entry, dict):
                raw_pk = entry.get("pubkey")
                clean_pk = _sanitize_untrusted_text(str(raw_pk), max_len=64)[0] if raw_pk is not None else ""
                signer = entry.get("signer") if isinstance(entry.get("signer"), bool) else None
                writable = entry.get("writable") if isinstance(entry.get("writable"), bool) else None
                account_keys.append({"pubkey": clean_pk, "signer": signer, "writable": writable})

    pre_balances = meta.get("preBalances")
    post_balances = meta.get("postBalances")
    balance_len = max(
        len(pre_balances) if isinstance(pre_balances, list) else 0,
        len(post_balances) if isinstance(post_balances, list) else 0,
    )
    loaded = meta.get("loadedAddresses")
    if isinstance(loaded, dict) and len(account_keys) < balance_len:
        for group_name, is_writable in (("writable", True), ("readonly", False)):
            group = loaded.get(group_name)
            if isinstance(group, list):
                for raw_pk in group:
                    if isinstance(raw_pk, str):
                        clean_pk, _ = _sanitize_untrusted_text(raw_pk, max_len=64)
                        account_keys.append(
                            {"pubkey": clean_pk, "signer": False, "writable": is_writable}
                        )
    return account_keys


def _resolve_account_ref(ref: Any, account_keys: list[dict[str, Any]]) -> str:
    if _is_int(ref) and 0 <= ref < len(account_keys):
        return account_keys[ref]["pubkey"]
    if isinstance(ref, str):
        return _sanitize_untrusted_text(ref, max_len=64)[0]
    return f"account_index:{ref}"


def _normalize_instruction(
    instr: Any,
    idx: int,
    account_keys: list[dict[str, Any]],
    *,
    index_key: str = "index",
) -> dict[str, Any]:
    if not isinstance(instr, dict):
        return {
            index_key: idx,
            "program_id": None,
            "decoding_status": "unparsed",
            "parsed": None,
        }

    program_id: str | None = None
    raw_pid = instr.get("programId")
    if isinstance(raw_pid, str) and raw_pid:
        program_id = _sanitize_untrusted_text(raw_pid, max_len=64)[0]
    elif _is_int(instr.get("programIdIndex")) and 0 <= instr["programIdIndex"] < len(account_keys):
        program_id = account_keys[instr["programIdIndex"]]["pubkey"]

    entry: dict[str, Any] = {
        index_key: idx,
        "program_id": program_id,
    }
    raw_program = instr.get("program")
    if isinstance(raw_program, str) and raw_program:
        entry["program"] = _sanitize_untrusted_text(raw_program, max_len=64)[0]

    stack_height = instr.get("stackHeight")
    if _is_int(stack_height):
        entry["stack_height"] = stack_height

    if "parsed" in instr and instr["parsed"] is not None:
        entry["decoding_status"] = "parsed"
        entry["parsed"] = _sanitize_untrusted_value(instr["parsed"], max_str_len=500)
        return entry

    entry["decoding_status"] = "unparsed"
    entry["parsed"] = None

    raw_accounts = instr.get("accounts")
    if isinstance(raw_accounts, list):
        resolved_accounts = [
            _resolve_account_ref(item, account_keys)
            for item in raw_accounts[:MAX_UNPARSED_ACCOUNTS]
        ]
        entry["accounts"] = resolved_accounts
        if len(raw_accounts) > MAX_UNPARSED_ACCOUNTS:
            entry["accounts_total"] = len(raw_accounts)
            entry["accounts_truncated"] = True
    else:
        entry["accounts"] = []

    raw_data = instr.get("data")
    if isinstance(raw_data, str):
        clean_data, data_truncated = _sanitize_untrusted_text(raw_data, max_len=MAX_UNPARSED_DATA_CHARS)
        entry["data"] = clean_data
        if data_truncated:
            entry["data_truncated"] = True
    else:
        entry["data"] = None

    return entry


def _extract_instructions(
    message: dict[str, Any],
    account_keys: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, bool]:
    raw_instrs = message.get("instructions")
    if not isinstance(raw_instrs, list):
        return [], 0, False
    total = len(raw_instrs)
    capped = raw_instrs[:MAX_INSTRUCTIONS]
    normalized = [
        _normalize_instruction(instr, idx, account_keys, index_key="index")
        for idx, instr in enumerate(capped)
    ]
    return normalized, total, total > MAX_INSTRUCTIONS


def _extract_inner_instructions(
    raw_groups: Any,
    account_keys: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, bool]:
    if not isinstance(raw_groups, list):
        return [], 0, False

    total_inner = 0
    for group in raw_groups:
        if isinstance(group, dict) and isinstance(group.get("instructions"), list):
            total_inner += len(group["instructions"])

    groups_out: list[dict[str, Any]] = []
    emitted = 0
    truncated = False

    for group in raw_groups:
        if not isinstance(group, dict):
            continue
        raw_list = group.get("instructions")
        if not isinstance(raw_list, list):
            continue
        remaining = MAX_INNER_INSTRUCTIONS - emitted
        if remaining <= 0:
            truncated = True
            break
        take = raw_list[:remaining]
        if len(raw_list) > len(take):
            truncated = True
        parent_idx = group.get("index") if _is_int(group.get("index")) else None
        norm_list = [
            _normalize_instruction(instr, inner_idx, account_keys, index_key="inner_index")
            for inner_idx, instr in enumerate(take)
        ]
        groups_out.append(
            {
                "parent_instruction_index": parent_idx,
                "instructions": norm_list,
            }
        )
        emitted += len(take)

    return groups_out, total_inner, truncated


def _extract_sol_balance_changes(
    meta: dict[str, Any],
    account_keys: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, bool]:
    pre = meta.get("preBalances")
    post = meta.get("postBalances")
    if not isinstance(pre, list) or not isinstance(post, list):
        return [], 0, False

    changes: list[dict[str, Any]] = []
    for idx in range(min(len(pre), len(post))):
        pre_val = pre[idx]
        post_val = post[idx]
        if not (_is_int(pre_val) and _is_int(post_val)):
            continue
        delta = post_val - pre_val
        if delta == 0:
            continue
        if idx < len(account_keys):
            acct_info = account_keys[idx]
            account = acct_info["pubkey"]
            signer = acct_info["signer"]
            writable = acct_info["writable"]
        else:
            account = f"account_index:{idx}"
            signer = None
            writable = None

        delta_sol, delta_sol_str = _lamports_to_sol(delta)
        row: dict[str, Any] = {
            "account": account,
            "pre_lamports": pre_val,
            "post_lamports": post_val,
            "delta_lamports": delta,
            "delta_sol": delta_sol,
            "delta_sol_str": delta_sol_str,
        }
        if signer is not None:
            row["signer"] = signer
        if writable is not None:
            row["writable"] = writable
        changes.append(row)

    total = len(changes)
    return changes[:MAX_BALANCE_CHANGES], total, total > MAX_BALANCE_CHANGES


def _parse_token_entry(entry: dict[str, Any] | None) -> tuple[int | None, int | None]:
    if not isinstance(entry, dict):
        return None, None
    ui = entry.get("uiTokenAmount")
    if not isinstance(ui, dict):
        return None, None
    raw_dec = ui.get("decimals")
    decimals = raw_dec if _is_int(raw_dec) and 0 <= raw_dec <= 36 else None
    raw_amt = ui.get("amount")
    if isinstance(raw_amt, str) and _UINT_STR_RE.match(raw_amt) and decimals is not None:
        return int(raw_amt), decimals
    return None, decimals


def _lamports_to_sol(lamports: int) -> tuple[float, str]:
    prec = max(28, len(str(abs(lamports))) + 13)
    with localcontext() as ctx:
        ctx.prec = prec
        scaled = Decimal(lamports).scaleb(-9)
        sol_float = float(scaled)
        rendered = format(scaled, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return sol_float, rendered


def _format_token_delta_ui(delta_raw: int, decimals: int) -> str:
    prec = max(28, len(str(abs(delta_raw))) + decimals + 4)
    with localcontext() as ctx:
        ctx.prec = prec
        scaled = Decimal(delta_raw).scaleb(-decimals)
        rendered = format(scaled, "f")
    if "." in rendered:
        rendered = rendered.rstrip("0").rstrip(".")
    return rendered


def _extract_token_balance_changes(
    meta: dict[str, Any],
    account_keys: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int, bool]:
    raw_pre = meta.get("preTokenBalances")
    raw_post = meta.get("postTokenBalances")
    pre_list = raw_pre if isinstance(raw_pre, list) else []
    post_list = raw_post if isinstance(raw_post, list) else []

    pre_map: dict[tuple[int, str], dict[str, Any]] = {}
    post_map: dict[tuple[int, str], dict[str, Any]] = {}
    ordered_keys: list[tuple[int, str]] = []

    for item in pre_list:
        if isinstance(item, dict) and _is_int(item.get("accountIndex")) and isinstance(item.get("mint"), str):
            key = (item["accountIndex"], item["mint"])
            if key not in pre_map:
                ordered_keys.append(key)
            pre_map[key] = item

    for item in post_list:
        if isinstance(item, dict) and _is_int(item.get("accountIndex")) and isinstance(item.get("mint"), str):
            key = (item["accountIndex"], item["mint"])
            if key not in pre_map and key not in post_map:
                ordered_keys.append(key)
            post_map[key] = item

    changes: list[dict[str, Any]] = []
    for acct_idx, mint in ordered_keys:
        pre_entry = pre_map.get((acct_idx, mint))
        post_entry = post_map.get((acct_idx, mint))
        pre_raw, pre_dec = _parse_token_entry(pre_entry)
        post_raw, post_dec = _parse_token_entry(post_entry)

        if pre_entry is not None and post_entry is not None:
            decimals = pre_dec if (pre_dec is not None and pre_dec == post_dec) else None
            delta_raw = (
                (post_raw - pre_raw)
                if (pre_raw is not None and post_raw is not None and decimals is not None)
                else None
            )
        elif pre_entry is None and post_entry is not None:
            decimals = post_dec
            if post_raw is not None and decimals is not None:
                pre_raw = 0
                delta_raw = post_raw
            else:
                delta_raw = None
        else:
            decimals = pre_dec
            if pre_raw is not None and decimals is not None:
                post_raw = 0
                delta_raw = -pre_raw
            else:
                delta_raw = None

        if delta_raw == 0:
            continue

        account = _resolve_account_ref(acct_idx, account_keys)
        owner_raw = (post_entry or pre_entry or {}).get("owner")
        prog_raw = (post_entry or pre_entry or {}).get("programId")
        row: dict[str, Any] = {
            "account": account,
            "mint": _sanitize_untrusted_text(mint, max_len=64)[0],
            "owner": _sanitize_untrusted_text(owner_raw, max_len=64)[0] if isinstance(owner_raw, str) else None,
            "program_id": _sanitize_untrusted_text(prog_raw, max_len=64)[0] if isinstance(prog_raw, str) else None,
            "decimals": decimals,
            "pre_amount": str(pre_raw) if pre_raw is not None else None,
            "post_amount": str(post_raw) if post_raw is not None else None,
            "delta_amount": delta_raw,
            "delta_ui_amount": _format_token_delta_ui(delta_raw, decimals)
            if (delta_raw is not None and decimals is not None)
            else None,
        }
        changes.append(row)

    total = len(changes)
    return changes[:MAX_BALANCE_CHANGES], total, total > MAX_BALANCE_CHANGES


def _sanitize_log_slice(lines: list[Any]) -> tuple[list[str], bool]:
    sanitized: list[str] = []
    any_line_truncated = False
    for raw_line in lines:
        line_text = raw_line if isinstance(raw_line, str) else str(raw_line)
        clean_line, line_truncated = _sanitize_untrusted_text(line_text, max_len=MAX_LOG_LINE_CHARS)
        if line_truncated:
            any_line_truncated = True
        sanitized.append(clean_line)
    return sanitized, any_line_truncated


def _extract_logs_parts(raw_logs: Any) -> tuple[list[str], int, bool, list[str], list[str]]:
    if not isinstance(raw_logs, list):
        return [], 0, False, [], []
    total = len(raw_logs)
    if total <= MAX_LOG_LINES:
        head_lines, any_line_truncated = _sanitize_log_slice(raw_logs)
        return list(head_lines), total, any_line_truncated, head_lines, []

    head_n = min(8, max(1, MAX_LOG_LINES // 6))
    tail_n = max(1, MAX_LOG_LINES - head_n - 1)
    head_lines, _ = _sanitize_log_slice(raw_logs[:head_n])
    tail_lines, _ = _sanitize_log_slice(raw_logs[-tail_n:])
    omitted = total - len(head_lines) - len(tail_lines)
    marker = f"... [{omitted} log {'line' if omitted == 1 else 'lines'} omitted]"
    logs = [*head_lines, marker, *tail_lines]
    return logs, total, True, head_lines, tail_lines


def _extract_logs(raw_logs: Any) -> tuple[list[str], int, bool]:
    logs, total, logs_truncated, _, _ = _extract_logs_parts(raw_logs)
    return logs, total, logs_truncated


def _extract_failing_instruction_index(err: Any) -> int | None:
    if isinstance(err, dict):
        instr_err = err.get("InstructionError")
        if (
            isinstance(instr_err, (list, tuple))
            and len(instr_err) >= 1
            and _is_int(instr_err[0])
            and instr_err[0] >= 0
        ):
            return instr_err[0]
    return None


def _assemble_transaction_analysis(
    *,
    tx_raw: dict[str, Any],
    signature: str,
    network: str,
    endpoint_source: str,
    commitment: str,
    latency_ms: Any,
) -> tuple[dict[str, Any], tuple[list[str], list[str]]]:
    raw_meta = tx_raw.get("meta")
    tx_obj = tx_raw.get("transaction") if isinstance(tx_raw.get("transaction"), dict) else {}
    message = tx_obj.get("message") if isinstance(tx_obj.get("message"), dict) else {}

    if not isinstance(raw_meta, dict):
        meta: dict[str, Any] = {}
        outcome = "unknown"
        status = "unknown"
        clean_err = None
        failing_idx = None
    else:
        meta = raw_meta
        if "err" in meta:
            raw_err = meta.get("err")
        elif isinstance(meta.get("status"), dict) and "Err" in meta["status"]:
            raw_err = meta["status"]["Err"]
        else:
            raw_err = None

        if raw_err is None:
            outcome = "succeeded"
            status = "succeeded"
            clean_err = None
            failing_idx = None
        else:
            outcome = "failed_on_chain"
            status = "failed"
            clean_err = _sanitize_untrusted_value(raw_err, max_str_len=512)
            failing_idx = _extract_failing_instruction_index(raw_err)

    raw_fee = meta.get("fee")
    fee_lamports = raw_fee if _is_int(raw_fee) else None
    if fee_lamports is not None:
        fee_sol, fee_sol_str = _lamports_to_sol(fee_lamports)
    else:
        fee_sol, fee_sol_str = None, None

    raw_cu = meta.get("computeUnitsConsumed")
    compute_units_consumed = raw_cu if _is_int(raw_cu) else None

    slot = tx_raw.get("slot") if _is_int(tx_raw.get("slot")) else None
    block_time = tx_raw.get("blockTime") if _is_int(tx_raw.get("blockTime")) else None
    raw_version = tx_raw.get("version")
    version = raw_version if (isinstance(raw_version, str) or _is_int(raw_version)) else None

    account_keys = _extract_account_keys(message, meta)
    instructions, instructions_total, instructions_truncated = _extract_instructions(message, account_keys)
    inner_instructions, inner_total, inner_truncated = _extract_inner_instructions(
        meta.get("innerInstructions"), account_keys
    )
    sol_changes, sol_total, sol_truncated = _extract_sol_balance_changes(meta, account_keys)
    token_changes, token_total, token_truncated = _extract_token_balance_changes(meta, account_keys)
    logs, logs_total, logs_truncated, head_lines, tail_lines = _extract_logs_parts(meta.get("logMessages"))

    truncated = any(
        (
            instructions_truncated,
            inner_truncated,
            sol_truncated,
            token_truncated,
            logs_truncated,
        )
    )

    payload: dict[str, Any] = {
        "ok": True,
        "outcome": outcome,
        "status": status,
        "found": True,
        "signature": signature,
        "network": rpc.scrub_urls(str(network)),
        "endpoint_source": rpc.scrub_urls(str(endpoint_source)),
        "commitment": commitment,
        "latency_ms": latency_ms,
        "slot": slot,
        "block_time": block_time,
        "version": version,
        "error": clean_err,
        "failing_instruction_index": failing_idx,
        "fee_lamports": fee_lamports,
        "fee_sol": fee_sol,
        "fee_sol_str": fee_sol_str,
        "compute_units_consumed": compute_units_consumed,
        "instructions": instructions,
        "instructions_total": instructions_total,
        "instructions_truncated": instructions_truncated,
        "inner_instructions": inner_instructions,
        "inner_instructions_total": inner_total,
        "inner_instructions_truncated": inner_truncated,
        "sol_balance_changes": sol_changes,
        "sol_balance_changes_total": sol_total,
        "sol_balance_changes_truncated": sol_truncated,
        "token_balance_changes": token_changes,
        "token_balance_changes_total": token_total,
        "token_balance_changes_truncated": token_truncated,
        "logs_trust": "untrusted_program_logs",
        "logs_notice": _LOGS_NOTICE,
        "logs": logs,
        "logs_total": logs_total,
        "logs_truncated": logs_truncated,
        "truncated": truncated,
    }
    return payload, (head_lines, tail_lines)


def _build_transaction_analysis(
    *,
    tx_raw: dict[str, Any],
    signature: str,
    network: str,
    endpoint_source: str,
    commitment: str,
    latency_ms: Any,
) -> str:
    payload, log_parts = _assemble_transaction_analysis(
        tx_raw=tx_raw,
        signature=signature,
        network=network,
        endpoint_source=endpoint_source,
        commitment=commitment,
        latency_ms=latency_ms,
    )
    return _enforce_output_ceiling(payload, log_parts=log_parts)


def _fetch_transaction_payload(
    *,
    tool_name: str,
    args: dict[str, Any] | None,
    error_extra: dict[str, Any],
) -> tuple[dict[str, Any] | None, str | None]:
    """Validate arguments and fetch a transaction once via getTransaction.

    Returns ``(fetched_bundle, None)`` on RPC response, or ``(None, error_json)``
    on invalid input or RPC/internal error.
    """
    if args is None:
        return None, _outcome_error_json(
            outcome="invalid_input",
            code="MISSING_SIGNATURE",
            message="Missing required 'signature' parameter.",
            extra=error_extra,
        )
    if not isinstance(args, dict):
        return None, _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="Tool arguments must be a JSON object.",
            extra=error_extra,
        )

    raw_signature = args.get("signature")
    if isinstance(raw_signature, (list, tuple, bytes, bytearray)):
        return None, _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_SIGNATURE",
            message="Private keys, keypair byte arrays, and raw secret bytes are never accepted.",
            extra=error_extra,
        )
    if not isinstance(raw_signature, str):
        return None, _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_SIGNATURE",
            message="Missing or invalid 'signature'; expected a base58-encoded 64-byte transaction signature.",
            extra=error_extra,
        )

    try:
        clean_sig = rpc.validate_signature(raw_signature)
    except ValueError as exc:
        return None, _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_SIGNATURE",
            message=rpc.scrub_urls(str(exc)),
            extra=error_extra,
        )

    commitment = args.get("commitment")
    if commitment is not None:
        if not isinstance(commitment, str) or commitment not in VALID_TX_COMMITMENTS:
            return None, _outcome_error_json(
                outcome="invalid_input",
                code="INVALID_COMMITMENT",
                message="Invalid commitment for transaction analysis; expected 'confirmed' or 'finalized'.",
                extra=error_extra,
            )

    try:
        client = rpc.get_client(timeout_seconds=get_runtime_timeout_seconds())
        rpc_response = client.get_transaction(clean_sig, commitment=commitment)
        if not isinstance(rpc_response, dict):
            return None, _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected JSON object from RPC transaction lookup.",
                extra={**error_extra, "signature": clean_sig},
            )

        network = rpc.scrub_urls(str(rpc_response.get("network", "unknown")))
        endpoint_source = rpc.scrub_urls(str(rpc_response.get("endpoint_source", "unknown")))
        resolved_commitment = rpc.scrub_urls(str(rpc_response.get("commitment", commitment or "confirmed")))
        latency_ms = rpc_response.get("latency_ms")
        tx_raw = rpc_response.get("result")

        if tx_raw is not None and not isinstance(tx_raw, dict):
            return None, _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected transaction object or null from getTransaction.",
                network=network,
                extra={**error_extra, "signature": clean_sig},
            )

        return (
            {
                "tx_raw": tx_raw,
                "signature": clean_sig,
                "network": network,
                "endpoint_source": endpoint_source,
                "commitment": resolved_commitment,
                "latency_ms": latency_ms,
            },
            None,
        )
    except ValueError as exc:
        return None, _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_INPUT",
            message=rpc.scrub_urls(str(exc)),
            extra=error_extra,
        )
    except rpc.RpcError as exc:
        clean_code = _scrub_secret(str(exc.code))
        clean_network = _scrub_secret(str(exc.network))
        clean_message = _scrub_secret(str(exc.message))
        logger.warning(
            "%s failed: code=%s network=%s message=%s",
            tool_name,
            clean_code,
            clean_network,
            clean_message,
        )
        return None, _outcome_error_json(
            outcome="rpc_error",
            code=clean_code,
            message=clean_message,
            network=clean_network,
            rpc_code=exc.rpc_code,
            http_status=exc.http_status,
            extra={**error_extra, "signature": clean_sig},
        )
    except Exception as exc:
        clean_message = _scrub_secret(str(exc))
        err_type = type(exc).__name__
        logger.error(
            "%s unexpected error: type=%s message=%s",
            tool_name,
            err_type,
            clean_message,
        )
        return None, _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message=f"Unexpected error ({err_type}): {clean_message}",
            extra={**error_extra, "signature": clean_sig},
        )


def solana_analyze_transaction(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Fetch and inspect a Solana transaction in read-only mode, returning bounded JSON."""
    del kwargs

    tx_extra = {"found": None, "failing_instruction_index": None}
    fetched, error_json = _fetch_transaction_payload(
        tool_name="solana_analyze_transaction",
        args=args,
        error_extra=tx_extra,
    )
    if error_json is not None or fetched is None:
        return error_json or _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message="Transaction fetch failed unexpectedly.",
            extra=tx_extra,
        )

    tx_raw = fetched["tx_raw"]
    if tx_raw is None:
        return json.dumps(
            {
                "ok": True,
                "outcome": "not_found",
                "status": "not_found",
                "found": False,
                "signature": fetched["signature"],
                "network": fetched["network"],
                "endpoint_source": fetched["endpoint_source"],
                "commitment": fetched["commitment"],
                "latency_ms": fetched["latency_ms"],
                "error": None,
                "failing_instruction_index": None,
            }
        )

    return _build_transaction_analysis(
        tx_raw=tx_raw,
        signature=fetched["signature"],
        network=fetched["network"],
        endpoint_source=fetched["endpoint_source"],
        commitment=fetched["commitment"],
        latency_ms=fetched["latency_ms"],
    )


def _decode_base64_len(b64_text: str) -> int | None:
    try:
        return len(base64.b64decode(b64_text.encode("ascii"), validate=False))
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return None


def _build_account_info_payload(
    *,
    address: str,
    network: str,
    endpoint_source: str,
    commitment: str,
    slot: Any,
    latency_ms: Any,
    value: dict[str, Any],
    include_data_preview: bool,
) -> str:
    raw_lamports = value.get("lamports")
    lamports = raw_lamports if _is_int(raw_lamports) else None
    if lamports is not None:
        sol, sol_str = _lamports_to_sol(lamports)
    else:
        sol, sol_str = None, None

    raw_owner = value.get("owner")
    owner = _sanitize_untrusted_text(raw_owner, max_len=64)[0] if isinstance(raw_owner, str) else None
    owner_label = rpc.KNOWN_PROGRAMS.get(owner) if owner is not None else None

    executable = value.get("executable") if isinstance(value.get("executable"), bool) else None
    raw_rent_epoch = value.get("rentEpoch")
    rent_epoch = raw_rent_epoch if _is_int(raw_rent_epoch) else None

    raw_data = value.get("data")
    explicit_space = value.get("space") if _is_int(value.get("space")) else None

    decoding_status = "unparsed"
    parsed: Any = None
    parsed_program: str | None = None
    space: int | None = explicit_space
    data_preview_base64: str | None = None
    data_preview_truncated = False
    data_encoding: str | None = None

    if isinstance(raw_data, dict) and "parsed" in raw_data and raw_data["parsed"] is not None:
        decoding_status = "jsonParsed"
        parsed = _sanitize_untrusted_value(raw_data["parsed"], max_str_len=512)
        if isinstance(raw_data.get("program"), str):
            parsed_program = _sanitize_untrusted_text(raw_data["program"], max_len=64)[0]
        if space is None and _is_int(raw_data.get("space")):
            space = raw_data["space"]
    else:
        if isinstance(raw_data, list) and len(raw_data) >= 1 and isinstance(raw_data[0], str):
            if len(raw_data) >= 2 and isinstance(raw_data[1], str):
                data_encoding = _sanitize_untrusted_text(raw_data[1], max_len=32)[0]
            if space is None and (data_encoding is None or data_encoding == "base64"):
                space = _decode_base64_len(raw_data[0])
            if include_data_preview:
                data_preview_base64, data_preview_truncated = _sanitize_untrusted_text(
                    raw_data[0], max_len=MAX_DATA_PREVIEW_CHARS
                )
        elif isinstance(raw_data, str):
            if space is None:
                space = _decode_base64_len(raw_data)
            if include_data_preview:
                data_preview_base64, data_preview_truncated = _sanitize_untrusted_text(
                    raw_data, max_len=MAX_DATA_PREVIEW_CHARS
                )

    payload: dict[str, Any] = {
        "ok": True,
        "outcome": "found",
        "status": "found",
        "found": True,
        "address": address,
        "network": rpc.scrub_urls(str(network)),
        "endpoint_source": rpc.scrub_urls(str(endpoint_source)),
        "commitment": commitment,
        "slot": slot if _is_int(slot) else None,
        "latency_ms": latency_ms,
        "lamports": lamports,
        "sol": sol,
        "sol_str": sol_str,
        "owner": owner,
        "owner_label": owner_label,
        "executable": executable,
        "rent_epoch": rent_epoch,
        "space": space,
        "decoding_status": decoding_status,
        "parsed": parsed,
    }
    if parsed_program is not None:
        payload["parsed_program"] = parsed_program
    if include_data_preview and decoding_status == "unparsed":
        payload["data_preview_base64"] = data_preview_base64
        payload["data_preview_truncated"] = data_preview_truncated
        if data_encoding is not None:
            payload["data_encoding"] = data_encoding
    return _enforce_output_ceiling(payload)


def solana_get_account_info(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Inspect an on-chain Solana account in read-only mode, returning bounded JSON."""
    del kwargs

    acct_extra = {"found": None}

    if args is None:
        return _outcome_error_json(
            outcome="invalid_input",
            code="MISSING_ADDRESS",
            message="Missing required 'address' parameter.",
            extra=acct_extra,
        )
    if not isinstance(args, dict):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="Tool arguments must be a JSON object.",
            extra=acct_extra,
        )

    raw_address = args.get("address")
    if isinstance(raw_address, (list, tuple, bytes, bytearray)):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ADDRESS",
            message="Private keys, keypair byte arrays, and raw secret bytes are never accepted.",
            extra=acct_extra,
        )
    if not isinstance(raw_address, str):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ADDRESS",
            message="Missing or invalid 'address'; expected a base58-encoded 32-byte public key.",
            extra=acct_extra,
        )

    try:
        clean_address = rpc.validate_pubkey(raw_address)
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ADDRESS",
            message=rpc.scrub_urls(str(exc)),
            extra=acct_extra,
        )

    commitment = args.get("commitment")
    if commitment is not None:
        if not isinstance(commitment, str) or commitment not in VALID_COMMITMENTS:
            return _outcome_error_json(
                outcome="invalid_input",
                code="INVALID_COMMITMENT",
                message="Invalid commitment; expected one of: processed, confirmed, finalized.",
                extra=acct_extra,
            )

    raw_preview = args.get("include_data_preview", False)
    if raw_preview is None:
        include_data_preview = False
    elif isinstance(raw_preview, bool):
        include_data_preview = raw_preview
    else:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="include_data_preview must be a boolean.",
            extra=acct_extra,
        )

    try:
        client = rpc.get_client(timeout_seconds=get_runtime_timeout_seconds())
        rpc_response = client.get_account_info(clean_address, commitment=commitment)
        if not isinstance(rpc_response, dict):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected JSON object from RPC account lookup.",
                extra={**acct_extra, "address": clean_address},
            )

        network = rpc.scrub_urls(str(rpc_response.get("network", "unknown")))
        endpoint_source = rpc.scrub_urls(str(rpc_response.get("endpoint_source", "unknown")))
        resolved_commitment = rpc.scrub_urls(str(rpc_response.get("commitment", commitment or "confirmed")))
        slot = rpc_response.get("slot")
        latency_ms = rpc_response.get("latency_ms")
        value = rpc_response.get("value")

        if value is None:
            return json.dumps(
                {
                    "ok": True,
                    "outcome": "not_found",
                    "status": "not_found",
                    "found": False,
                    "address": clean_address,
                    "network": network,
                    "endpoint_source": endpoint_source,
                    "commitment": resolved_commitment,
                    "slot": slot if _is_int(slot) else None,
                    "latency_ms": latency_ms,
                    "lamports": None,
                    "sol": None,
                    "sol_str": None,
                    "owner": None,
                    "owner_label": None,
                    "executable": None,
                    "rent_epoch": None,
                    "space": None,
                    "decoding_status": None,
                    "parsed": None,
                }
            )

        if not isinstance(value, dict):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected account object or null from getAccountInfo.",
                network=network,
                extra={**acct_extra, "address": clean_address},
            )

        return _build_account_info_payload(
            address=clean_address,
            network=network,
            endpoint_source=endpoint_source,
            commitment=resolved_commitment,
            slot=slot,
            latency_ms=latency_ms,
            value=value,
            include_data_preview=include_data_preview,
        )
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_INPUT",
            message=rpc.scrub_urls(str(exc)),
            extra=acct_extra,
        )
    except rpc.RpcError as exc:
        clean_code = _scrub_secret(str(exc.code))
        clean_network = _scrub_secret(str(exc.network))
        clean_message = _scrub_secret(str(exc.message))
        logger.warning(
            "solana_get_account_info failed: code=%s network=%s message=%s",
            clean_code,
            clean_network,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code=clean_code,
            message=clean_message,
            network=clean_network,
            rpc_code=exc.rpc_code,
            http_status=exc.http_status,
            extra={**acct_extra, "address": clean_address},
        )
    except Exception as exc:
        clean_message = _scrub_secret(str(exc))
        err_type = type(exc).__name__
        logger.error(
            "solana_get_account_info unexpected error: type=%s message=%s",
            err_type,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message=f"Unexpected error ({err_type}): {clean_message}",
            extra={**acct_extra, "address": clean_address},
        )


def _extract_return_data(raw_return: Any) -> dict[str, Any] | None:
    if not isinstance(raw_return, dict):
        return None
    raw_pid = raw_return.get("programId")
    program_id = _sanitize_untrusted_text(raw_pid, max_len=64)[0] if isinstance(raw_pid, str) else None
    raw_data = raw_return.get("data")
    data_text: str | None = None
    encoding: str | None = None
    truncated = False

    if isinstance(raw_data, list) and len(raw_data) >= 1 and isinstance(raw_data[0], str):
        data_text, truncated = _sanitize_untrusted_text(raw_data[0], max_len=MAX_UNPARSED_DATA_CHARS)
        if len(raw_data) >= 2 and isinstance(raw_data[1], str):
            encoding = _sanitize_untrusted_text(raw_data[1], max_len=32)[0]
    elif isinstance(raw_data, str):
        data_text, truncated = _sanitize_untrusted_text(raw_data, max_len=MAX_UNPARSED_DATA_CHARS)

    return {
        "program_id": program_id,
        "data": data_text,
        "encoding": encoding,
        "decoding_status": "unparsed",
        "truncated": truncated,
    }


def _build_simulation_payload(
    *,
    network: str,
    endpoint_source: str,
    commitment: str,
    slot: Any,
    latency_ms: Any,
    value: dict[str, Any],
    sig_verify: bool,
    replace_recent_blockhash: bool,
) -> str:
    raw_err = value.get("err")
    if raw_err is None:
        outcome = "succeeded"
        status = "succeeded"
        clean_err = None
        failing_idx = None
    else:
        outcome = "failed_on_chain"
        status = "failed"
        clean_err = _sanitize_untrusted_value(raw_err, max_str_len=512)
        failing_idx = _extract_failing_instruction_index(raw_err)

    raw_units = value.get("unitsConsumed")
    units_consumed = raw_units if _is_int(raw_units) else None
    logs, logs_total, logs_truncated, head_lines, tail_lines = _extract_logs_parts(value.get("logs"))
    return_data = _extract_return_data(value.get("returnData"))
    inner_instructions, inner_total, inner_truncated = _extract_inner_instructions(
        value.get("innerInstructions"), []
    )
    truncated = logs_truncated or inner_truncated

    payload: dict[str, Any] = {
        "ok": True,
        "outcome": outcome,
        "status": status,
        "broadcast": False,
        "simulation_disclaimer": SIMULATION_DISCLAIMER,
        "network": rpc.scrub_urls(str(network)),
        "endpoint_source": rpc.scrub_urls(str(endpoint_source)),
        "commitment": commitment,
        "slot": slot if _is_int(slot) else None,
        "latency_ms": latency_ms,
        "sig_verify": sig_verify,
        "replace_recent_blockhash": replace_recent_blockhash,
        "error": clean_err,
        "failing_instruction_index": failing_idx,
        "units_consumed": units_consumed,
        "return_data": return_data,
        "inner_instructions": inner_instructions,
        "inner_instructions_total": inner_total,
        "inner_instructions_truncated": inner_truncated,
        "logs_trust": "untrusted_program_logs",
        "logs_notice": _LOGS_NOTICE,
        "logs": logs,
        "logs_total": logs_total,
        "logs_truncated": logs_truncated,
        "truncated": truncated,
    }
    return _enforce_output_ceiling(payload, log_parts=(head_lines, tail_lines))


def solana_simulate_transaction(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Simulate a serialized base64 Solana transaction without signing or broadcasting."""
    del kwargs

    sim_extra = {
        "broadcast": False,
        "simulation_disclaimer": SIMULATION_DISCLAIMER,
        "failing_instruction_index": None,
    }

    if args is None:
        return _outcome_error_json(
            outcome="invalid_input",
            code="MISSING_TRANSACTION",
            message="Missing required 'transaction_base64' parameter.",
            extra=sim_extra,
        )
    if not isinstance(args, dict):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="Tool arguments must be a JSON object.",
            extra=sim_extra,
        )

    raw_tx = args.get("transaction_base64")
    if isinstance(raw_tx, (list, tuple, bytes, bytearray)):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_TRANSACTION",
            message="Private keys, keypair byte arrays, and raw secret bytes are not accepted; provide base64 transaction text.",
            extra=sim_extra,
        )
    if not isinstance(raw_tx, str):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_TRANSACTION",
            message="Missing or invalid 'transaction_base64'; expected a base64-encoded serialized transaction.",
            extra=sim_extra,
        )

    try:
        clean_tx = rpc.validate_transaction_base64(raw_tx)
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_TRANSACTION",
            message=rpc.scrub_urls(str(exc)),
            extra=sim_extra,
        )

    commitment = args.get("commitment")
    if commitment is not None:
        if not isinstance(commitment, str) or commitment not in VALID_COMMITMENTS:
            return _outcome_error_json(
                outcome="invalid_input",
                code="INVALID_COMMITMENT",
                message="Invalid commitment; expected one of: processed, confirmed, finalized.",
                extra=sim_extra,
            )

    raw_sig_verify = args.get("sig_verify", False)
    if raw_sig_verify is None:
        sig_verify = False
    elif isinstance(raw_sig_verify, bool):
        sig_verify = raw_sig_verify
    else:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="sig_verify must be a boolean.",
            extra=sim_extra,
        )

    raw_replace = args.get("replace_recent_blockhash", False)
    if raw_replace is None:
        replace_recent_blockhash = False
    elif isinstance(raw_replace, bool):
        replace_recent_blockhash = raw_replace
    else:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="replace_recent_blockhash must be a boolean.",
            extra=sim_extra,
        )

    if sig_verify and replace_recent_blockhash:
        return _outcome_error_json(
            outcome="invalid_input",
            code="CONFLICTING_SIMULATION_FLAGS",
            message="sig_verify and replace_recent_blockhash cannot both be enabled.",
            extra=sim_extra,
        )

    try:
        client = rpc.get_client(timeout_seconds=get_runtime_timeout_seconds())
        rpc_response = client.simulate_transaction(
            clean_tx,
            commitment=commitment,
            sig_verify=sig_verify,
            replace_recent_blockhash=replace_recent_blockhash,
        )
        if not isinstance(rpc_response, dict):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected JSON object from RPC simulation.",
                extra=sim_extra,
            )

        network = rpc.scrub_urls(str(rpc_response.get("network", "unknown")))
        endpoint_source = rpc.scrub_urls(str(rpc_response.get("endpoint_source", "unknown")))
        resolved_commitment = rpc.scrub_urls(str(rpc_response.get("commitment", commitment or "confirmed")))
        slot = rpc_response.get("slot")
        latency_ms = rpc_response.get("latency_ms")
        value = rpc_response.get("value")

        if not isinstance(value, dict):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected simulation value object from simulateTransaction.",
                network=network,
                extra=sim_extra,
            )

        return _build_simulation_payload(
            network=network,
            endpoint_source=endpoint_source,
            commitment=resolved_commitment,
            slot=slot,
            latency_ms=latency_ms,
            value=value,
            sig_verify=sig_verify,
            replace_recent_blockhash=replace_recent_blockhash,
        )
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_INPUT",
            message=rpc.scrub_urls(str(exc)),
            extra=sim_extra,
        )
    except rpc.RpcError as exc:
        clean_code = _scrub_secret(str(exc.code))
        clean_network = _scrub_secret(str(exc.network))
        clean_message = _scrub_secret(str(exc.message))
        logger.warning(
            "solana_simulate_transaction failed: code=%s network=%s message=%s",
            clean_code,
            clean_network,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code=clean_code,
            message=clean_message,
            network=clean_network,
            rpc_code=exc.rpc_code,
            http_status=exc.http_status,
            extra=sim_extra,
        )
    except Exception as exc:
        clean_message = _scrub_secret(str(exc))
        err_type = type(exc).__name__
        logger.error(
            "solana_simulate_transaction unexpected error: type=%s message=%s",
            err_type,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message=f"Unexpected error ({err_type}): {clean_message}",
            extra=sim_extra,
        )


_INSTRUCTION_INDEXING_CONVENTION: str = (
    "Top-level instruction_index is 0-based matching InstructionError[0] and "
    "transaction.message.instructions. Any CPI/inner instruction position is "
    "reported separately in inner_instruction as {parent_instruction_index, inner_index} "
    "(both 0-based) and is never placed in instruction_index. Null means not established."
)

_LOG_INVOKE_RE = re.compile(r"^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) invoke \[(\d+)\]$")
_LOG_SUCCESS_RE = re.compile(r"^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) success$")
_LOG_FAILED_RE = re.compile(r"^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) failed: (.+)$")
_CUSTOM_HEX_ERR_RE = re.compile(r"custom program error:\s*0x([0-9a-fA-F]+)")
_MAX_DIAGNOSIS_SCAN_LOGS: int = 5000


def _parse_raw_error_details(raw_err: Any) -> dict[str, Any]:
    """Extract InstructionError index, custom code, and sanitized code text."""
    if isinstance(raw_err, dict) and "InstructionError" in raw_err:
        ie = raw_err.get("InstructionError")
        if not (isinstance(ie, (list, tuple)) and len(ie) >= 2 and _is_int(ie[0]) and ie[0] >= 0):
            return {
                "kind": "malformed_instruction_error",
                "reported_top_index": None,
                "custom_code": None,
                "error_code": None,
            }
        reported_idx = ie[0]
        detail = ie[1]
        if isinstance(detail, dict) and "Custom" in detail and _is_int(detail["Custom"]) and detail["Custom"] >= 0:
            code_num = detail["Custom"]
            return {
                "kind": "instruction_custom",
                "reported_top_index": reported_idx,
                "custom_code": code_num,
                "error_code": f"Custom: {code_num}",
            }
        if isinstance(detail, str) and detail:
            return {
                "kind": "instruction_variant",
                "reported_top_index": reported_idx,
                "custom_code": None,
                "error_code": _sanitize_untrusted_text(detail, max_len=128)[0],
            }
        if isinstance(detail, dict) and len(detail) == 1:
            variant_key = next(iter(detail.keys()))
            return {
                "kind": "instruction_variant",
                "reported_top_index": reported_idx,
                "custom_code": None,
                "error_code": _sanitize_untrusted_text(str(variant_key), max_len=128)[0],
            }
        return {
            "kind": "malformed_instruction_detail",
            "reported_top_index": reported_idx,
            "custom_code": None,
            "error_code": _sanitize_untrusted_text(json.dumps(detail, ensure_ascii=True, default=str), max_len=128)[0],
        }

    if isinstance(raw_err, str) and raw_err:
        return {
            "kind": "transaction_error",
            "reported_top_index": None,
            "custom_code": None,
            "error_code": _sanitize_untrusted_text(raw_err, max_len=128)[0],
        }

    if isinstance(raw_err, dict) and len(raw_err) == 1:
        variant_key = next(iter(raw_err.keys()))
        return {
            "kind": "transaction_error",
            "reported_top_index": None,
            "custom_code": None,
            "error_code": _sanitize_untrusted_text(str(variant_key), max_len=128)[0],
        }

    return {
        "kind": "malformed_error",
        "reported_top_index": None,
        "custom_code": None,
        "error_code": None,
    }


def _trace_execution_logs(raw_logs: Any) -> dict[str, Any]:
    """Walk full sanitized program logs to reconstruct top-level and CPI call frames."""
    if not isinstance(raw_logs, list) or not raw_logs:
        return {
            "has_logs": False,
            "validator_log_truncated": False,
            "events_by_top_idx": {},
        }

    validator_log_truncated = False
    stack: list[dict[str, Any]] = []
    cur_top_idx = -1
    inner_seq: dict[int, int] = {}
    events_by_top_idx: dict[int, dict[str, Any]] = {}

    for raw_line in raw_logs[:_MAX_DIAGNOSIS_SCAN_LOGS]:
        line_text = raw_line if isinstance(raw_line, str) else str(raw_line)
        clean_line, _ = _sanitize_untrusted_text(line_text, max_len=MAX_LOG_LINE_CHARS)
        clean_line = _scrub_secret(clean_line)

        if clean_line == "Log truncated" or clean_line.startswith("Log truncated"):
            validator_log_truncated = True
            continue

        if clean_line.startswith("Program log: ") or clean_line.startswith("Program data: "):
            parsed_anchor = errors.parse_anchor_error_log(clean_line)
            if parsed_anchor is not None and stack:
                stack[-1]["anchor_errors"].append((parsed_anchor, clean_line))
            continue

        invoke_match = _LOG_INVOKE_RE.match(clean_line)
        if invoke_match is not None:
            pid = invoke_match.group(1)
            depth = int(invoke_match.group(2))
            if depth == 1:
                cur_top_idx += 1
                inner_seq[cur_top_idx] = -1
                inner_idx: int | None = None
                events_by_top_idx.setdefault(
                    cur_top_idx,
                    {
                        "top_program_id": pid,
                        "first_failure": None,
                        "unwind_pids": [],
                    },
                )
            else:
                if cur_top_idx >= 0:
                    inner_seq[cur_top_idx] = inner_seq.get(cur_top_idx, -1) + 1
                    inner_idx = inner_seq[cur_top_idx]
                else:
                    inner_idx = None
            stack.append(
                {
                    "program_id": pid,
                    "depth": depth,
                    "top_index": cur_top_idx,
                    "inner_index": inner_idx,
                    "anchor_errors": [],
                }
            )
            continue

        success_match = _LOG_SUCCESS_RE.match(clean_line)
        if success_match is not None:
            pid = success_match.group(1)
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx]["program_id"] == pid:
                    del stack[idx:]
                    break
            continue

        failed_match = _LOG_FAILED_RE.match(clean_line)
        if failed_match is not None:
            pid = failed_match.group(1)
            reason = failed_match.group(2)
            matched_frame: dict[str, Any] | None = None
            for idx in range(len(stack) - 1, -1, -1):
                if stack[idx]["program_id"] == pid:
                    matched_frame = stack[idx]
                    del stack[idx:]
                    break

            target_top_idx = matched_frame["top_index"] if matched_frame is not None else cur_top_idx
            if target_top_idx >= 0:
                top_bucket = events_by_top_idx.setdefault(
                    target_top_idx,
                    {
                        "top_program_id": None,
                        "first_failure": None,
                        "unwind_pids": [],
                    },
                )
                top_bucket["unwind_pids"].append(pid)
                if top_bucket["first_failure"] is None:
                    top_bucket["first_failure"] = {
                        "program_id": pid,
                        "depth": matched_frame["depth"] if matched_frame is not None else None,
                        "top_index": target_top_idx,
                        "inner_index": matched_frame["inner_index"] if matched_frame is not None else None,
                        "fail_reason": reason,
                        "fail_line": clean_line,
                        "anchor_errors": list(matched_frame["anchor_errors"]) if matched_frame is not None else [],
                    }

    return {
        "has_logs": True,
        "validator_log_truncated": validator_log_truncated,
        "events_by_top_idx": events_by_top_idx,
    }


def _resolve_raw_instruction_program_id(
    raw_instructions: Any,
    index: int,
    account_keys: list[dict[str, Any]],
) -> str | None:
    if not isinstance(raw_instructions, list) or not (0 <= index < len(raw_instructions)):
        return None
    normalized = _normalize_instruction(raw_instructions[index], index, account_keys, index_key="index")
    pid = normalized.get("program_id")
    return pid if isinstance(pid, str) and pid else None


def _resolve_verified_inner_instruction(
    raw_inner_groups: Any,
    account_keys: list[dict[str, Any]],
    *,
    parent_idx: int,
    inner_idx: int | None,
    expected_pid: str,
) -> tuple[dict[str, Any] | None, bool]:
    """Verify inner instruction position against meta.innerInstructions when present.

    Returns ``(inner_instruction_ref, metadata_conflict)``.
    """
    if inner_idx is None or inner_idx < 0:
        return None, False

    if isinstance(raw_inner_groups, list):
        for group in raw_inner_groups:
            if not isinstance(group, dict) or group.get("index") != parent_idx:
                continue
            instrs = group.get("instructions")
            if isinstance(instrs, list):
                if inner_idx >= len(instrs):
                    return None, True
                norm = _normalize_instruction(
                    instrs[inner_idx], inner_idx, account_keys, index_key="inner_index"
                )
                meta_pid = norm.get("program_id")
                if isinstance(meta_pid, str) and meta_pid and meta_pid != expected_pid:
                    return None, True
                return {
                    "parent_instruction_index": parent_idx,
                    "inner_index": inner_idx,
                }, False

    return {
        "parent_instruction_index": parent_idx,
        "inner_index": inner_idx,
    }, False


def _extract_hex_custom_from_reason(reason: str | None) -> int | None:
    if not isinstance(reason, str):
        return None
    match = _CUSTOM_HEX_ERR_RE.search(reason)
    if match is None:
        return None
    try:
        return int(match.group(1), 16)
    except ValueError:
        return None


def _finalize_diagnosis(
    base_payload: dict[str, Any],
    log_parts: tuple[list[str], list[str]],
    *,
    outcome: str | None = None,
    status: str | None = None,
    diagnosis_status: str,
    insufficient_evidence: bool,
    diagnosis: str,
    decoded: bool | None,
    program_id: str | None = None,
    error_code: str | None = None,
    instruction_index: int | None = None,
    inner_instruction: dict[str, Any] | None = None,
    evidence_log_line: str | None = None,
    confidence: str | None = "low",
    failure_confirmed: bool = False,
    registry_entry: errors.RegistryEntry | None = None,
    include_finding: bool = True,
) -> str:
    """Populate normalized diagnosis fields and enforce bounded JSON output."""
    if outcome is not None:
        base_payload["outcome"] = outcome
    if status is not None:
        base_payload["status"] = status

    effective_confidence = confidence
    if decoded is False:
        effective_confidence = "low"
    elif include_finding and decoded is True and not evidence_log_line:
        effective_confidence = "medium"

    prog_label = rpc.KNOWN_PROGRAMS.get(program_id) if program_id else None
    update_fields: dict[str, Any] = {
        "diagnosis_status": diagnosis_status,
        "insufficient_evidence": insufficient_evidence,
        "failure_confirmed": failure_confirmed,
        "diagnosis": diagnosis,
        "decoded": decoded,
        "program_id": program_id,
        "program_label": prog_label,
        "error_code": error_code,
        "instruction_index": instruction_index,
        "inner_instruction": inner_instruction,
        "evidence_log_line": evidence_log_line,
        "confidence": effective_confidence,
    }
    if not include_finding:
        update_fields["findings"] = []
    else:
        finding_obj: dict[str, Any] = {
            "finding": diagnosis,
            "instruction_index": instruction_index,
            "inner_instruction": inner_instruction,
            "program_id": program_id,
            "error_code": error_code,
            "decoded": bool(decoded),
            "failure_confirmed": failure_confirmed,
            "evidence_log_line": evidence_log_line,
            "confidence": effective_confidence,
        }
        if registry_entry is not None:
            finding_obj["error_name"] = registry_entry.name
            finding_obj["error_number"] = registry_entry.code
            finding_obj["registry_group"] = registry_entry.group
            finding_obj["source_url"] = registry_entry.source_url
            update_fields["error_name"] = registry_entry.name
            update_fields["error_number"] = registry_entry.code
            update_fields["registry_group"] = registry_entry.group
            update_fields["source_url"] = registry_entry.source_url
        update_fields["findings"] = [finding_obj]

    base_payload.update(update_fields)
    return _enforce_output_ceiling(base_payload, log_parts=log_parts)


def _build_diagnosis_payload(
    *,
    tx_raw: dict[str, Any],
    signature: str,
    network: str,
    endpoint_source: str,
    commitment: str,
    latency_ms: Any,
) -> str:
    analysis, log_parts = _assemble_transaction_analysis(
        tx_raw=tx_raw,
        signature=signature,
        network=network,
        endpoint_source=endpoint_source,
        commitment=commitment,
        latency_ms=latency_ms,
    )

    raw_meta = tx_raw.get("meta")
    tx_obj = tx_raw.get("transaction") if isinstance(tx_raw.get("transaction"), dict) else {}
    message = tx_obj.get("message") if isinstance(tx_obj.get("message"), dict) else {}
    raw_instructions = message.get("instructions")
    account_keys = _extract_account_keys(message, raw_meta if isinstance(raw_meta, dict) else {})

    base_payload: dict[str, Any] = {
        "ok": True,
        "outcome": analysis["outcome"],
        "status": analysis["status"],
        "found": True,
        "signature": analysis["signature"],
        "network": analysis["network"],
        "endpoint_source": analysis["endpoint_source"],
        "commitment": analysis["commitment"],
        "latency_ms": analysis["latency_ms"],
        "slot": analysis["slot"],
        "block_time": analysis["block_time"],
        "version": analysis["version"],
        "fee_lamports": analysis["fee_lamports"],
        "compute_units_consumed": analysis["compute_units_consumed"],
        "error": analysis["error"],
        "instruction_indexing_convention": _INSTRUCTION_INDEXING_CONVENTION,
        "logs_trust": analysis["logs_trust"],
        "logs_notice": analysis["logs_notice"],
        "logs": analysis["logs"],
        "logs_total": analysis["logs_total"],
        "logs_truncated": analysis["logs_truncated"],
        "truncated": analysis["truncated"],
    }

    if not isinstance(raw_meta, dict):
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            outcome="unknown",
            status="unknown",
            diagnosis_status="inconclusive",
            insufficient_evidence=True,
            diagnosis=(
                "Transaction metadata (meta) is missing or malformed; "
                "execution outcome and failure cause cannot be established."
            ),
            decoded=False,
        )

    if "err" in raw_meta:
        raw_err = raw_meta.get("err")
    elif isinstance(raw_meta.get("status"), dict) and "Err" in raw_meta["status"]:
        raw_err = raw_meta["status"]["Err"]
    else:
        raw_err = None

    if raw_err is None:
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            outcome="succeeded",
            status="succeeded",
            diagnosis_status="succeeded",
            insufficient_evidence=False,
            diagnosis="Transaction succeeded on-chain with no execution error.",
            decoded=None,
            confidence=None,
            include_finding=False,
        )

    base_payload["outcome"] = "failed_on_chain"
    base_payload["status"] = "failed_on_chain"

    err_info = _parse_raw_error_details(raw_err)
    reported_idx = err_info["reported_top_index"]
    custom_code = err_info["custom_code"]
    error_code_str = err_info["error_code"]

    top_idx_valid = (
        reported_idx is not None
        and isinstance(raw_instructions, list)
        and 0 <= reported_idx < len(raw_instructions)
    )
    resolved_top_idx: int | None = reported_idx if top_idx_valid else None
    top_program_id = (
        _resolve_raw_instruction_program_id(raw_instructions, reported_idx, account_keys)
        if top_idx_valid and reported_idx is not None
        else None
    )

    if err_info["kind"] in ("malformed_instruction_error", "malformed_error") or (
        reported_idx is not None and not top_idx_valid
    ):
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            diagnosis_status="inconclusive",
            insufficient_evidence=True,
            diagnosis=(
                "Transaction failed on-chain, but transaction error metadata is incomplete or "
                "references an out-of-range top-level instruction index; diagnosis is inconclusive."
            ),
            decoded=False,
            error_code=error_code_str,
        )

    trace = _trace_execution_logs(raw_meta.get("logMessages"))
    if not trace["has_logs"]:
        msg = (
            f"Transaction failed at top-level instruction index {resolved_top_idx}, "
            "but program logs are missing; insufficient evidence to verify the failing "
            "program or error mapping."
            if resolved_top_idx is not None
            else "Transaction failed on-chain, but program logs are missing; insufficient evidence for diagnosis."
        )
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            diagnosis_status="inconclusive",
            insufficient_evidence=True,
            diagnosis=msg,
            decoded=False,
            program_id=top_program_id,
            error_code=error_code_str,
            instruction_index=resolved_top_idx,
        )

    if resolved_top_idx is None:
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            diagnosis_status="inconclusive" if error_code_str is None else "unknown_error",
            insufficient_evidence=error_code_str is None,
            diagnosis=(
                f"Transaction failed with transaction-level error ({error_code_str or 'unknown'}) "
                "outside an indexed instruction; no verified numeric program mapping applies."
            ),
            decoded=False,
            error_code=error_code_str,
        )

    top_bucket = trace["events_by_top_idx"].get(resolved_top_idx)
    fail_event = top_bucket.get("first_failure") if isinstance(top_bucket, dict) else None
    if not isinstance(fail_event, dict):
        reason_hint = (
            "validator truncated program logs before the failure line"
            if trace["validator_log_truncated"]
            else f"no matching failure log line was found for top-level instruction index {resolved_top_idx}"
        )
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            diagnosis_status="inconclusive",
            insufficient_evidence=True,
            diagnosis=(
                f"Transaction failed at top-level instruction index {resolved_top_idx}, "
                f"but {reason_hint}; diagnosis is inconclusive."
            ),
            decoded=False,
            program_id=top_program_id,
            error_code=error_code_str,
            instruction_index=resolved_top_idx,
        )

    failing_pid = _sanitize_untrusted_text(str(fail_event["program_id"]), max_len=64)[0]
    fail_depth = fail_event.get("depth")
    logged_top_pid = top_bucket.get("top_program_id") if isinstance(top_bucket, dict) else None

    if top_program_id is not None and (
        (fail_depth == 1 and failing_pid != top_program_id)
        or (logged_top_pid is not None and logged_top_pid != top_program_id)
    ):
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            diagnosis_status="inconclusive",
            insufficient_evidence=True,
            diagnosis=(
                f"Log invocation alignment mismatch at top-level instruction index {resolved_top_idx}; "
                "refusing to attribute failure across mismatched programs."
            ),
            decoded=False,
            error_code=error_code_str,
            instruction_index=resolved_top_idx,
        )

    inner_instruction: dict[str, Any] | None = None
    if isinstance(fail_depth, int) and fail_depth >= 2:
        inner_instruction, inner_conflict = _resolve_verified_inner_instruction(
            raw_meta.get("innerInstructions"),
            account_keys,
            parent_idx=resolved_top_idx,
            inner_idx=fail_event.get("inner_index"),
            expected_pid=failing_pid,
        )
        if inner_conflict:
            inner_instruction = None

    evidence_fail_line: str = fail_event["fail_line"]
    anchor_errors: list[tuple[errors.ParsedAnchorLogError, str]] = fail_event.get("anchor_errors", [])
    matched_anchor: tuple[errors.ParsedAnchorLogError, str] | None = None
    if anchor_errors:
        if custom_code is not None:
            for parsed_a, raw_a in reversed(anchor_errors):
                if parsed_a.error_number == custom_code:
                    matched_anchor = (parsed_a, raw_a)
                    break
        if matched_anchor is None and custom_code is None:
            matched_anchor = anchor_errors[-1]

    location_desc = (
        f"top-level instruction index {resolved_top_idx} "
        f"(inner instruction {inner_instruction['inner_index']} via CPI from {top_program_id})"
        if inner_instruction is not None and top_program_id is not None
        else f"top-level instruction index {resolved_top_idx}"
    )

    # 1. Explicit AnchorError log line check (never infer Anchor from bare Custom: N)
    if matched_anchor is not None:
        parsed_a, anchor_log_line = matched_anchor
        anchor_entry = errors.lookup_anchor_framework_error(parsed_a)
        code_val = error_code_str or f"Custom: {parsed_a.error_number}"
        if anchor_entry is not None:
            return _finalize_diagnosis(
                base_payload,
                log_parts,
                diagnosis_status="recognized_error",
                insufficient_evidence=False,
                diagnosis=(
                    f"Anchor framework error {anchor_entry.name} ({anchor_entry.code}) at "
                    f"{location_desc} in program {failing_pid}: {anchor_entry.meaning}"
                ),
                decoded=True,
                program_id=failing_pid,
                error_code=code_val,
                instruction_index=resolved_top_idx,
                inner_instruction=inner_instruction,
                evidence_log_line=anchor_log_line,
                confidence="high",
                failure_confirmed=True,
                registry_entry=anchor_entry,
            )
        return _finalize_diagnosis(
            base_payload,
            log_parts,
            diagnosis_status="unknown_error",
            insufficient_evidence=False,
            diagnosis=(
                f"Unmapped Anchor program error {parsed_a.error_name} ({parsed_a.error_number}) at "
                f"{location_desc} in program {failing_pid}; not a framework-level error in the verified registry."
            ),
            decoded=False,
            program_id=failing_pid,
            error_code=code_val,
            instruction_index=resolved_top_idx,
            inner_instruction=inner_instruction,
            evidence_log_line=anchor_log_line,
            confidence="low",
            failure_confirmed=True,
        )

    # 2. Program-identity-gated lookup (System, SPL Token, Associated Token Account ONLY)
    hex_code = _extract_hex_custom_from_reason(fail_event.get("fail_reason"))
    lookup_code = custom_code if custom_code is not None else hex_code
    if lookup_code is not None and (custom_code is None or hex_code is None or custom_code == hex_code):
        reg_entry = errors.lookup_program_error(failing_pid, lookup_code)
        if reg_entry is not None:
            prog_label = rpc.KNOWN_PROGRAMS.get(failing_pid) or reg_entry.group
            return _finalize_diagnosis(
                base_payload,
                log_parts,
                diagnosis_status="recognized_error",
                insufficient_evidence=False,
                diagnosis=(
                    f"{prog_label} error {reg_entry.name} ({reg_entry.code}) at "
                    f"{location_desc} ({failing_pid}): {reg_entry.meaning}"
                ),
                decoded=True,
                program_id=failing_pid,
                error_code=error_code_str or f"Custom: {reg_entry.code}",
                instruction_index=resolved_top_idx,
                inner_instruction=inner_instruction,
                evidence_log_line=evidence_fail_line,
                confidence="high",
                failure_confirmed=True,
                registry_entry=reg_entry,
            )

    # 3. Unknown program or unknown/unverified error code -> NEVER guess
    prog_label = rpc.KNOWN_PROGRAMS.get(failing_pid)
    label_suffix = f" ({prog_label})" if prog_label else ""
    code_display = error_code_str or (f"Custom: {lookup_code}" if lookup_code is not None else "unknown")
    return _finalize_diagnosis(
        base_payload,
        log_parts,
        diagnosis_status="unknown_error",
        insufficient_evidence=False,
        diagnosis=(
            f"Unknown or unverified error ({code_display}) at {location_desc} "
            f"in program {failing_pid}{label_suffix}; no verified mapping is available in the static registry."
        ),
        decoded=False,
        program_id=failing_pid,
        error_code=code_display,
        instruction_index=resolved_top_idx,
        inner_instruction=inner_instruction,
        evidence_log_line=evidence_fail_line,
        confidence="low",
        failure_confirmed=True,
    )


def solana_diagnose_transaction(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Produce an evidence-backed, read-only diagnosis of a Solana transaction."""
    del kwargs

    diag_extra = {
        "found": None,
        "diagnosis_status": "invalid_input",
        "insufficient_evidence": True,
        "failure_confirmed": False,
        "decoded": None,
        "program_id": None,
        "error_code": None,
        "instruction_index": None,
        "inner_instruction": None,
        "evidence_log_line": None,
        "confidence": None,
        "findings": [],
        "instruction_indexing_convention": _INSTRUCTION_INDEXING_CONVENTION,
    }
    fetched, error_json = _fetch_transaction_payload(
        tool_name="solana_diagnose_transaction",
        args=args,
        error_extra=diag_extra,
    )
    if error_json is not None or fetched is None:
        # Ensure rpc_error carries matching diagnosis_status rather than invalid_input.
        if error_json is not None:
            try:
                parsed = json.loads(error_json)
                if isinstance(parsed, dict) and parsed.get("outcome") in ("rpc_error", "invalid_input"):
                    parsed["diagnosis_status"] = parsed["outcome"]
                    return json.dumps(parsed)
            except Exception:
                pass
        return error_json or _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message="Transaction fetch failed unexpectedly.",
            extra={**diag_extra, "diagnosis_status": "rpc_error"},
        )

    tx_raw = fetched["tx_raw"]
    if tx_raw is None:
        return json.dumps(
            {
                "ok": True,
                "outcome": "not_found",
                "status": "not_found",
                "diagnosis_status": "not_found",
                "insufficient_evidence": False,
                "failure_confirmed": False,
                "found": False,
                "signature": fetched["signature"],
                "network": fetched["network"],
                "endpoint_source": fetched["endpoint_source"],
                "commitment": fetched["commitment"],
                "latency_ms": fetched["latency_ms"],
                "diagnosis": "Transaction not found at the requested commitment level.",
                "decoded": None,
                "program_id": None,
                "program_label": None,
                "error": None,
                "error_code": None,
                "instruction_index": None,
                "inner_instruction": None,
                "evidence_log_line": None,
                "confidence": None,
                "findings": [],
                "instruction_indexing_convention": _INSTRUCTION_INDEXING_CONVENTION,
            }
        )

    return _build_diagnosis_payload(
        tx_raw=tx_raw,
        signature=fetched["signature"],
        network=fetched["network"],
        endpoint_source=fetched["endpoint_source"],
        commitment=fetched["commitment"],
        latency_ms=fetched["latency_ms"],
    )


# ---------------------------------------------------------------------------
# ComputeBudget Instruction Decoding & Fee Cross-Check
#
# Verified against official Solana SDK & Agave validator source code:
# - Instruction enum and Borsh LE byte layouts:
#   https://github.com/anza-xyz/solana-sdk/blob/c64de3982894f2f52d21ce84d89b7eae54fb2424/compute-budget-interface/src/lib.rs
#   (commit c64de3982894f2f52d21ce84d89b7eae54fb2424, L27-L90):
#     0: Unused (deprecated RequestUnits; left undecoded)
#     1: RequestHeapFrame(u32) -> 5 bytes total (u8 tag + u32 LE)
#     2: SetComputeUnitLimit(u32) -> 5 bytes total (u8 tag + u32 LE)
#     3: SetComputeUnitPrice(u64) -> 9 bytes total (u8 tag + u64 LE micro-lamports)
#     4: SetLoadedAccountsDataSizeLimit(u32) -> 5 bytes total (u8 tag + u32 LE)
# - Duplicate ComputeBudget rejection, MAX_COMPUTE_UNIT_LIMIT clamp, & default compute_unit_price = 0:
#   https://github.com/anza-xyz/agave/blob/a2d903634284021235b00e57da3e26633c6046ad/compute-budget-instruction/src/compute_budget_instruction_details.rs
#   (commit a2d903634284021235b00e57da3e26633c6046ad, L119-L132, L157-L180)
# - MAX_COMPUTE_UNIT_LIMIT = 1_400_000 runtime clamp constant:
#   https://github.com/anza-xyz/agave/blob/a2d903634284021235b00e57da3e26633c6046ad/program-runtime/src/execution_budget.rs#L26
#   (commit a2d903634284021235b00e57da3e26633c6046ad, L26)
# - Priority fee rounding formula ceil(limit * price / 1_000_000):
#   https://github.com/anza-xyz/agave/blob/a2d903634284021235b00e57da3e26633c6046ad/compute-budget/src/compute_budget_limits.rs
#   (commit a2d903634284021235b00e57da3e26633c6046ad, L30, L54-L67)
# - Precompile signature fee program IDs:
#   https://github.com/anza-xyz/solana-sdk/blob/c64de3982894f2f52d21ce84d89b7eae54fb2424/sdk-ids/src/lib.rs
#   and https://github.com/anza-xyz/agave/blob/a2d903634284021235b00e57da3e26633c6046ad/fee/src/lib.rs
# ---------------------------------------------------------------------------

COMPUTE_BUDGET_PROGRAM_ID: str = "ComputeBudget111111111111111111111111111111"
MAX_COMPUTE_UNIT_LIMIT: int = 1_400_000
_MAX_COMPUTE_UNIT_LIMIT_SOURCE: str = (
    "https://github.com/anza-xyz/agave/blob/"
    "a2d903634284021235b00e57da3e26633c6046ad/"
    "program-runtime/src/execution_budget.rs#L26"
)
_PRECOMPILE_SIG_PROGRAM_IDS: frozenset[str] = frozenset(
    {
        "Ed25519SigVerify111111111111111111111111111",
        "KeccakSecp256k11111111111111111111111111111",
        "Secp256r1SigVerify1111111111111111111111111",
    }
)
_COMPUTE_BUDGET_PRICE_DEFAULT_SOURCE: str = (
    "https://github.com/anza-xyz/agave/blob/"
    "a2d903634284021235b00e57da3e26633c6046ad/"
    "compute-budget-instruction/src/compute_budget_instruction_details.rs#L127-L132"
)
_COMPUTE_BUDGET_DUPLICATE_SOURCE: str = (
    "https://github.com/anza-xyz/agave/blob/"
    "a2d903634284021235b00e57da3e26633c6046ad/"
    "compute-budget-instruction/src/compute_budget_instruction_details.rs#L157-L180"
)

_COMPUTE_BUDGET_VARIANTS: dict[int, tuple[str, int, str, str]] = {
    1: ("RequestHeapFrame", 5, "bytes", "heap_bytes"),
    2: ("SetComputeUnitLimit", 5, "compute_units", "compute_units"),
    3: ("SetComputeUnitPrice", 9, "micro_lamports_per_cu", "micro_lamports"),
    4: ("SetLoadedAccountsDataSizeLimit", 5, "bytes", "loaded_accounts_data_size_bytes"),
}

_CONSUMED_UNITS_RE = re.compile(
    r"^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) consumed (\d+) of (\d+) compute units$"
)
_CU_EXHAUSTED_RE = re.compile(
    r"(exceeded CUs meter|ComputationalBudgetExceeded|computational budget exceeded)",
    re.IGNORECASE,
)


def _decode_compute_budget_instruction(idx: int, instr: Any) -> dict[str, Any]:
    """Decode one ComputeBudget instruction using verified Borsh little-endian layouts."""
    raw_data = instr.get("data") if isinstance(instr, dict) else None
    clean_raw_data = (
        _sanitize_untrusted_text(raw_data, max_len=MAX_UNPARSED_DATA_CHARS)[0]
        if isinstance(raw_data, str)
        else None
    )

    if not isinstance(raw_data, str):
        return {
            "instruction_index": idx,
            "program_id": COMPUTE_BUDGET_PROGRAM_ID,
            "discriminator": None,
            "variant": None,
            "decoded": False,
            "deprecated": False,
            "value": None,
            "raw_data": clean_raw_data,
            "reason": "Missing or non-string base58 instruction data.",
        }

    try:
        raw_bytes = rpc.decode_base58(raw_data, label="Instruction data")
    except ValueError as exc:
        return {
            "instruction_index": idx,
            "program_id": COMPUTE_BUDGET_PROGRAM_ID,
            "discriminator": None,
            "variant": None,
            "decoded": False,
            "deprecated": False,
            "value": None,
            "raw_data": clean_raw_data,
            "reason": f"Invalid base58 instruction data ({rpc.scrub_urls(str(exc))}).",
        }

    if len(raw_bytes) == 0:
        return {
            "instruction_index": idx,
            "program_id": COMPUTE_BUDGET_PROGRAM_ID,
            "discriminator": None,
            "variant": None,
            "decoded": False,
            "deprecated": False,
            "value": None,
            "raw_data": clean_raw_data,
            "reason": "Empty ComputeBudget instruction data (expected at least 1 discriminator byte).",
        }

    tag = raw_bytes[0]
    if tag == 0:
        return {
            "instruction_index": idx,
            "program_id": COMPUTE_BUDGET_PROGRAM_ID,
            "discriminator": 0,
            "variant": "RequestUnits",
            "decoded": False,
            "deprecated": True,
            "value": None,
            "actual_bytes": len(raw_bytes),
            "raw_data": clean_raw_data,
            "reason": (
                "Discriminator 0 (deprecated RequestUnits / Unused) is deprecated in "
                "ComputeBudgetInstruction and intentionally left undecoded."
            ),
        }

    spec = _COMPUTE_BUDGET_VARIANTS.get(tag)
    if spec is None:
        return {
            "instruction_index": idx,
            "program_id": COMPUTE_BUDGET_PROGRAM_ID,
            "discriminator": tag,
            "variant": None,
            "decoded": False,
            "deprecated": False,
            "value": None,
            "actual_bytes": len(raw_bytes),
            "raw_data": clean_raw_data,
            "reason": f"Unknown ComputeBudget instruction discriminator: {tag}.",
        }

    variant_name, expected_len, unit, field_label = spec
    if len(raw_bytes) != expected_len:
        return {
            "instruction_index": idx,
            "program_id": COMPUTE_BUDGET_PROGRAM_ID,
            "discriminator": tag,
            "variant": variant_name,
            "decoded": False,
            "deprecated": False,
            "value": None,
            "expected_bytes": expected_len,
            "actual_bytes": len(raw_bytes),
            "raw_data": clean_raw_data,
            "reason": (
                f"Invalid data length for {variant_name} (discriminator {tag}): "
                f"expected {expected_len} bytes, got {len(raw_bytes)}."
            ),
        }

    decoded_val = int.from_bytes(raw_bytes[1:expected_len], "little")
    return {
        "instruction_index": idx,
        "program_id": COMPUTE_BUDGET_PROGRAM_ID,
        "discriminator": tag,
        "variant": variant_name,
        "decoded": True,
        "deprecated": False,
        "value": decoded_val,
        "unit": unit,
        "field": field_label,
        "raw_data": clean_raw_data,
    }


def _summarize_duplicate_variant(
    occurrences: list[dict[str, Any]],
    *,
    variant_name: str,
) -> dict[str, Any]:
    count = len(occurrences)
    is_dup = count > 1
    status = "ambiguous" if is_dup else ("single" if count == 1 else "none")
    return {
        "variant": variant_name,
        "count": count,
        "is_duplicate": is_dup,
        "effective_value_determinable": count == 1,
        "effective_value_status": status,
        "occurrences": occurrences,
        "runtime_behavior": (
            "Agave rejects transactions containing duplicate ComputeBudget instructions "
            "of the same kind with TransactionError::DuplicateInstruction; effective value "
            "cannot be determined without choosing arbitrarily."
            if is_dup
            else None
        ),
        "runtime_source_url": _COMPUTE_BUDGET_DUPLICATE_SOURCE if is_dup else None,
    }


def _inspect_compute_logs(
    raw_logs: Any,
    raw_err: Any,
    *,
    max_scan_lines: int = _MAX_DIAGNOSIS_SCAN_LOGS,
) -> tuple[list[dict[str, Any]], int, bool, list[str]]:
    """Extract consumed-CU log observations and explicit CU-exhaustion evidence."""
    observations: list[dict[str, Any]] = []
    total_observations = 0
    exhausted_evidence: list[str] = []

    if isinstance(raw_logs, list):
        for raw_line in raw_logs[:max_scan_lines]:
            line_text = raw_line if isinstance(raw_line, str) else str(raw_line)
            clean_line = _scrub_secret(_sanitize_untrusted_text(line_text, max_len=MAX_LOG_LINE_CHARS)[0])
            consumed_match = _CONSUMED_UNITS_RE.match(clean_line)
            if consumed_match is not None:
                total_observations += 1
                if len(observations) < MAX_INSTRUCTIONS:
                    observations.append(
                        {
                            "program_id": consumed_match.group(1),
                            "consumed_units": int(consumed_match.group(2)),
                            "remaining_budget_units": int(consumed_match.group(3)),
                            "log_line": clean_line,
                        }
                    )
            if _CU_EXHAUSTED_RE.search(clean_line) is not None and len(exhausted_evidence) < 8:
                exhausted_evidence.append(clean_line)

    if raw_err is not None:
        err_text = json.dumps(raw_err, ensure_ascii=True, default=str)
        if "ComputationalBudgetExceeded" in err_text and "meta.err: ComputationalBudgetExceeded" not in exhausted_evidence:
            exhausted_evidence.append("meta.err: ComputationalBudgetExceeded")

    return observations, total_observations, bool(exhausted_evidence), exhausted_evidence


def _build_fee_cross_check(
    *,
    actual_fee: int | None,
    signature_count: int | None,
    priority_fee_lamports: int | None,
    price_occurrences: list[dict[str, Any]],
    limit_occurrences: list[dict[str, Any]],
    has_undecoded_cb: bool,
    has_precompile: bool,
    precompile_programs: list[str],
) -> dict[str, Any]:
    base_caveats = [
        "Signature fees can also include signatures verified by ed25519, secp256k1, and secp256r1 precompile programs.",
        "The cluster per-signature lamport rate (assumed 5000 lamports here) can change across epochs or clusters.",
    ]

    if has_precompile:
        return {
            "status": "cannot_verify",
            "expected_fee_lamports": None,
            "actual_fee_lamports": actual_fee,
            "signature_count": signature_count,
            "priority_fee_lamports_used": None,
            "reason": (
                "Transaction contains signature verification precompile instruction(s) "
                f"({', '.join(precompile_programs)}), which add signature fees not inferred "
                "from transaction.signatures alone."
            ),
            "caveats": base_caveats,
        }

    if actual_fee is None:
        return {
            "status": "cannot_verify",
            "expected_fee_lamports": None,
            "actual_fee_lamports": None,
            "signature_count": signature_count,
            "priority_fee_lamports_used": None,
            "reason": "Missing or invalid meta.fee; cannot verify fee.",
            "caveats": base_caveats,
        }

    if signature_count is None:
        return {
            "status": "cannot_verify",
            "expected_fee_lamports": None,
            "actual_fee_lamports": actual_fee,
            "signature_count": None,
            "priority_fee_lamports_used": None,
            "reason": "Missing transaction signature count; cannot calculate base signature fee.",
            "caveats": base_caveats,
        }

    priority_source: str
    used_priority_fee: int | None = None
    if priority_fee_lamports is not None:
        used_priority_fee = priority_fee_lamports
        priority_source = "explicit_limit_and_price"
    elif len(price_occurrences) == 0 and not has_undecoded_cb:
        # Verified in Agave: absent SetComputeUnitPrice defaults compute_unit_price to 0 micro-lamports.
        used_priority_fee = 0
        priority_source = "default_zero_price_no_instruction"
    else:
        if len(limit_occurrences) > 1 or len(price_occurrences) > 1:
            reason = (
                "Duplicate ComputeBudget instructions make requested compute limit or price ambiguous."
            )
        elif has_undecoded_cb:
            reason = (
                "Transaction contains undecoded or deprecated ComputeBudget instructions; "
                "cannot assume priority fee."
            )
        else:
            reason = (
                "SetComputeUnitPrice is present without an explicit SetComputeUnitLimit; "
                "default transaction compute limit depends on instruction types and active cluster features."
            )
        return {
            "status": "cannot_verify",
            "expected_fee_lamports": None,
            "actual_fee_lamports": actual_fee,
            "signature_count": signature_count,
            "priority_fee_lamports_used": None,
            "reason": reason,
            "caveats": base_caveats,
        }

    expected_fee = 5000 * signature_count + used_priority_fee
    if actual_fee == expected_fee:
        res: dict[str, Any] = {
            "status": "consistent",
            "expected_fee_lamports": expected_fee,
            "actual_fee_lamports": actual_fee,
            "difference_lamports": 0,
            "signature_count": signature_count,
            "signature_fee_lamports": 5000 * signature_count,
            "priority_fee_lamports_used": used_priority_fee,
            "priority_fee_source": priority_source,
            "reason": "Observed meta.fee matches 5000 * signature_count + priority_fee_lamports.",
            "caveats": base_caveats,
        }
        if priority_source == "default_zero_price_no_instruction":
            res["default_price_source_url"] = _COMPUTE_BUDGET_PRICE_DEFAULT_SOURCE
        return res

    res = {
        "status": "mismatch (unexplained)",
        "expected_fee_lamports": expected_fee,
        "actual_fee_lamports": actual_fee,
        "difference_lamports": actual_fee - expected_fee,
        "signature_count": signature_count,
        "signature_fee_lamports": 5000 * signature_count,
        "priority_fee_lamports_used": used_priority_fee,
        "priority_fee_source": priority_source,
        "reason": (
            f"Observed meta.fee ({actual_fee}) differs from expected "
            f"5000 * {signature_count} + {used_priority_fee} = {expected_fee} lamports; "
            "this may result from precompile signature fees or a changed per-signature lamport rate."
        ),
        "caveats": base_caveats,
    }
    if priority_source == "default_zero_price_no_instruction":
        res["default_price_source_url"] = _COMPUTE_BUDGET_PRICE_DEFAULT_SOURCE
    return res


def _build_compute_analysis_payload(
    *,
    tx_raw: dict[str, Any],
    signature: str,
    network: str,
    endpoint_source: str,
    commitment: str,
    latency_ms: Any,
) -> str:
    raw_meta = tx_raw.get("meta")
    tx_obj = tx_raw.get("transaction") if isinstance(tx_raw.get("transaction"), dict) else {}
    message = tx_obj.get("message") if isinstance(tx_obj.get("message"), dict) else {}
    raw_instructions = message.get("instructions")

    if not isinstance(raw_meta, dict):
        meta: dict[str, Any] = {}
        outcome = "unknown"
        status = "unknown"
        raw_err = None
        clean_err = None
    else:
        meta = raw_meta
        if "err" in meta:
            raw_err = meta.get("err")
        elif isinstance(meta.get("status"), dict) and "Err" in meta["status"]:
            raw_err = meta["status"]["Err"]
        else:
            raw_err = None

        if raw_err is None:
            outcome = "succeeded"
            status = "succeeded"
            clean_err = None
        else:
            outcome = "failed_on_chain"
            status = "failed"
            clean_err = _sanitize_untrusted_value(raw_err, max_str_len=512)

    account_keys = _extract_account_keys(message, meta)

    cb_instructions: list[dict[str, Any]] = []
    limit_occurrences: list[dict[str, Any]] = []
    price_occurrences: list[dict[str, Any]] = []
    heap_occurrences: list[dict[str, Any]] = []
    loaded_size_occurrences: list[dict[str, Any]] = []
    has_undecoded_cb = False
    precompile_programs: list[str] = []

    if isinstance(raw_instructions, list):
        for idx, instr in enumerate(raw_instructions):
            pid = _resolve_raw_instruction_program_id(raw_instructions, idx, account_keys)
            if pid in _PRECOMPILE_SIG_PROGRAM_IDS and pid not in precompile_programs:
                precompile_programs.append(pid)
            if pid != COMPUTE_BUDGET_PROGRAM_ID:
                continue

            decoded_instr = _decode_compute_budget_instruction(idx, instr)
            cb_instructions.append(decoded_instr)

            if not decoded_instr.get("decoded"):
                has_undecoded_cb = True
                continue

            occ = {"instruction_index": idx, "value": decoded_instr["value"]}
            tag = decoded_instr.get("discriminator")
            if tag == 1:
                heap_occurrences.append(occ)
            elif tag == 2:
                limit_occurrences.append(occ)
            elif tag == 3:
                price_occurrences.append(occ)
            elif tag == 4:
                loaded_size_occurrences.append(occ)

    if len(limit_occurrences) == 1:
        requested_limit: int | None = limit_occurrences[0]["value"]
        effective_limit: int | None = min(requested_limit, MAX_COMPUTE_UNIT_LIMIT)
        limit_clamped = requested_limit > MAX_COMPUTE_UNIT_LIMIT
        limit_clamp_note: str | None = (
            f"Requested compute unit limit ({requested_limit}) exceeds runtime "
            f"MAX_COMPUTE_UNIT_LIMIT ({MAX_COMPUTE_UNIT_LIMIT}); clamped to "
            f"{effective_limit} ({_MAX_COMPUTE_UNIT_LIMIT_SOURCE})."
            if limit_clamped
            else None
        )
        limit_note = "explicitly set via SetComputeUnitLimit"
    elif len(limit_occurrences) > 1:
        requested_limit = None
        effective_limit = None
        limit_clamped = False
        limit_clamp_note = None
        limit_note = "not set explicitly; multiple SetComputeUnitLimit instructions make effective limit ambiguous"
    else:
        requested_limit = None
        effective_limit = None
        limit_clamped = False
        limit_clamp_note = None
        limit_note = "not set explicitly"

    if len(price_occurrences) == 1:
        requested_price: int | None = price_occurrences[0]["value"]
        price_note = "explicitly set via SetComputeUnitPrice"
    elif len(price_occurrences) > 1:
        requested_price = None
        price_note = "ambiguous; multiple SetComputeUnitPrice instructions present"
    else:
        requested_price = None
        price_note = "not set explicitly (runtime compute_unit_price defaults to 0)"

    requested_heap_bytes = heap_occurrences[0]["value"] if len(heap_occurrences) == 1 else None
    loaded_accounts_limit = loaded_size_occurrences[0]["value"] if len(loaded_size_occurrences) == 1 else None

    raw_cu = meta.get("computeUnitsConsumed")
    consumed_units: int | None = raw_cu if (_is_int(raw_cu) and raw_cu >= 0) else None

    if effective_limit is not None and consumed_units is not None:
        headroom_units: int | None = effective_limit - consumed_units
        if effective_limit == 0:
            headroom_percent: float | None = None
            headroom_percent_note: str | None = "undefined when effective_compute_unit_limit is 0"
        else:
            headroom_percent = round(((effective_limit - consumed_units) * 100) / effective_limit, 2)
            headroom_percent_note = None
        near_limit: bool | None = (10 * consumed_units) >= (9 * effective_limit)
    else:
        headroom_units = None
        headroom_percent = None
        headroom_percent_note = None
        near_limit = None

    if effective_limit is not None and requested_price is not None:
        # Exact integer arithmetic: ceil(effective_limit * price_micro_lamports / 1_000_000)
        priority_fee_lamports: int | None = (effective_limit * requested_price + 999_999) // 1_000_000
    else:
        priority_fee_lamports = None

    raw_fee = meta.get("fee")
    actual_fee: int | None = raw_fee if (_is_int(raw_fee) and raw_fee >= 0) else None
    raw_sigs = tx_obj.get("signatures")
    signature_count: int | None = len(raw_sigs) if (isinstance(raw_sigs, list) and len(raw_sigs) > 0) else None

    fee_cross_check = _build_fee_cross_check(
        actual_fee=actual_fee,
        signature_count=signature_count,
        priority_fee_lamports=priority_fee_lamports,
        price_occurrences=price_occurrences,
        limit_occurrences=limit_occurrences,
        has_undecoded_cb=has_undecoded_cb,
        has_precompile=bool(precompile_programs),
        precompile_programs=precompile_programs,
    )

    raw_logs = meta.get("logMessages")
    log_observations, log_obs_total, compute_limit_exceeded, exhausted_evidence = _inspect_compute_logs(
        raw_logs, raw_err
    )
    logs, logs_total, logs_truncated, head_lines, tail_lines = _extract_logs_parts(raw_logs)

    cb_total = len(cb_instructions)
    cb_truncated = cb_total > MAX_INSTRUCTIONS
    if cb_truncated:
        cb_instructions = cb_instructions[:MAX_INSTRUCTIONS]

    slot = tx_raw.get("slot") if _is_int(tx_raw.get("slot")) else None
    block_time = tx_raw.get("blockTime") if _is_int(tx_raw.get("blockTime")) else None
    raw_version = tx_raw.get("version")
    version = raw_version if (isinstance(raw_version, str) or _is_int(raw_version)) else None

    payload: dict[str, Any] = {
        "ok": True,
        "outcome": outcome,
        "status": status,
        "found": True,
        "signature": signature,
        "network": rpc.scrub_urls(str(network)),
        "endpoint_source": rpc.scrub_urls(str(endpoint_source)),
        "commitment": commitment,
        "latency_ms": latency_ms,
        "slot": slot,
        "block_time": block_time,
        "version": version,
        "error": clean_err,
        "compute_budget_instructions": cb_instructions,
        "compute_budget_instructions_total": cb_total,
        "compute_budget_instructions_truncated": cb_truncated,
        "requested_compute_unit_limit": requested_limit,
        "effective_compute_unit_limit": effective_limit,
        "compute_unit_limit_clamped": limit_clamped,
        "compute_unit_limit_clamp_note": limit_clamp_note,
        "requested_compute_unit_limit_note": limit_note,
        "requested_compute_unit_price_micro_lamports": requested_price,
        "requested_compute_unit_price_note": price_note,
        "requested_heap_frame_bytes": requested_heap_bytes,
        "loaded_accounts_data_size_limit_bytes": loaded_accounts_limit,
        "compute_units_consumed": consumed_units,
        "headroom_units": headroom_units,
        "headroom_percent": headroom_percent,
        "near_limit": near_limit,
        "near_limit_heuristic": (
            "Heuristic: true when compute_units_consumed >= 90% of "
            "effective_compute_unit_limit (requested limit clamped to 1,400,000; "
            "null when comparison cannot be made)."
        ),
        "priority_fee_lamports": priority_fee_lamports,
        "fee_lamports": actual_fee,
        "transaction_signature_count": signature_count,
        "duplicates": {
            "set_compute_unit_limit": _summarize_duplicate_variant(
                limit_occurrences, variant_name="SetComputeUnitLimit"
            ),
            "set_compute_unit_price": _summarize_duplicate_variant(
                price_occurrences, variant_name="SetComputeUnitPrice"
            ),
        },
        "fee_cross_check": fee_cross_check,
        "compute_limit_exceeded": compute_limit_exceeded,
        "compute_limit_exceeded_evidence": exhausted_evidence,
        "log_compute_observations": log_observations,
        "log_compute_observations_total": log_obs_total,
        "log_compute_note": (
            "In 'consumed X of Y compute units' logs, Y is remaining compute budget at "
            "that execution point, not necessarily requested_compute_unit_limit. "
            "meta.computeUnitsConsumed is authoritative."
        ),
        "logs_trust": "untrusted_program_logs",
        "logs_notice": _LOGS_NOTICE,
        "logs": logs,
        "logs_total": logs_total,
        "logs_truncated": logs_truncated,
        "truncated": bool(logs_truncated or cb_truncated),
    }
    if headroom_percent_note is not None:
        payload["headroom_percent_note"] = headroom_percent_note

    return _enforce_output_ceiling(payload, log_parts=(head_lines, tail_lines))


def solana_analyze_compute(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Analyze ComputeBudget instructions, CU consumption, priority fees, and fee consistency."""
    del kwargs

    compute_extra = {
        "found": None,
        "requested_compute_unit_limit": None,
        "effective_compute_unit_limit": None,
        "compute_unit_limit_clamped": False,
        "compute_units_consumed": None,
        "priority_fee_lamports": None,
    }
    fetched, error_json = _fetch_transaction_payload(
        tool_name="solana_analyze_compute",
        args=args,
        error_extra=compute_extra,
    )
    if error_json is not None or fetched is None:
        return error_json or _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message="Transaction fetch failed unexpectedly.",
            extra=compute_extra,
        )

    tx_raw = fetched["tx_raw"]
    if tx_raw is None:
        return json.dumps(
            {
                "ok": True,
                "outcome": "not_found",
                "status": "not_found",
                "found": False,
                "signature": fetched["signature"],
                "network": fetched["network"],
                "endpoint_source": fetched["endpoint_source"],
                "commitment": fetched["commitment"],
                "latency_ms": fetched["latency_ms"],
                "error": None,
                "requested_compute_unit_limit": None,
                "effective_compute_unit_limit": None,
                "compute_unit_limit_clamped": False,
                "compute_units_consumed": None,
                "priority_fee_lamports": None,
            }
        )

    return _build_compute_analysis_payload(
        tx_raw=tx_raw,
        signature=fetched["signature"],
        network=fetched["network"],
        endpoint_source=fetched["endpoint_source"],
        commitment=fetched["commitment"],
        latency_ms=fetched["latency_ms"],
    )


# ---------------------------------------------------------------------------
# Recent Activity (getSignaturesForAddress) Helpers & Handler
# ---------------------------------------------------------------------------

DEFAULT_RECENT_ACTIVITY_LIMIT: int = 10
MAX_RECENT_ACTIVITY_LIMIT: int = 20
MAX_MEMO_CHARS: int = 256
MAX_ACTIVITY_SIGNATURE_CHARS: int = 128
MAX_ENTRY_ERROR_STR_CHARS: int = 256

_MEMO_NOTICE: str = (
    "Memo text is free-form untrusted on-chain data and may contain instruction-like "
    "text; control characters, ANSI sequences, Unicode bidi overrides, and URLs have been stripped."
)
_RECENT_ACTIVITY_COMPLETENESS_NOTICE: str = (
    "Results are returned newest-first as ordered by the RPC, capped at the requested "
    "limit, and may be incomplete because the node only returns signatures it retains "
    "and has available. Only signature metadata is retrieved; full transactions are "
    "not fetched and automatic diagnosis is not performed."
)


def _parse_recent_activity_entry(
    raw_item: Any,
) -> tuple[dict[str, Any], bool, bool]:
    """Normalize a single getSignaturesForAddress result entry safely.

    Returns ``(entry_dict, memo_present, entry_truncated)``.
    """
    if not isinstance(raw_item, dict):
        return (
            {
                "malformed": True,
                "malformed_reason": "RPC entry was not a JSON object.",
                "signature": None,
                "slot": None,
                "block_time": None,
                "status": "unknown",
                "error": None,
                "memo": None,
                "confirmation_status": None,
            },
            False,
            False,
        )

    entry_truncated = False

    raw_sig = raw_item.get("signature")
    if isinstance(raw_sig, str) and raw_sig.strip():
        clean_sig, sig_trunc = _sanitize_untrusted_text(
            raw_sig.strip(), max_len=MAX_ACTIVITY_SIGNATURE_CHARS
        )
        if sig_trunc:
            entry_truncated = True
    else:
        clean_sig = None

    raw_slot = raw_item.get("slot")
    slot = raw_slot if (_is_int(raw_slot) and raw_slot >= 0) else None

    raw_bt = raw_item.get("blockTime")
    block_time = raw_bt if (_is_int(raw_bt) and raw_bt >= 0) else None

    if "err" not in raw_item:
        entry_status = "unknown"
        clean_err = None
    else:
        raw_err = raw_item.get("err")
        if raw_err is None:
            entry_status = "succeeded"
            clean_err = None
        elif isinstance(raw_err, bool) or (
            isinstance(raw_err, (dict, list, str)) and len(raw_err) == 0
        ) or not isinstance(raw_err, (dict, list, str)):
            entry_status = "unknown"
            clean_err = None
        else:
            entry_status = "failed"
            clean_err = _sanitize_untrusted_value(raw_err, max_str_len=MAX_ENTRY_ERROR_STR_CHARS)

    raw_memo = raw_item.get("memo")
    memo_present = isinstance(raw_memo, str)
    if memo_present:
        clean_memo, memo_trunc = _sanitize_untrusted_text(raw_memo, max_len=MAX_MEMO_CHARS)
        if memo_trunc:
            entry_truncated = True
    else:
        clean_memo = None
        memo_trunc = False

    raw_cs = raw_item.get("confirmationStatus")
    confirmation_status = (
        raw_cs if (isinstance(raw_cs, str) and raw_cs in VALID_COMMITMENTS) else None
    )

    entry: dict[str, Any] = {
        "signature": clean_sig,
        "slot": slot,
        "block_time": block_time,
        "status": entry_status,
        "error": clean_err,
        "memo": clean_memo,
        "confirmation_status": confirmation_status,
    }
    if memo_trunc:
        entry["memo_truncated"] = True

    return entry, memo_present, entry_truncated


def _enforce_recent_activity_ceiling(payload: dict[str, Any]) -> str:
    """Cap output size: shorten/drop memos first, then error details, keeping metadata intact."""
    if _serialized_size(payload) <= MAX_OUTPUT_CHARS:
        return json.dumps(payload)

    payload["truncated"] = True
    entries = payload.get("entries")
    if not isinstance(entries, list):
        return json.dumps(payload)

    # Pass 1: shorten then drop memos first.
    for target_len in (64, 24, 0):
        if _serialized_size(payload) <= MAX_OUTPUT_CHARS:
            break
        changed = False
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("memo"), str):
                continue
            if target_len == 0:
                entry["memo"] = None
            else:
                shortened, _ = _truncate_text(entry["memo"], target_len)
                entry["memo"] = shortened
            entry["memo_truncated"] = True
            changed = True
        if changed:
            payload["memos_truncated"] = True

    # Pass 2: shorten then drop error details next while keeping signature/slot/block_time/status/confirmation_status.
    if _serialized_size(payload) > MAX_OUTPUT_CHARS:
        changed = False
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("error") is None:
                continue
            entry["error"] = {"_truncated": True}
            entry["error_truncated"] = True
            changed = True
        if changed:
            payload["errors_truncated"] = True

    if _serialized_size(payload) > MAX_OUTPUT_CHARS:
        changed = False
        for entry in entries:
            if not isinstance(entry, dict) or entry.get("error") is None:
                continue
            entry["error"] = None
            entry["error_truncated"] = True
            changed = True
        if changed:
            payload["errors_truncated"] = True

    # Hard fallback only if still above MAX_OUTPUT_CHARS (preserving already computed counts).
    while len(entries) > 1 and _serialized_size(payload) > MAX_OUTPUT_CHARS:
        entries.pop()
        payload["entries_truncated"] = True

    return json.dumps(payload)


def solana_get_recent_activity(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Fetch recent signature metadata for an address without fetching full transactions."""
    del kwargs

    activity_extra: dict[str, Any] = {
        "entries": [],
        "total": 0,
        "failed": 0,
        "succeeded": 0,
        "unknown": 0,
        "hint": None,
    }

    if args is None:
        return _outcome_error_json(
            outcome="invalid_input",
            code="MISSING_ADDRESS",
            message="Missing required 'address' parameter.",
            extra=activity_extra,
        )
    if not isinstance(args, dict):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="Tool arguments must be a JSON object.",
            extra=activity_extra,
        )

    raw_address = args.get("address")
    try:
        clean_address = rpc.validate_pubkey(raw_address)  # type: ignore[arg-type]
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ADDRESS",
            message=rpc.scrub_urls(str(exc)),
            extra=activity_extra,
        )

    if "limit" not in args:
        resolved_limit = DEFAULT_RECENT_ACTIVITY_LIMIT
    else:
        raw_limit = args["limit"]
        if (
            type(raw_limit) is not int
            or raw_limit < 1
            or raw_limit > MAX_RECENT_ACTIVITY_LIMIT
        ):
            return _outcome_error_json(
                outcome="invalid_input",
                code="INVALID_LIMIT",
                message=(
                    "Invalid 'limit'; expected an integer between 1 and 20 "
                    "(booleans, floats, strings, and null are not accepted)."
                ),
                extra={**activity_extra, "address": clean_address},
            )
        resolved_limit = raw_limit

    commitment = args.get("commitment")
    if commitment is not None:
        if not isinstance(commitment, str) or commitment not in VALID_TX_COMMITMENTS:
            return _outcome_error_json(
                outcome="invalid_input",
                code="INVALID_COMMITMENT",
                message=(
                    "Invalid commitment for getSignaturesForAddress; expected 'confirmed' "
                    "or 'finalized' ('processed' is not supported)."
                ),
                extra={**activity_extra, "address": clean_address},
            )

    try:
        client = rpc.get_client(timeout_seconds=get_runtime_timeout_seconds())
        rpc_response = client.get_signatures_for_address(
            clean_address,
            limit=resolved_limit,
            commitment=commitment,
        )
        if not isinstance(rpc_response, dict) or not isinstance(rpc_response.get("result"), list):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected array result from RPC getSignaturesForAddress lookup.",
                extra={**activity_extra, "address": clean_address},
            )

        network = rpc.scrub_urls(str(rpc_response.get("network", "unknown")))
        endpoint_source = rpc.scrub_urls(str(rpc_response.get("endpoint_source", "unknown")))
        resolved_commitment = rpc.scrub_urls(str(rpc_response.get("commitment", commitment or "confirmed")))
        latency_ms = rpc_response.get("latency_ms")
        raw_entries: list[Any] = rpc_response["result"]

        entries: list[dict[str, Any]] = []
        any_memo_present = False
        any_entry_truncated = False
        for raw_item in raw_entries:
            parsed_entry, memo_present, entry_trunc = _parse_recent_activity_entry(raw_item)
            entries.append(parsed_entry)
            if memo_present:
                any_memo_present = True
            if entry_trunc:
                any_entry_truncated = True

        # Counts computed from full processed entries BEFORE output-size truncation.
        total = len(entries)
        failed = sum(1 for item in entries if item["status"] == "failed")
        succeeded = sum(1 for item in entries if item["status"] == "succeeded")
        unknown = sum(1 for item in entries if item["status"] == "unknown")

        newest_failed_sig: str | None = None
        for item in entries:
            if item["status"] == "failed" and isinstance(item.get("signature"), str) and item["signature"]:
                newest_failed_sig = item["signature"]
                break

        hint = (
            f"Most recent failed signature: {newest_failed_sig}. "
            "Pass this signature to solana_diagnose_transaction to inspect the failure cause."
            if newest_failed_sig is not None
            else None
        )

        is_empty = total == 0
        outcome = "empty" if is_empty else "ok"
        notice = (
            "No signatures are visible for this address to the configured RPC."
            if is_empty
            else (
                "Recent signature metadata retrieved newest-first up to the requested limit; "
                "node history retention may omit older or pruned transactions."
            )
        )

        payload: dict[str, Any] = {
            "ok": True,
            "outcome": outcome,
            "status": outcome,
            "empty": is_empty,
            "address": clean_address,
            "network": network,
            "endpoint_source": endpoint_source,
            "commitment": resolved_commitment,
            "limit": resolved_limit,
            "latency_ms": latency_ms,
            "total": total,
            "failed": failed,
            "succeeded": succeeded,
            "unknown": unknown,
            "hint": hint,
            "notice": notice,
            "completeness_notice": _RECENT_ACTIVITY_COMPLETENESS_NOTICE,
            "entries": entries,
            "truncated": any_entry_truncated,
        }
        if any_memo_present:
            payload["memo_trust"] = "untrusted_memo_text"
            payload["memo_notice"] = _MEMO_NOTICE

        return _enforce_recent_activity_ceiling(payload)
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_INPUT",
            message=rpc.scrub_urls(str(exc)),
            extra=activity_extra,
        )
    except rpc.RpcError as exc:
        clean_code = _scrub_secret(str(exc.code))
        clean_network = _scrub_secret(str(exc.network))
        clean_message = _scrub_secret(str(exc.message))
        logger.warning(
            "solana_get_recent_activity failed: code=%s network=%s message=%s",
            clean_code,
            clean_network,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code=clean_code,
            message=clean_message,
            network=clean_network,
            rpc_code=exc.rpc_code,
            http_status=exc.http_status,
            extra={**activity_extra, "address": clean_address},
        )
    except Exception as exc:
        clean_message = _scrub_secret(str(exc))
        err_type = type(exc).__name__
        logger.error(
            "solana_get_recent_activity unexpected error: type=%s message=%s",
            err_type,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message=f"Unexpected error ({err_type}): {clean_message}",
            extra={**activity_extra, "address": clean_address},
        )


TOOL_HANDLERS: dict[str, Callable[..., str]] = {
    "solana_check_rpc": solana_check_rpc,
    "solana_analyze_transaction": solana_analyze_transaction,
    "solana_get_account_info": solana_get_account_info,
    "solana_simulate_transaction": solana_simulate_transaction,
    "solana_diagnose_transaction": solana_diagnose_transaction,
    "solana_analyze_compute": solana_analyze_compute,
    "solana_get_recent_activity": solana_get_recent_activity,
}

__all__ = [
    "VALID_COMMITMENTS",
    "VALID_TX_COMMITMENTS",
    "MAX_LOG_LINE_CHARS",
    "MAX_LOG_LINES",
    "MAX_INSTRUCTIONS",
    "MAX_INNER_INSTRUCTIONS",
    "MAX_UNPARSED_ACCOUNTS",
    "MAX_UNPARSED_DATA_CHARS",
    "MAX_DATA_PREVIEW_CHARS",
    "MAX_BALANCE_CHANGES",
    "MAX_OUTPUT_CHARS",
    "MAX_ERROR_MESSAGE_CHARS",
    "DEFAULT_RECENT_ACTIVITY_LIMIT",
    "MAX_RECENT_ACTIVITY_LIMIT",
    "MAX_MEMO_CHARS",
    "SIMULATION_DISCLAIMER",
    "configure_runtime",
    "get_runtime_timeout_seconds",
    "solana_check_rpc",
    "solana_analyze_transaction",
    "solana_get_account_info",
    "solana_simulate_transaction",
    "solana_diagnose_transaction",
    "solana_analyze_compute",
    "solana_get_recent_activity",
    "TOOL_HANDLERS",
]
