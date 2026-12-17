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
    from . import rpc
else:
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


def _build_transaction_analysis(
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
    return _enforce_output_ceiling(payload, log_parts=(head_lines, tail_lines))


def solana_analyze_transaction(args: dict[str, Any] | None = None, **kwargs: Any) -> str:
    """Fetch and inspect a Solana transaction in read-only mode, returning bounded JSON."""
    del kwargs

    tx_extra = {"found": None, "failing_instruction_index": None}

    if args is None:
        return _outcome_error_json(
            outcome="invalid_input",
            code="MISSING_SIGNATURE",
            message="Missing required 'signature' parameter.",
            extra=tx_extra,
        )
    if not isinstance(args, dict):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_ARGUMENTS",
            message="Tool arguments must be a JSON object.",
            extra=tx_extra,
        )

    raw_signature = args.get("signature")
    if isinstance(raw_signature, (list, tuple, bytes, bytearray)):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_SIGNATURE",
            message="Private keys, keypair byte arrays, and raw secret bytes are never accepted.",
            extra=tx_extra,
        )
    if not isinstance(raw_signature, str):
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_SIGNATURE",
            message="Missing or invalid 'signature'; expected a base58-encoded 64-byte transaction signature.",
            extra=tx_extra,
        )

    try:
        clean_sig = rpc.validate_signature(raw_signature)
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_SIGNATURE",
            message=rpc.scrub_urls(str(exc)),
            extra=tx_extra,
        )

    commitment = args.get("commitment")
    if commitment is not None:
        if not isinstance(commitment, str) or commitment not in VALID_TX_COMMITMENTS:
            return _outcome_error_json(
                outcome="invalid_input",
                code="INVALID_COMMITMENT",
                message="Invalid commitment for transaction analysis; expected 'confirmed' or 'finalized'.",
                extra=tx_extra,
            )

    try:
        client = rpc.get_client(timeout_seconds=get_runtime_timeout_seconds())
        rpc_response = client.get_transaction(clean_sig, commitment=commitment)
        if not isinstance(rpc_response, dict):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected JSON object from RPC transaction lookup.",
                extra={**tx_extra, "signature": clean_sig},
            )

        network = rpc.scrub_urls(str(rpc_response.get("network", "unknown")))
        endpoint_source = rpc.scrub_urls(str(rpc_response.get("endpoint_source", "unknown")))
        resolved_commitment = rpc.scrub_urls(str(rpc_response.get("commitment", commitment or "confirmed")))
        latency_ms = rpc_response.get("latency_ms")
        tx_raw = rpc_response.get("result")

        if tx_raw is None:
            return json.dumps(
                {
                    "ok": True,
                    "outcome": "not_found",
                    "status": "not_found",
                    "found": False,
                    "signature": clean_sig,
                    "network": network,
                    "endpoint_source": endpoint_source,
                    "commitment": resolved_commitment,
                    "latency_ms": latency_ms,
                    "error": None,
                    "failing_instruction_index": None,
                }
            )

        if not isinstance(tx_raw, dict):
            return _outcome_error_json(
                outcome="rpc_error",
                code="MALFORMED_RPC_RESPONSE",
                message="Expected transaction object or null from getTransaction.",
                network=network,
                extra={**tx_extra, "signature": clean_sig},
            )

        return _build_transaction_analysis(
            tx_raw=tx_raw,
            signature=clean_sig,
            network=network,
            endpoint_source=endpoint_source,
            commitment=resolved_commitment,
            latency_ms=latency_ms,
        )
    except ValueError as exc:
        return _outcome_error_json(
            outcome="invalid_input",
            code="INVALID_INPUT",
            message=rpc.scrub_urls(str(exc)),
            extra=tx_extra,
        )
    except rpc.RpcError as exc:
        clean_code = _scrub_secret(str(exc.code))
        clean_network = _scrub_secret(str(exc.network))
        clean_message = _scrub_secret(str(exc.message))
        logger.warning(
            "solana_analyze_transaction failed: code=%s network=%s message=%s",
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
            extra={**tx_extra, "signature": clean_sig},
        )
    except Exception as exc:
        clean_message = _scrub_secret(str(exc))
        err_type = type(exc).__name__
        logger.error(
            "solana_analyze_transaction unexpected error: type=%s message=%s",
            err_type,
            clean_message,
        )
        return _outcome_error_json(
            outcome="rpc_error",
            code="INTERNAL_ERROR",
            message=f"Unexpected error ({err_type}): {clean_message}",
            extra={**tx_extra, "signature": clean_sig},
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


TOOL_HANDLERS: dict[str, Callable[..., str]] = {
    "solana_check_rpc": solana_check_rpc,
    "solana_analyze_transaction": solana_analyze_transaction,
    "solana_get_account_info": solana_get_account_info,
    "solana_simulate_transaction": solana_simulate_transaction,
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
    "SIMULATION_DISCLAIMER",
    "configure_runtime",
    "get_runtime_timeout_seconds",
    "solana_check_rpc",
    "solana_analyze_transaction",
    "solana_get_account_info",
    "solana_simulate_transaction",
    "TOOL_HANDLERS",
]
