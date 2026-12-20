"""Strictly read-only Solana JSON-RPC client using httpx with strict URL redaction."""

from __future__ import annotations

import base64
import binascii
import contextvars
import itertools
import json
import logging
import math
import re
import threading
import time
import traceback
import urllib.parse
from typing import Any, Callable, Generic, TypeVar

import httpx

DEFAULT_DEVNET_RPC_URL: str = "https://api.devnet.solana.com"
RPC_URL_SECRET_ENV: str = "SOLSCOPE_RPC_URL"
DEFAULT_TIMEOUT_SECONDS: float = 10.0
MAX_TRANSACTION_BYTES: int = 1232
MAX_RESPONSE_BYTES: int = 2 * 1024 * 1024
MAX_RPC_ERROR_CHARS: int = 1000

READ_ONLY_RPC_METHODS: frozenset[str] = frozenset(
    {
        "getHealth",
        "getSlot",
        "getTransaction",
        "getAccountInfo",
        "simulateTransaction",
        "getSignaturesForAddress",
    }
)
VALID_COMMITMENTS: frozenset[str] = frozenset({"processed", "confirmed", "finalized"})
GET_TRANSACTION_COMMITMENTS: frozenset[str] = frozenset({"confirmed", "finalized"})

KNOWN_PROGRAMS: dict[str, str] = {
    "11111111111111111111111111111111": "System Program",
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA": "SPL Token",
    "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb": "SPL Token-2022",
    "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL": "Associated Token Account",
    "ComputeBudget111111111111111111111111111111": "Compute Budget",
    "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo": "SPL Memo v1",
    "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr": "SPL Memo v2",
    "AddressLookupTab1e1111111111111111111111111": "Address Lookup Table",
    "BPFLoader1111111111111111111111111111111111": "BPF Loader (v1)",
    "BPFLoader2111111111111111111111111111111111": "BPF Loader",
    "BPFLoaderUpgradeab1e11111111111111111111111": "BPF Loader Upgradeable",
    "Stake11111111111111111111111111111111111111": "Stake Program",
    "Vote111111111111111111111111111111111111111": "Vote Program",
}

_BASE58_ALPHABET: str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_INDEX: dict[str, int] = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}
_JSON_ARRAY_RE = re.compile(r"^\s*\[[\d\s,\-]*\]\s*$")

_URL_PATTERN = re.compile(
    r"(?:https?|wss?)://(?:[^\s'\"`<>()\[\]{}]+@)?(?:\[[0-9a-fA-F:.]+\]|[^\s'\"`<>()\[\]{}]+)[^\s'\"`<>()\[\]{}]*",
    re.IGNORECASE,
)

_ACTIVE_SECRET_URL: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "solscope_active_secret_url",
    default=None,
)


def scrub_urls(text: str) -> str:
    """Strip all http://, https://, ws://, and wss:// URLs, replacing with [redacted-url]."""
    if text is None:
        return ""
    raw = text if isinstance(text, str) else str(text)

    def _replace(match: re.Match[str]) -> str:
        matched = match.group(0)
        trimmed = matched.rstrip(".,;:!?")
        suffix = matched[len(trimmed) :]
        return f"[redacted-url]{suffix}"

    return _URL_PATTERN.sub(_replace, raw)


def _truncate_error_message(text: str, limit: int = MAX_RPC_ERROR_CHARS) -> str:
    if len(text) <= limit:
        return text
    if limit <= 3:
        return text[:limit]
    return f"{text[: limit - 3]}..."


def _sanitize_error_text(text: str, *, secret_url: str | None = None) -> str:
    """Scrub URLs plus any host/path/query components from a configured RPC endpoint."""
    cleaned = scrub_urls(text)
    if secret_url:
        try:
            parsed = urllib.parse.urlsplit(secret_url)
        except ValueError:
            parsed = None
        if parsed is not None:
            is_default_public = (parsed.hostname or "").lower() == "api.devnet.solana.com"
            if not is_default_public:
                if parsed.netloc:
                    cleaned = re.sub(
                        re.escape(parsed.netloc),
                        "[redacted-host]",
                        cleaned,
                        flags=re.IGNORECASE,
                    )
                if parsed.hostname:
                    cleaned = re.sub(
                        re.escape(parsed.hostname),
                        "[redacted-host]",
                        cleaned,
                        flags=re.IGNORECASE,
                    )
                if parsed.path and parsed.path != "/":
                    cleaned = cleaned.replace(parsed.path, "/[redacted-path]")
                if parsed.query:
                    cleaned = cleaned.replace(parsed.query, "[redacted-query]")
                    raw_pairs = [
                        part.split("=", 1)[1]
                        for part in parsed.query.split("&")
                        if "=" in part
                    ]
                    decoded_pairs = [
                        val
                        for _, val in urllib.parse.parse_qsl(
                            parsed.query, keep_blank_values=True
                        )
                    ]
                    q_values = sorted(
                        {v for v in (*raw_pairs, *decoded_pairs) if len(v) >= 4},
                        key=len,
                        reverse=True,
                    )
                    for val in q_values:
                        cleaned = cleaned.replace(val, "[redacted-token]")
    return scrub_urls(cleaned)


def scrub_with_configured_secret(text: str) -> str:
    """Scrub URLs plus any configured SOLSCOPE_RPC_URL host/path/query tokens safely."""
    cleaned = scrub_urls(text)
    secret_url: str | None = None
    try:
        raw = _default_secret_getter(RPC_URL_SECRET_ENV)
        if isinstance(raw, str) and raw.strip():
            secret_url = raw.strip()
    except Exception:
        secret_url = None
    return _sanitize_error_text(cleaned, secret_url=secret_url)


class _HttpxUrlScrubFilter(logging.Filter):
    """Scrub URLs from httpx/httpcore log records emitted during solscope RPC calls."""

    _solscope_filter = True

    def filter(self, record: logging.LogRecord) -> bool:
        active_url = _ACTIVE_SECRET_URL.get()
        if active_url is None:
            return True
        if isinstance(record.msg, str):
            record.msg = _sanitize_error_text(record.msg, secret_url=active_url)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: _sanitize_error_text(str(v), secret_url=active_url)
                    if (not isinstance(v, (int, float)) or isinstance(v, bool))
                    else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    _sanitize_error_text(str(arg), secret_url=active_url)
                    if (not isinstance(arg, (int, float)) or isinstance(arg, bool))
                    else arg
                    for arg in record.args
                )
        if record.exc_info:
            if (
                isinstance(record.exc_info, tuple)
                and len(record.exc_info) == 3
                and record.exc_info[0] is not None
            ):
                formatted = "".join(
                    traceback.format_exception(*record.exc_info)
                ).rstrip("\n")
                record.exc_text = _sanitize_error_text(
                    formatted, secret_url=active_url
                )
            record.exc_info = None
        elif record.exc_text:
            record.exc_text = _sanitize_error_text(
                record.exc_text, secret_url=active_url
            )
        return True


def _install_httpx_log_scrubbers() -> None:
    for logger_name in ("httpx", "httpcore"):
        target = logging.getLogger(logger_name)
        if not any(getattr(f, "_solscope_filter", False) for f in target.filters):
            target.addFilter(_HttpxUrlScrubFilter())


_install_httpx_log_scrubbers()


class RpcError(Exception):
    """Sanitized Solana RPC or configuration error (never exposes RPC URLs)."""

    def __init__(
        self,
        code: str,
        message: str,
        network: str = "unknown",
        rpc_code: int | None = None,
        http_status: int | None = None,
    ) -> None:
        clean_message = _truncate_error_message(scrub_urls(str(message)))
        super().__init__(clean_message)
        self.code = str(code)
        self.message = clean_message
        self.network = str(network)
        self.rpc_code = rpc_code
        self.http_status = http_status

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}("
            f"code={self.code!r}, "
            f"network={self.network!r}, "
            f"rpc_code={self.rpc_code!r}, "
            f"http_status={self.http_status!r}, "
            f"message={self.message!r})"
        )


class RpcConfigError(RpcError):
    """Raised when timeout, commitment, or RPC URL configuration is invalid."""


class RpcMethodNotAllowedError(RpcError):
    """Raised when a JSON-RPC method outside READ_ONLY_RPC_METHODS is requested."""


def _default_secret_getter(name: str) -> str | None:
    """Resolve secret via Hermes agent.secret_scope; returns None outside Hermes."""
    try:
        from agent.secret_scope import get_secret
    except ImportError:
        return None
    try:
        value = get_secret(name)
    except RpcConfigError:
        raise
    except Exception as exc:
        raise RpcConfigError(
            "SECRET_SCOPE_ERROR",
            scrub_urls(str(exc)) or f"Failed to resolve secret {name}.",
            network="custom",
        ) from None
    if value is None:
        return None
    return value if isinstance(value, str) else str(value)


def _validate_timeout(timeout_seconds: Any) -> float:
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
        raise RpcConfigError(
            "INVALID_TIMEOUT",
            "timeout_seconds must be a positive finite number.",
            network="unknown",
        )
    timeout = float(timeout_seconds)
    if not math.isfinite(timeout) or timeout <= 0.0:
        raise RpcConfigError(
            "INVALID_TIMEOUT",
            "timeout_seconds must be finite and greater than 0.",
            network="unknown",
        )
    return timeout


def validate_https_rpc_url(url: str) -> str:
    """Validate an HTTPS RPC URL strictly without ever echoing the URL on error."""
    if not isinstance(url, str) or not url:
        raise RpcConfigError(
            "INVALID_RPC_URL",
            "Invalid RPC URL configuration: expected a non-empty https:// URL.",
            network="custom",
        )

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise RpcConfigError(
            "INVALID_RPC_URL",
            "Invalid RPC URL configuration: URL must not contain whitespace or control characters.",
            network="custom",
        )

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise RpcConfigError(
            "INSECURE_RPC_URL",
            "Invalid RPC URL configuration: strictly https:// scheme is required.",
            network="custom",
        )

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise RpcConfigError(
            "INVALID_RPC_URL",
            "Invalid RPC URL configuration: embedded credentials/userinfo are not permitted.",
            network="custom",
        )

    try:
        _ = parsed.port
    except ValueError as exc:
        raise RpcConfigError(
            "INVALID_RPC_URL",
            "Invalid RPC URL configuration: invalid port.",
            network="custom",
        ) from exc

    if not parsed.netloc or not parsed.hostname:
        raise RpcConfigError(
            "INVALID_RPC_URL",
            "Invalid RPC URL configuration: URL must include a valid hostname.",
            network="custom",
        )

    return url


def _reject_keypair_or_mnemonic_text(stripped: str, *, label: str) -> None:
    if (
        stripped.startswith("[")
        and (stripped.endswith("]") or "," in stripped)
        or _JSON_ARRAY_RE.match(stripped)
    ):
        raise ValueError(
            "JSON keypair byte arrays are never accepted; private keys must never be provided."
        )

    words = stripped.split()
    if len(words) >= 2:
        if len(words) >= 3 or all(word.isalpha() for word in words):
            raise ValueError(
                f"Seed phrases and mnemonics are never accepted; provide a valid {label.lower()}."
            )
        raise ValueError(f"{label} must not contain whitespace.")


def decode_base58(value: str, *, label: str = "Base58 data") -> bytes:
    """Decode a base58-encoded string into raw bytes; empty string yields b''."""
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a base58-encoded string.")
    if value == "":
        return b""

    n = 0
    for ch in value:
        idx = _BASE58_INDEX.get(ch)
        if idx is None:
            raise ValueError(f"Invalid {label.lower()}: contains non-base58 characters.")
        n = n * 58 + idx

    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    leading_zeros = len(value) - len(value.lstrip("1"))
    return (b"\x00" * leading_zeros) + raw


def _validate_base58_bytes(value: Any, *, expected_bytes: int, label: str) -> str:
    if isinstance(value, (list, tuple, bytes, bytearray)):
        raise ValueError(
            "Private keys, keypair byte arrays, and raw secret bytes are never accepted."
        )
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a base58-encoded string.")

    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{label} must not be empty or whitespace.")

    _reject_keypair_or_mnemonic_text(stripped, label=label)

    decoded = decode_base58(stripped, label=label)
    decoded_len = len(decoded)

    if expected_bytes == 32 and decoded_len == 64:
        raise ValueError(
            "Invalid public key: got 64 bytes; 64-byte secret keys/keypairs and signatures are never accepted."
        )

    if decoded_len != expected_bytes:
        raise ValueError(
            f"Invalid {label.lower()} length: expected {expected_bytes} decoded bytes, got {decoded_len}."
        )

    return stripped


def validate_pubkey(address: str) -> str:
    """Validate a base58-encoded 32-byte Solana public key/address.

    Explicitly rejects keypair JSON arrays, 64-byte secret keys/signatures,
    raw byte sequences, and seed phrases without echoing secret material.
    """
    return _validate_base58_bytes(address, expected_bytes=32, label="Public key")


def validate_signature(signature: str) -> str:
    """Validate a base58-encoded 64-byte Solana transaction signature.

    Explicitly rejects keypair JSON arrays, raw byte sequences, and seed-phrase
    inputs without echoing any secret material in error messages.
    """
    return _validate_base58_bytes(signature, expected_bytes=64, label="Transaction signature")


def validate_transaction_base64(transaction_base64: str) -> str:
    """Validate a base64-encoded serialized Solana transaction (1..1232 bytes)."""
    if isinstance(transaction_base64, (list, tuple, bytes, bytearray)):
        raise ValueError(
            "Private keys, keypair byte arrays, and raw secret bytes are not accepted; provide base64 transaction text."
        )
    if not isinstance(transaction_base64, str):
        raise ValueError("Serialized transaction must be a base64-encoded string.")

    stripped = transaction_base64.strip()
    if not stripped:
        raise ValueError("Serialized transaction must not be empty or whitespace.")

    _reject_keypair_or_mnemonic_text(stripped, label="Serialized transaction")

    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in transaction_base64):
        raise ValueError(
            "Serialized transaction must not contain whitespace or control characters."
        )

    try:
        ascii_bytes = transaction_base64.encode("ascii")
        raw = base64.b64decode(ascii_bytes, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64 transaction payload.") from exc

    if not (1 <= len(raw) <= MAX_TRANSACTION_BYTES):
        raise ValueError(
            f"Serialized transaction decoded to {len(raw)} bytes; expected 1..{MAX_TRANSACTION_BYTES} bytes."
        )

    return transaction_base64


def resolve_rpc_endpoint(
    *,
    secret_getter: Callable[[str], str | None] | None = None,
) -> tuple[str, str, str]:
    """Resolve `(url, network, endpoint_source)` using secret scope or devnet default."""
    getter = _default_secret_getter if secret_getter is None else secret_getter
    try:
        raw_secret = getter(RPC_URL_SECRET_ENV)
    except RpcConfigError:
        raise
    except Exception as exc:
        raise RpcConfigError(
            "SECRET_SCOPE_ERROR",
            scrub_urls(str(exc)) or f"Failed to resolve secret {RPC_URL_SECRET_ENV}.",
            network="custom",
        ) from None

    if isinstance(raw_secret, str) and raw_secret.strip():
        validated_url = validate_https_rpc_url(raw_secret)
        return validated_url, "custom", "secret_config"

    return DEFAULT_DEVNET_RPC_URL, "devnet", "default_devnet"


def _build_http_status_error(
    *,
    status: int | None,
    raw_bytes: bytes | None,
    network: str,
    secret_url: str,
) -> RpcError:
    rpc_code: int | None = None
    detail = ""
    if raw_bytes:
        try:
            err_body = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            if isinstance(err_body, dict) and isinstance(err_body.get("error"), dict):
                raw_code = err_body["error"].get("code")
                if isinstance(raw_code, int) and not isinstance(raw_code, bool):
                    rpc_code = raw_code
                msg = err_body["error"].get("message")
                if msg:
                    sanitized = _sanitize_error_text(str(msg), secret_url=secret_url)
                    detail = f": {_truncate_error_message(sanitized)}"
        except Exception:
            detail = ""
    return RpcError(
        "HTTP_ERROR",
        _truncate_error_message(f"HTTP {status} from {network} RPC{detail}"),
        network=network,
        rpc_code=rpc_code,
        http_status=status,
    )


class SolanaRpcClient:
    """Thread-safe, strictly read-only Solana JSON-RPC client built on httpx."""

    def __init__(
        self,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        secret_getter: Callable[[str], str | None] | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.timeout_seconds = _validate_timeout(timeout_seconds)
        self._secret_getter = secret_getter
        self._client = httpx.Client(
            timeout=httpx.Timeout(self.timeout_seconds),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        )
        self._id_counter = itertools.count(1)
        self._lock = threading.Lock()
        self._closed = False

    def __repr__(self) -> str:
        return f"SolanaRpcClient(timeout_seconds={self.timeout_seconds!r})"

    def call(self, method: str, params: list[Any] | None = None) -> tuple[Any, float]:
        """Execute an allowlisted read-only JSON-RPC method, returning `(result, latency_ms)`."""
        if not isinstance(method, str) or method not in READ_ONLY_RPC_METHODS:
            raise RpcMethodNotAllowedError(
                "METHOD_NOT_ALLOWED",
                f"RPC method {method!r} is not allowed; only read-only methods {sorted(READ_ONLY_RPC_METHODS)} are permitted.",
                network="unknown",
            )

        rpc_url, network, _ = resolve_rpc_endpoint(secret_getter=self._secret_getter)
        return self._call_resolved(
            rpc_url=rpc_url,
            network=network,
            method=method,
            params=params,
        )

    def _call_resolved(
        self,
        *,
        rpc_url: str,
        network: str,
        method: str,
        params: list[Any] | None = None,
    ) -> tuple[Any, float]:
        if not isinstance(method, str) or method not in READ_ONLY_RPC_METHODS:
            raise RpcMethodNotAllowedError(
                "METHOD_NOT_ALLOWED",
                f"RPC method {method!r} is not allowed; only read-only methods {sorted(READ_ONLY_RPC_METHODS)} are permitted.",
                network=network,
            )

        if params is None:
            rpc_params: list[Any] = []
        elif isinstance(params, list):
            rpc_params = list(params)
        else:
            raise RpcConfigError(
                "INVALID_PARAMS",
                "RPC params must be a list or None.",
                network=network,
            )

        with self._lock:
            if self._closed:
                raise RpcError(
                    "CLIENT_CLOSED",
                    "RPC client has been closed.",
                    network=network,
                )

        req_id = next(self._id_counter)
        payload = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": rpc_params,
        }
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "solscope/0.1.0",
        }

        start = time.perf_counter()
        token = _ACTIVE_SECRET_URL.set(rpc_url)
        try:
            with self._client.stream(
                "POST", rpc_url, json=payload, headers=headers
            ) as response:
                if response.is_redirect or 300 <= response.status_code < 400:
                    raise RpcError(
                        "HTTP_REDIRECT_BLOCKED",
                        f"HTTP redirect ({response.status_code}) blocked for {network} RPC.",
                        network=network,
                        http_status=response.status_code,
                    )

                chunks: list[bytes] = []
                total_bytes = 0
                for chunk in response.iter_bytes():
                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > MAX_RESPONSE_BYTES:
                        raise RpcError(
                            "RESPONSE_TOO_LARGE",
                            f"RPC response from {network} exceeded {MAX_RESPONSE_BYTES} byte limit.",
                            network=network,
                            http_status=response.status_code
                            if response.status_code >= 400
                            else None,
                        )
                    chunks.append(chunk)
                raw_bytes = b"".join(chunks)

                if response.status_code >= 400:
                    raise _build_http_status_error(
                        status=response.status_code,
                        raw_bytes=raw_bytes,
                        network=network,
                        secret_url=rpc_url,
                    )

                body = json.loads(raw_bytes.decode("utf-8"))
        except RpcError:
            raise
        except httpx.TimeoutException:
            raise RpcError(
                "TIMEOUT",
                f"Timed out after {self.timeout_seconds}s contacting {network} RPC.",
                network=network,
            ) from None
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else None
            err_raw = exc.response.content[:MAX_RESPONSE_BYTES] if exc.response is not None else None
            raise _build_http_status_error(
                status=status,
                raw_bytes=err_raw,
                network=network,
                secret_url=rpc_url,
            ) from None
        except httpx.HTTPError as exc:
            clean = _truncate_error_message(
                _sanitize_error_text(str(exc), secret_url=rpc_url)
            )
            raise RpcError(
                "NETWORK_ERROR",
                _truncate_error_message(f"Failed to contact {network} RPC: {clean}"),
                network=network,
            ) from None
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            raise RpcError(
                "INVALID_JSON",
                f"Invalid JSON response from {network} RPC.",
                network=network,
            ) from None
        except Exception as exc:
            clean = _truncate_error_message(
                _sanitize_error_text(str(exc), secret_url=rpc_url)
            )
            raise RpcError(
                "RPC_ERROR",
                _truncate_error_message(f"Unexpected RPC error on {network}: {clean}"),
                network=network,
            ) from None
        finally:
            _ACTIVE_SECRET_URL.reset(token)
            if hasattr(self._client, "cookies"):
                self._client.cookies.clear()

        latency_ms = round((time.perf_counter() - start) * 1000.0, 2)

        if not isinstance(body, dict):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected JSON object in {network} RPC response.",
                network=network,
            )

        if body.get("error") is not None:
            err_obj = body["error"]
            rpc_code = err_obj.get("code") if isinstance(err_obj, dict) else None
            err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
            clean_err = _truncate_error_message(
                _sanitize_error_text(str(err_msg), secret_url=rpc_url)
            )
            raise RpcError(
                "RPC_ERROR",
                _truncate_error_message(f"Solana RPC error ({rpc_code}): {clean_err}"),
                network=network,
                rpc_code=rpc_code if isinstance(rpc_code, int) and not isinstance(rpc_code, bool) else None,
            )

        if "result" not in body:
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Missing 'result' field in {network} RPC response.",
                network=network,
            )

        return body["result"], latency_ms

    def check_rpc(self, *, commitment: str | None = None) -> dict[str, Any]:
        """Run read-only `getHealth` and `getSlot` checks and return sanitized status + latency."""
        if commitment is not None:
            if not isinstance(commitment, str) or commitment not in VALID_COMMITMENTS:
                raise RpcConfigError(
                    "INVALID_COMMITMENT",
                    f"Unsupported commitment {commitment!r}; expected 'processed', 'confirmed', or 'finalized'.",
                    network="unknown",
                )

        rpc_url, network, endpoint_source = resolve_rpc_endpoint(secret_getter=self._secret_getter)
        overall_start = time.perf_counter()

        health = "unhealthy"
        health_ok = False
        health_detail: str | None = None
        health_rpc_code: int | None = None

        health_start = time.perf_counter()
        try:
            health_result, health_latency_ms = self._call_resolved(
                rpc_url=rpc_url,
                network=network,
                method="getHealth",
                params=[],
            )
            if isinstance(health_result, str) and health_result:
                health = health_result
                health_ok = health.lower() == "ok"
            else:
                health = "ok" if health_result else "unknown"
                health_ok = bool(health_result)
        except RpcError as exc:
            if exc.code != "RPC_ERROR":
                raise
            health_latency_ms = round((time.perf_counter() - health_start) * 1000.0, 2)
            health = "unhealthy"
            health_ok = False
            health_detail = _sanitize_error_text(exc.message, secret_url=rpc_url)
            health_rpc_code = exc.rpc_code

        slot: int | None = None
        slot_error: str | None = None
        slot_params = [{"commitment": commitment}] if commitment is not None else []
        slot_start = time.perf_counter()
        try:
            slot_result, slot_latency_ms = self._call_resolved(
                rpc_url=rpc_url,
                network=network,
                method="getSlot",
                params=slot_params,
            )
            if isinstance(slot_result, int) and not isinstance(slot_result, bool):
                slot = slot_result
            else:
                slot_error = "Unexpected non-integer slot returned by RPC."
        except RpcError as exc:
            if exc.code != "RPC_ERROR":
                raise
            slot_latency_ms = round((time.perf_counter() - slot_start) * 1000.0, 2)
            slot_error = _sanitize_error_text(exc.message, secret_url=rpc_url)

        latency_ms = round((time.perf_counter() - overall_start) * 1000.0, 2)

        result: dict[str, Any] = {
            "ok": health_ok and slot is not None and slot_error is None,
            "network": network,
            "endpoint_source": endpoint_source,
            "commitment": commitment if commitment is not None else "finalized",
            "health": health,
            "slot": slot,
            "latency_ms": latency_ms,
            "health_latency_ms": health_latency_ms,
            "slot_latency_ms": slot_latency_ms,
        }
        if health_detail is not None:
            result["health_detail"] = health_detail
        if health_rpc_code is not None:
            result["health_rpc_code"] = health_rpc_code
        if slot_error is not None:
            result["slot_error"] = slot_error
        return result

    @staticmethod
    def _resolve_confirmed_finalized_commitment(commitment: str | None, *, method: str) -> str:
        if commitment is None:
            return "confirmed"
        if isinstance(commitment, str) and commitment in GET_TRANSACTION_COMMITMENTS:
            return commitment
        raise ValueError(
            f"Unsupported commitment {commitment!r} for {method}; expected 'confirmed' or 'finalized'."
        )

    def get_transaction(
        self,
        signature: str,
        *,
        commitment: str | None = None,
    ) -> dict[str, Any]:
        """Fetch a single read-only transaction using jsonParsed encoding."""
        clean_sig = validate_signature(signature)
        resolved_commitment = self._resolve_confirmed_finalized_commitment(
            commitment, method="getTransaction"
        )

        rpc_url, network_label, endpoint_source = resolve_rpc_endpoint(
            secret_getter=self._secret_getter
        )
        params: list[Any] = [
            clean_sig,
            {
                "encoding": "jsonParsed",
                "maxSupportedTransactionVersion": 0,
                "commitment": resolved_commitment,
            },
        ]
        result, latency_ms = self._call_resolved(
            rpc_url=rpc_url,
            network=network_label,
            method="getTransaction",
            params=params,
        )
        if result is not None and not isinstance(result, dict):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected object or null in {network_label} getTransaction result.",
                network=network_label,
            )

        return {
            "network": network_label,
            "endpoint_source": endpoint_source,
            "commitment": resolved_commitment,
            "result": result,
            "latency_ms": round(latency_ms, 2),
        }

    def get_account_info(
        self,
        address: str,
        *,
        commitment: str | None = None,
    ) -> dict[str, Any]:
        """Fetch read-only account state using jsonParsed encoding."""
        clean_address = validate_pubkey(address)
        if commitment is None:
            resolved_commitment = "confirmed"
        elif isinstance(commitment, str) and commitment in VALID_COMMITMENTS:
            resolved_commitment = commitment
        else:
            raise ValueError(
                f"Unsupported commitment {commitment!r} for getAccountInfo; expected 'processed', 'confirmed', or 'finalized'."
            )

        rpc_url, network_label, endpoint_source = resolve_rpc_endpoint(
            secret_getter=self._secret_getter
        )
        params: list[Any] = [
            clean_address,
            {
                "encoding": "jsonParsed",
                "commitment": resolved_commitment,
            },
        ]
        result, latency_ms = self._call_resolved(
            rpc_url=rpc_url,
            network=network_label,
            method="getAccountInfo",
            params=params,
        )
        if not isinstance(result, dict):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected object in {network_label} getAccountInfo result.",
                network=network_label,
            )

        context = result.get("context")
        slot = context.get("slot") if isinstance(context, dict) else None
        value = result.get("value")
        if value is not None and not isinstance(value, dict):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected object or null for value in {network_label} getAccountInfo result.",
                network=network_label,
            )

        return {
            "network": network_label,
            "endpoint_source": endpoint_source,
            "commitment": resolved_commitment,
            "slot": slot,
            "value": value,
            "latency_ms": round(latency_ms, 2),
        }

    def get_signatures_for_address(
        self,
        address: str,
        *,
        limit: int = 10,
        commitment: str | None = None,
    ) -> dict[str, Any]:
        """Fetch recent signature metadata (without full transactions) for an address."""
        clean_address = validate_pubkey(address)
        if type(limit) is not int or limit < 1 or limit > 20:
            raise ValueError("limit must be an integer between 1 and 20.")
        resolved_commitment = self._resolve_confirmed_finalized_commitment(
            commitment, method="getSignaturesForAddress"
        )

        rpc_url, network_label, endpoint_source = resolve_rpc_endpoint(
            secret_getter=self._secret_getter
        )
        params: list[Any] = [
            clean_address,
            {
                "limit": limit,
                "commitment": resolved_commitment,
            },
        ]
        result, latency_ms = self._call_resolved(
            rpc_url=rpc_url,
            network=network_label,
            method="getSignaturesForAddress",
            params=params,
        )
        if not isinstance(result, list):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected array in {network_label} getSignaturesForAddress result.",
                network=network_label,
            )

        return {
            "network": network_label,
            "endpoint_source": endpoint_source,
            "commitment": resolved_commitment,
            "result": result,
            "latency_ms": round(latency_ms, 2),
        }

    def simulate_transaction(
        self,
        transaction_base64: str,
        *,
        commitment: str | None = None,
        sig_verify: bool = False,
        replace_recent_blockhash: bool = False,
    ) -> dict[str, Any]:
        """Run non-broadcast read-only transaction simulation via simulateTransaction."""
        clean_tx = validate_transaction_base64(transaction_base64)
        if commitment is None:
            resolved_commitment = "confirmed"
        elif isinstance(commitment, str) and commitment in VALID_COMMITMENTS:
            resolved_commitment = commitment
        else:
            raise ValueError(
                f"Unsupported commitment {commitment!r} for simulateTransaction; expected 'processed', 'confirmed', or 'finalized'."
            )

        if not isinstance(sig_verify, bool):
            raise ValueError("sig_verify must be a boolean.")
        if not isinstance(replace_recent_blockhash, bool):
            raise ValueError("replace_recent_blockhash must be a boolean.")
        if sig_verify and replace_recent_blockhash:
            raise ValueError(
                "sig_verify and replace_recent_blockhash cannot both be enabled."
            )

        rpc_url, network_label, endpoint_source = resolve_rpc_endpoint(
            secret_getter=self._secret_getter
        )
        params: list[Any] = [
            clean_tx,
            {
                "encoding": "base64",
                "commitment": resolved_commitment,
                "sigVerify": sig_verify,
                "replaceRecentBlockhash": replace_recent_blockhash,
            },
        ]
        result, latency_ms = self._call_resolved(
            rpc_url=rpc_url,
            network=network_label,
            method="simulateTransaction",
            params=params,
        )
        if not isinstance(result, dict):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected object in {network_label} simulateTransaction result.",
                network=network_label,
            )

        context = result.get("context")
        slot = context.get("slot") if isinstance(context, dict) else None
        value = result.get("value")
        if not isinstance(value, dict):
            raise RpcError(
                "MALFORMED_RPC_RESPONSE",
                f"Expected simulation value object in {network_label} simulateTransaction result.",
                network=network_label,
            )

        return {
            "network": network_label,
            "endpoint_source": endpoint_source,
            "commitment": resolved_commitment,
            "slot": slot,
            "value": value,
            "latency_ms": round(latency_ms, 2),
        }

    def close(self) -> None:
        """Close the underlying httpx.Client cleanly and idempotently."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._client.close()


T = TypeVar("T")

try:
    from plugins.plugin_utils import SingletonSlot
except ImportError:

    class SingletonSlot(Generic[T]):  # type: ignore[no-redef]
        """Thread-safe lazy singleton slot fallback when running outside Hermes."""

        __slots__ = ("_lock", "_set", "_value")

        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._value: T | None = None
            self._set = False

        def get(self, factory: Callable[[], T]) -> T:
            if self._set:
                return self._value  # type: ignore[return-value]
            with self._lock:
                if self._set:
                    return self._value  # type: ignore[return-value]
                value = factory()
                self._value = value
                self._set = True
                return value

        def peek(self) -> T | None:
            return self._value if self._set else None

        def reset(self) -> None:
            with self._lock:
                self._value = None
                self._set = False


_client_slot: SingletonSlot[SolanaRpcClient] = SingletonSlot()


def get_client(
    timeout_seconds: float | None = None,
    *,
    secret_getter: Callable[[str], str | None] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> SolanaRpcClient:
    """Return the shared thread-safe SolanaRpcClient instance."""
    resolved_timeout = DEFAULT_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    return _client_slot.get(
        lambda: SolanaRpcClient(
            timeout_seconds=resolved_timeout,
            secret_getter=secret_getter,
            transport=transport,
        )
    )


def reset_client() -> None:
    """Close and clear the cached SolanaRpcClient instance."""
    peek_fn = getattr(_client_slot, "peek", None)
    existing = peek_fn() if callable(peek_fn) else None
    _client_slot.reset()
    if existing is not None:
        existing.close()
