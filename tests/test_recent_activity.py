"""Comprehensive mocked-RPC tests for solana_get_recent_activity."""

from __future__ import annotations

import json
import logging
from pathlib import Path
import sys
import types
from typing import Any, Callable

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import rpc  # noqa: E402
import tools  # noqa: E402

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _encode_base58(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_BASE58_ALPHABET[rem])
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


VALID_ADDRESS = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
SIG_1 = _encode_base58(bytes([1] * 64))
SIG_2 = _encode_base58(bytes([2] * 64))
SIG_3 = _encode_base58(bytes([3] * 64))
SIG_4 = _encode_base58(bytes([4] * 64))

SECRET_RPC_URL = "https://rpc.activity-test.invalid/v2/?api-key=activity-secret-888"
SECRET_TOKENS = (
    "rpc.activity-test.invalid",
    "activity-secret-888",
    SECRET_RPC_URL,
)


@pytest.fixture(autouse=True)
def _clean_runtime() -> Any:
    rpc.reset_client()
    tools.configure_runtime(rpc.DEFAULT_TIMEOUT_SECONDS)
    yield
    rpc.reset_client()
    tools.configure_runtime(rpc.DEFAULT_TIMEOUT_SECONDS)


def _install_secret_scope(monkeypatch: pytest.MonkeyPatch, secret_value: str | None) -> None:
    agent_mod = types.ModuleType("agent")
    secret_scope_mod = types.ModuleType("agent.secret_scope")
    secret_scope_mod.get_secret = lambda key: secret_value if key == rpc.RPC_URL_SECRET_ENV else None  # type: ignore[attr-defined]
    agent_mod.secret_scope = secret_scope_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agent", agent_mod)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", secret_scope_mod)


@pytest.fixture
def mock_activity_rpc(monkeypatch: pytest.MonkeyPatch) -> Callable[..., httpx.MockTransport]:
    def _setup(
        rpc_result: Any,
        *,
        calls_out: list[dict[str, Any]] | None = None,
        error_payload: dict[str, Any] | None = None,
        status_code: int = 200,
        raise_exc: Exception | None = None,
    ) -> httpx.MockTransport:
        _install_secret_scope(monkeypatch, SECRET_RPC_URL)

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            if calls_out is not None:
                calls_out.append(body)
            if raise_exc is not None:
                raise raise_exc
            if error_payload is not None:
                return httpx.Response(status_code=status_code, json=error_payload)
            return httpx.Response(
                status_code=status_code,
                json={"jsonrpc": "2.0", "id": body.get("id"), "result": rpc_result},
            )

        transport = httpx.MockTransport(handler)
        rpc.reset_client()
        rpc.get_client(transport=transport)
        return transport

    return _setup


def _assert_no_secrets(text: str) -> None:
    for token in SECRET_TOKENS:
        assert token not in text


# ---------------------------------------------------------------------------
# Basic Behavior (Tests 1–9 + Requirement B)
# ---------------------------------------------------------------------------


def test_1_and_9_mixed_entries_order_counts_extra_fields_and_hint(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
) -> None:
    raw_entries = [
        {
            "signature": SIG_1,
            "slot": 1003,
            "blockTime": 1730000003,
            "err": None,
            "memo": "[0] hello",
            "confirmationStatus": "confirmed",
            "transactionIndex": 4,  # extra newer-node field ignored cleanly
        },
        {
            "signature": SIG_2,
            "slot": 1002,
            "blockTime": 1730000002,
            "err": {"InstructionError": [0, {"Custom": 21}]},
            "memo": None,
            "confirmationStatus": "finalized",
        },
        {
            "signature": SIG_3,
            "slot": 1001,
            "blockTime": 1730000001,
            # missing err -> unknown
            "confirmationStatus": "bogus_status",  # invalid -> null
        },
        {
            "signature": SIG_4,
            "slot": 1000,
            "blockTime": 1730000000,
            "err": {"InstructionError": [1, {"Custom": 1}]},
            "confirmationStatus": "finalized",
        },
    ]
    mock_activity_rpc(raw_entries)

    res = json.loads(tools.solana_get_recent_activity({"address": VALID_ADDRESS}))
    assert res["ok"] is True
    assert res["outcome"] == "ok"
    assert res["empty"] is False
    assert [e["signature"] for e in res["entries"]] == [SIG_1, SIG_2, SIG_3, SIG_4]
    assert [e["status"] for e in res["entries"]] == ["succeeded", "failed", "unknown", "failed"]
    assert res["total"] == 4
    assert res["succeeded"] == 1
    assert res["failed"] == 2
    assert res["unknown"] == 1
    assert res["total"] == res["failed"] + res["succeeded"] + res["unknown"]
    assert res["entries"][2]["confirmation_status"] is None
    assert "memo_trust" in res and res["memo_trust"] == "untrusted_memo_text"
    assert "memo_notice" in res
    # Hint picks most recent failed signature (SIG_2, before SIG_4)
    assert SIG_2 in res["hint"]
    assert SIG_4 not in res["hint"]
    assert "solana_diagnose_transaction" in res["hint"]
    assert "newest-first" in res["completeness_notice"]


def test_2_empty_rpc_result(mock_activity_rpc: Callable[..., httpx.MockTransport]) -> None:
    mock_activity_rpc([])

    res = json.loads(tools.solana_get_recent_activity({"address": VALID_ADDRESS}))
    assert res["ok"] is True
    assert res["outcome"] == "empty"
    assert res["empty"] is True
    assert res["entries"] == []
    assert res["total"] == 0
    assert res["failed"] == 0
    assert res["succeeded"] == 0
    assert res["unknown"] == 0
    assert res["hint"] is None
    assert res["notice"] == "No signatures are visible for this address to the configured RPC."


def test_3_all_entries_failed(mock_activity_rpc: Callable[..., httpx.MockTransport]) -> None:
    mock_activity_rpc(
        [
            {"signature": SIG_1, "slot": 200, "blockTime": 1730000010, "err": "AccountNotFound", "confirmationStatus": "finalized"},
            {"signature": SIG_2, "slot": 199, "blockTime": 1730000009, "err": {"InstructionError": [0, "InvalidInstructionData"]}, "confirmationStatus": "finalized"},
        ]
    )

    res = json.loads(tools.solana_get_recent_activity({"address": VALID_ADDRESS}))
    assert res["total"] == 2
    assert res["failed"] == 2
    assert res["succeeded"] == 0
    assert res["unknown"] == 0
    assert SIG_1 in res["hint"]


def test_4_to_8_missing_fields_and_malformed_non_dict_entries(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
) -> None:
    mock_activity_rpc(
        [
            "not-a-dict",  # malformed non-dict entry preserved at index 0
            {
                # missing err, blockTime, confirmationStatus, signature
                "slot": 500,
            },
            {
                "signature": SIG_2,
                "slot": -5,  # invalid negative slot -> None
                "blockTime": True,  # bool -> None
                "err": True,  # malformed bool err -> unknown
                "confirmationStatus": "confirmed",
            },
        ]
    )

    res = json.loads(tools.solana_get_recent_activity({"address": VALID_ADDRESS}))
    assert res["total"] == 3
    assert res["unknown"] == 3
    assert res["failed"] == 0
    assert res["succeeded"] == 0
    assert res["hint"] is None

    e0, e1, e2 = res["entries"]
    assert e0["malformed"] is True
    assert "not a JSON object" in e0["malformed_reason"]
    assert e0["status"] == "unknown"
    assert e0["signature"] is None and e0["slot"] is None and e0["block_time"] is None

    assert e1["status"] == "unknown"
    assert e1["signature"] is None
    assert e1["slot"] == 500
    assert e1["block_time"] is None
    assert e1["confirmation_status"] is None

    assert e2["signature"] == SIG_2
    assert e2["slot"] is None
    assert e2["block_time"] is None
    assert e2["status"] == "unknown"
    assert e2["confirmation_status"] == "confirmed"


# ---------------------------------------------------------------------------
# Input Validation (Tests 10–20 + Requirement A)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_limit",
    [0, 21, -1, True, False, 5.0, "5", None],
)
def test_10_to_16_invalid_limit_rejected_before_rpc(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
    bad_limit: Any,
) -> None:
    calls: list[dict[str, Any]] = []
    mock_activity_rpc([], calls_out=calls)

    res = json.loads(
        tools.solana_get_recent_activity({"address": VALID_ADDRESS, "limit": bad_limit})
    )
    assert res["ok"] is False
    assert res["outcome"] == "invalid_input"
    assert res["error"]["code"] == "INVALID_LIMIT"
    assert calls == []


def test_17_omitted_limit_uses_10(mock_activity_rpc: Callable[..., httpx.MockTransport]) -> None:
    calls: list[dict[str, Any]] = []
    mock_activity_rpc([], calls_out=calls)

    res = json.loads(tools.solana_get_recent_activity({"address": VALID_ADDRESS}))
    assert res["ok"] is True
    assert res["limit"] == 10
    assert len(calls) == 1
    assert calls[0]["params"] == [VALID_ADDRESS, {"limit": 10, "commitment": "confirmed"}]


@pytest.mark.parametrize(
    "bad_address",
    [
        "not-valid-base58",
        [1] * 64,
        bytes([1] * 32),
        "[1, 2, 3, 4, 5, 6, 7, 8]",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        SIG_1,  # 64-byte signature/key rejected cleanly as pubkey
    ],
)
def test_18_to_20_invalid_and_sensitive_addresses_rejected_without_rpc_or_echo(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
    bad_address: Any,
) -> None:
    calls: list[dict[str, Any]] = []
    mock_activity_rpc([], calls_out=calls)

    raw = tools.solana_get_recent_activity({"address": bad_address})
    res = json.loads(raw)
    assert res["ok"] is False
    assert res["outcome"] == "invalid_input"
    assert calls == []
    assert "abandon" not in raw
    assert SIG_1 not in raw


def test_requirement_a_processed_commitment_rejected_before_rpc(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
) -> None:
    calls: list[dict[str, Any]] = []
    mock_activity_rpc([], calls_out=calls)

    res = json.loads(
        tools.solana_get_recent_activity({"address": VALID_ADDRESS, "commitment": "processed"})
    )
    assert res["ok"] is False
    assert res["outcome"] == "invalid_input"
    assert res["error"]["code"] == "INVALID_COMMITMENT"
    assert calls == []


# ---------------------------------------------------------------------------
# Memo Sanitization (Tests 21–26 + Requirement C)
# ---------------------------------------------------------------------------


def test_21_to_26_memo_sanitization_and_trust_notice(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    long_memo = "M" * 400
    raw_entries = [
        {"signature": SIG_1, "slot": 1, "err": None, "memo": "\x00ctrl\x07\x1b[31mRED\x1b[0m"},
        {"signature": SIG_2, "slot": 2, "err": None, "memo": "safe\u202eevil\u2066bidi https://phish.invalid/a?x=1"},
        {"signature": SIG_3, "slot": 3, "err": None, "memo": long_memo},
        {"signature": SIG_4, "slot": 4, "err": None, "memo": 12345},  # invalid non-str -> None
    ]
    mock_activity_rpc(raw_entries)

    res = json.loads(tools.solana_get_recent_activity({"address": VALID_ADDRESS}))
    assert res["memo_trust"] == "untrusted_memo_text"
    assert "untrusted" in res["memo_notice"].lower()

    m0 = res["entries"][0]["memo"]
    assert "\x00" not in m0 and "\x07" not in m0 and "\x1b" not in m0
    assert m0 == "ctrlRED"

    m1 = res["entries"][1]["memo"]
    assert "\u202e" not in m1 and "\u2066" not in m1
    assert "phish.invalid" not in m1
    assert "[redacted-url]" in m1

    m2 = res["entries"][2]["memo"]
    assert len(m2) <= tools.MAX_MEMO_CHARS
    assert m2.endswith("... [truncated]")
    assert res["entries"][2]["memo_truncated"] is True

    assert res["entries"][3]["memo"] is None
    assert "ctrl" not in caplog.text


# ---------------------------------------------------------------------------
# RPC Behavior, Bounds, Security & Regression (Tests 27–38 + Requirement D)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rpc_kwargs",
    [
        {"raise_exc": httpx.ReadTimeout(f"Timed out calling {SECRET_RPC_URL}")},
        {"status_code": 200, "error_payload": {"jsonrpc": "2.0", "id": 1, "error": {"code": -32005, "message": f"Behind {SECRET_RPC_URL}"}}},
        {"status_code": 502, "error_payload": {"error": f"Bad gateway at {SECRET_RPC_URL}"}},
        {"rpc_result": {"unexpected": "dict"}},
    ],
)
def test_27_and_35_rpc_error_distinct_from_empty_and_no_secret_leak(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
    rpc_kwargs: dict[str, Any],
) -> None:
    if "rpc_result" not in rpc_kwargs:
        mock_activity_rpc(None, **rpc_kwargs)
    else:
        mock_activity_rpc(**rpc_kwargs)

    raw = tools.solana_get_recent_activity({"address": VALID_ADDRESS})
    _assert_no_secrets(raw)
    res = json.loads(raw)

    assert res["ok"] is False
    assert res["outcome"] == "rpc_error"
    assert res["outcome"] != "empty"


def test_28_to_32_single_rpc_call_exact_params_commitment_and_no_get_transaction(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
) -> None:
    calls: list[dict[str, Any]] = []
    mock_activity_rpc([], calls_out=calls)

    res = json.loads(
        tools.solana_get_recent_activity(
            {"address": VALID_ADDRESS, "limit": 7, "commitment": "finalized"}
        )
    )
    assert res["ok"] is True
    assert len(calls) == 1
    assert calls[0]["method"] == "getSignaturesForAddress"
    assert calls[0]["params"] == [VALID_ADDRESS, {"limit": 7, "commitment": "finalized"}]
    assert "before" not in calls[0]["params"][1]
    assert "until" not in calls[0]["params"][1]
    assert all(c["method"] != "getTransaction" for c in calls)


def test_33_and_requirement_d_size_cap_truncation_order_and_preserved_counts(
    mock_activity_rpc: Callable[..., httpx.MockTransport],
) -> None:
    # 1. Size slightly over 16KB from memos -> Pass 1 trims/drops memos while preserving errors!
    memo_only_entries = []
    for i in range(20):
        sig = _encode_base58(bytes([(i % 250) + 1] * 64))
        memo_only_entries.append(
            {
                "signature": sig + ("X" * 300),
                "slot": 6000 - i,
                "blockTime": 1730001000 - i,
                "err": (
                    {"InstructionError": [0, {"Custom": i}], "k0": "E" * 250, "k1": "E" * 250}
                    if i < 10
                    else None
                ),
                "memo": "M" * 400,
                "confirmationStatus": "finalized",
            }
        )
    mock_activity_rpc(memo_only_entries)
    raw_memo_first = tools.solana_get_recent_activity({"address": VALID_ADDRESS, "limit": 20})
    assert len(raw_memo_first) <= tools.MAX_OUTPUT_CHARS
    res_memo_first = json.loads(raw_memo_first)
    assert res_memo_first["truncated"] is True
    assert res_memo_first["memos_truncated"] is True
    assert res_memo_first.get("errors_truncated") is not True
    assert res_memo_first["total"] == 20
    assert res_memo_first["failed"] == 10
    assert res_memo_first["succeeded"] == 10

    # 2. Both huge memos and huge nested errors (>22KB total) -> shrinks/drops memos then errors,
    #    keeping all 20 entries and full counts intact.
    heavy_entries = []
    for i in range(20):
        sig = _encode_base58(bytes([(i % 250) + 1] * 64))
        is_fail = i % 2 == 0
        heavy_entries.append(
            {
                "signature": sig + ("X" * 300),
                "slot": 5000 - i,
                "blockTime": 1730001000 - i,
                "err": (
                    {
                        "InstructionError": [0, {"Custom": i}],
                        "d0": "E" * 250,
                        "d1": "E" * 250,
                        "d2": "E" * 250,
                        "d3": "E" * 250,
                        "d4": "E" * 250,
                        "d5": "E" * 250,
                    }
                    if is_fail
                    else None
                ),
                "memo": "M" * 400,
                "confirmationStatus": "finalized",
            }
        )
    mock_activity_rpc(heavy_entries)

    raw = tools.solana_get_recent_activity({"address": VALID_ADDRESS, "limit": 20})
    assert len(raw) <= tools.MAX_OUTPUT_CHARS
    res = json.loads(raw)

    assert res["total"] == 20
    assert res["failed"] == 10
    assert res["succeeded"] == 10
    assert res["unknown"] == 0
    assert res["truncated"] is True
    assert res["memos_truncated"] is True
    assert res["errors_truncated"] is True
    assert len(res["entries"]) == 20
    for item in res["entries"]:
        assert isinstance(item["signature"], str) and item["signature"]
        assert isinstance(item["slot"], int)
        assert isinstance(item["block_time"], int)
        assert item["status"] in ("failed", "succeeded")
        assert item["confirmation_status"] == "finalized"


def test_34_allowlist_contains_only_expected_read_only_methods() -> None:
    assert rpc.READ_ONLY_RPC_METHODS == frozenset(
        {
            "getHealth",
            "getSlot",
            "getTransaction",
            "getAccountInfo",
            "simulateTransaction",
            "getSignaturesForAddress",
        }
    )
    for forbidden in ("sendTransaction", "sendRawTransaction", "requestAirdrop", "getBalance"):
        assert forbidden not in rpc.READ_ONLY_RPC_METHODS
