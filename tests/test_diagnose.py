"""Comprehensive tests for SolScope error registry and solana_diagnose_transaction."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import types
from typing import Any, Callable

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import errors  # noqa: E402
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


VALID_SIG = _encode_base58(bytes(range(1, 65)))
CUSTOM_PROG_A = _encode_base58(bytes([9] * 32))
DEVNET_PROG = "GGFRJr9dwzq5g4Dj4w1gN9DdSwhVz1McfUGtekiECMrr"
COMPUTE_BUDGET_ID = "ComputeBudget111111111111111111111111111111"
USER_WALLET = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"

SECRET_RPC_URL = "https://rpc.example.invalid/v1/?api-key=diagnose-secret-token-777"
SECRET_TOKENS = (
    "rpc.example.invalid",
    "diagnose-secret-token-777",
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
def mock_tx_rpc(monkeypatch: pytest.MonkeyPatch) -> Callable[..., httpx.MockTransport]:
    def _setup(
        tx_result: dict[str, Any] | None,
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
                json={"jsonrpc": "2.0", "id": body.get("id"), "result": tx_result},
            )

        transport = httpx.MockTransport(handler)
        rpc.get_client(transport=transport)
        return transport

    return _setup


def _make_tx(
    *,
    instructions: list[dict[str, Any]],
    err: Any = None,
    log_messages: list[str] | None = None,
    inner_instructions: list[dict[str, Any]] | None = None,
    account_keys: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    keys = account_keys or [{"pubkey": USER_WALLET, "signer": True, "writable": True}]
    meta: dict[str, Any] = {
        "err": err,
        "fee": 5000,
        "computeUnitsConsumed": 12450,
        "preBalances": [1_000_000_000],
        "postBalances": [999_995_000],
        "innerInstructions": inner_instructions or [],
    }
    if log_messages is not None:
        meta["logMessages"] = log_messages
    return {
        "slot": 330000100,
        "blockTime": 1730000000,
        "version": 0,
        "transaction": {
            "message": {
                "accountKeys": keys,
                "instructions": instructions,
            }
        },
        "meta": meta,
    }


def _assert_no_secrets(raw_json: str) -> None:
    for token in SECRET_TOKENS:
        assert token not in raw_json


# ---------------------------------------------------------------------------
# E. Registry Integrity Tests
# ---------------------------------------------------------------------------


def test_registry_integrity_sources_program_ids_meanings_and_uniqueness() -> None:
    entries = list(errors.iter_registry_entries())
    assert len(entries) > 0

    seen_program_codes: set[tuple[str, int]] = set()
    seen_group_codes: set[tuple[str, int]] = set()

    for entry in entries:
        assert isinstance(entry.group, str) and entry.group.strip()
        assert isinstance(entry.program_id, str) and entry.program_id.strip()
        assert isinstance(entry.code, int) and not isinstance(entry.code, bool) and entry.code >= 0
        assert isinstance(entry.name, str) and entry.name.strip()
        assert isinstance(entry.meaning, str) and entry.meaning.strip()
        assert isinstance(entry.source_url, str) and entry.source_url.startswith("https://github.com/")
        assert isinstance(entry.source_commit, str) and len(entry.source_commit) == 40
        assert isinstance(entry.source_lines, str) and entry.source_lines.strip()

        prog_key = (entry.program_id, entry.code)
        assert prog_key not in seen_program_codes, f"Duplicate program code: {prog_key}"
        seen_program_codes.add(prog_key)

        group_key = (entry.group, entry.code)
        assert group_key not in seen_group_codes, f"Duplicate group code: {group_key}"
        seen_group_codes.add(group_key)

    # Program-gated lookup must strictly exclude Token-2022 and Anchor framework scope.
    assert set(errors.PROGRAM_REGISTRIES.keys()) == {
        errors.SYSTEM_PROGRAM_ID,
        errors.SPL_TOKEN_PROGRAM_ID,
        errors.ASSOCIATED_TOKEN_PROGRAM_ID,
    }
    assert errors.TOKEN_2022_PROGRAM_ID not in errors.PROGRAM_REGISTRIES
    assert errors.lookup_program_error(errors.TOKEN_2022_PROGRAM_ID, 1) is None


# ---------------------------------------------------------------------------
# Diagnosis Tool Tests (Cases 1–14 + Requirements A–D)
# ---------------------------------------------------------------------------


def test_diagnose_succeeded_transaction(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    calls: list[dict[str, Any]] = []
    tx = _make_tx(
        instructions=[{"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"}],
        err=None,
        log_messages=[
            f"Program {errors.SYSTEM_PROGRAM_ID} invoke [1]",
            f"Program {errors.SYSTEM_PROGRAM_ID} success",
        ],
    )
    mock_tx_rpc(tx, calls_out=calls)

    raw = tools.solana_diagnose_transaction({"signature": VALID_SIG})
    _assert_no_secrets(raw)
    res = json.loads(raw)

    assert len(calls) == 1
    assert calls[0]["method"] == "getTransaction"
    assert res["ok"] is True
    assert res["outcome"] == "succeeded"
    assert res["diagnosis_status"] == "succeeded"
    assert res["insufficient_evidence"] is False
    assert res["decoded"] is None
    assert res["failure_confirmed"] is False
    assert res["findings"] == []


def test_diagnose_verified_system_program_error(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    calls: list[dict[str, Any]] = []
    log_fail = f"Program {errors.SYSTEM_PROGRAM_ID} failed: custom program error: 0x1"
    tx = _make_tx(
        instructions=[{"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"}],
        err={"InstructionError": [0, {"Custom": 1}]},
        log_messages=[
            f"Program {errors.SYSTEM_PROGRAM_ID} invoke [1]",
            "Transfer: insufficient lamports 1000, need 5000000",
            log_fail,
        ],
    )
    mock_tx_rpc(tx, calls_out=calls)

    raw = tools.solana_diagnose_transaction({"signature": VALID_SIG})
    _assert_no_secrets(raw)
    res = json.loads(raw)

    assert len(calls) == 1
    assert res["ok"] is True
    assert res["outcome"] == "failed_on_chain"
    assert res["diagnosis_status"] == "recognized_error"
    assert res["decoded"] is True
    assert res["failure_confirmed"] is True
    assert res["program_id"] == errors.SYSTEM_PROGRAM_ID
    assert res["instruction_index"] == 0
    assert res["inner_instruction"] is None
    assert res["error_code"] == "Custom: 1"
    assert res["error_name"] == "ResultWithNegativeLamports"
    assert res["source_url"] == errors.SYSTEM_PROGRAM_SOURCE_URL
    assert res["evidence_log_line"] == log_fail
    assert res["confidence"] == "high"
    assert len(res["findings"]) == 1
    assert res["findings"][0]["evidence_log_line"] == log_fail


def test_diagnose_verified_spl_token_error(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    log_fail = f"Program {errors.SPL_TOKEN_PROGRAM_ID} failed: custom program error: 0x1"
    tx = _make_tx(
        instructions=[{"programId": errors.SPL_TOKEN_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Dc"}],
        err={"InstructionError": [0, {"Custom": 1}]},
        log_messages=[
            f"Program {errors.SPL_TOKEN_PROGRAM_ID} invoke [1]",
            "Program log: Instruction: Transfer",
            "Program log: Error: insufficient funds",
            log_fail,
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "recognized_error"
    assert res["decoded"] is True
    assert res["failure_confirmed"] is True
    assert res["program_id"] == errors.SPL_TOKEN_PROGRAM_ID
    assert res["error_name"] == "InsufficientFunds"
    assert "Insufficient funds" in res["diagnosis"]
    assert res["source_url"] == errors.SPL_TOKEN_SOURCE_URL
    assert res["evidence_log_line"] == log_fail
    assert res["confidence"] == "high"


def test_diagnose_token_2022_never_reuses_spl_token_mappings(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    log_fail = f"Program {errors.TOKEN_2022_PROGRAM_ID} failed: custom program error: 0x1"
    tx = _make_tx(
        instructions=[{"programId": errors.TOKEN_2022_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Dc"}],
        err={"InstructionError": [0, {"Custom": 1}]},
        log_messages=[
            f"Program {errors.TOKEN_2022_PROGRAM_ID} invoke [1]",
            log_fail,
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["outcome"] == "failed_on_chain"
    assert res["diagnosis_status"] == "unknown_error"
    assert res["decoded"] is False
    assert res["failure_confirmed"] is True
    assert res["confidence"] == "low"
    assert res["findings"][0]["confidence"] == "low"
    assert res["findings"][0]["failure_confirmed"] is True
    assert res["program_id"] == errors.TOKEN_2022_PROGRAM_ID
    assert res["error_code"] == "Custom: 1"
    assert res["evidence_log_line"] == log_fail
    assert "InsufficientFunds" not in json.dumps(res)


def test_diagnose_verified_associated_token_program_error(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    log_fail = f"Program {errors.ASSOCIATED_TOKEN_PROGRAM_ID} failed: custom program error: 0x0"
    tx = _make_tx(
        instructions=[{"programId": errors.ASSOCIATED_TOKEN_PROGRAM_ID, "accounts": [USER_WALLET], "data": ""}],
        err={"InstructionError": [0, {"Custom": 0}]},
        log_messages=[
            f"Program {errors.ASSOCIATED_TOKEN_PROGRAM_ID} invoke [1]",
            "Program log: Error: Associated token account owner does not match address derivation",
            log_fail,
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "recognized_error"
    assert res["decoded"] is True
    assert res["failure_confirmed"] is True
    assert res["confidence"] == "high"
    assert res["program_id"] == errors.ASSOCIATED_TOKEN_PROGRAM_ID
    assert res["error_name"] == "InvalidOwner"
    assert res["source_url"] == errors.ASSOCIATED_TOKEN_SOURCE_URL
    assert res["evidence_log_line"] == log_fail


def test_diagnose_verified_anchor_framework_error_with_explicit_log(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    anchor_line = (
        "Program log: AnchorError caused by account: authority. "
        "Error Code: ConstraintSeeds. Error Number: 2006. "
        "Error Message: A seeds constraint was violated."
    )
    tx = _make_tx(
        instructions=[
            {"programId": COMPUTE_BUDGET_ID, "accounts": [], "data": "AA"},
            {"programId": CUSTOM_PROG_A, "accounts": [USER_WALLET], "data": "BB"},
        ],
        err={"InstructionError": [1, {"Custom": 2006}]},
        log_messages=[
            f"Program {COMPUTE_BUDGET_ID} invoke [1]",
            f"Program {COMPUTE_BUDGET_ID} success",
            f"Program {CUSTOM_PROG_A} invoke [1]",
            "Program log: Instruction: Initialize",
            anchor_line,
            f"Program {CUSTOM_PROG_A} failed: custom program error: 0x7d6",
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "recognized_error"
    assert res["decoded"] is True
    assert res["instruction_index"] == 1
    assert res["inner_instruction"] is None
    assert res["program_id"] == CUSTOM_PROG_A
    assert res["error_code"] == "Custom: 2006"
    assert res["error_name"] == "ConstraintSeeds"
    assert res["registry_group"] == "anchor_framework"
    assert res["evidence_log_line"] == anchor_line
    assert res["source_url"] == errors.ANCHOR_SOURCE_URL
    assert res["confidence"] == "high"
    assert res["failure_confirmed"] is True
    assert res["findings"][0]["confidence"] == "high"
    assert res["findings"][0]["failure_confirmed"] is True


def test_diagnose_bare_custom_code_in_anchor_range_is_not_guessed_as_anchor(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    fail_line = f"Program {CUSTOM_PROG_A} failed: custom program error: 0x7d6"
    tx = _make_tx(
        instructions=[{"programId": CUSTOM_PROG_A, "accounts": [USER_WALLET], "data": "BB"}],
        err={"InstructionError": [0, {"Custom": 2006}]},
        log_messages=[
            f"Program {CUSTOM_PROG_A} invoke [1]",
            "Program log: doing custom check",
            fail_line,
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["outcome"] == "failed_on_chain"
    assert res["diagnosis_status"] == "unknown_error"
    assert res["decoded"] is False
    assert res["failure_confirmed"] is True
    assert res["confidence"] == "low"
    assert res["error_code"] == "Custom: 2006"
    assert res["evidence_log_line"] == fail_line
    assert "ConstraintSeeds" not in json.dumps(res)


def test_diagnose_user_custom_anchor_error_6000_remains_undecoded(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    anchor_line = (
        "Program log: AnchorError occurred. Error Code: SlippageExceeded. "
        "Error Number: 6000. Error Message: Slippage limit exceeded."
    )
    tx = _make_tx(
        instructions=[{"programId": CUSTOM_PROG_A, "accounts": [USER_WALLET], "data": "BB"}],
        err={"InstructionError": [0, {"Custom": 6000}]},
        log_messages=[
            f"Program {CUSTOM_PROG_A} invoke [1]",
            anchor_line,
            f"Program {CUSTOM_PROG_A} failed: custom program error: 0x1770",
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "unknown_error"
    assert res["decoded"] is False
    assert res["failure_confirmed"] is True
    assert res["confidence"] == "low"
    assert res["evidence_log_line"] == anchor_line


def test_diagnose_real_devnet_regression_fixture(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    # Requirement D: real devnet failure at instruction index 3, Custom: 21 (0x15)
    exact_log = f"Program {DEVNET_PROG} failed: custom program error: 0x15"
    tx = _make_tx(
        instructions=[
            {"programId": COMPUTE_BUDGET_ID, "accounts": [], "data": "AA"},
            {"programId": COMPUTE_BUDGET_ID, "accounts": [], "data": "BB"},
            {"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "CC"},
            {"programId": DEVNET_PROG, "accounts": [USER_WALLET], "data": "DD"},
        ],
        err={"InstructionError": [3, {"Custom": 21}]},
        log_messages=[
            f"Program {COMPUTE_BUDGET_ID} invoke [1]",
            f"Program {COMPUTE_BUDGET_ID} success",
            f"Program {COMPUTE_BUDGET_ID} invoke [1]",
            f"Program {COMPUTE_BUDGET_ID} success",
            f"Program {errors.SYSTEM_PROGRAM_ID} invoke [1]",
            f"Program {errors.SYSTEM_PROGRAM_ID} success",
            f"Program {DEVNET_PROG} invoke [1]",
            "Program log: Instruction: Validate",
            exact_log,
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["outcome"] == "failed_on_chain"
    assert res["diagnosis_status"] == "unknown_error"
    assert res["decoded"] is False
    assert res["failure_confirmed"] is True
    assert res["confidence"] == "low"
    assert res["program_id"] == DEVNET_PROG
    assert res["instruction_index"] == 3
    assert res["inner_instruction"] is None
    assert res["error_code"] == "Custom: 21"
    assert res["evidence_log_line"] == exact_log
    assert res["findings"][0]["decoded"] is False
    assert res["findings"][0]["failure_confirmed"] is True
    assert res["findings"][0]["confidence"] == "low"
    assert res["findings"][0]["program_id"] == DEVNET_PROG
    assert res["findings"][0]["instruction_index"] == 3
    assert res["findings"][0]["evidence_log_line"] == exact_log


def test_diagnose_unknown_error_code_on_known_program_stays_undecoded(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    log_fail = f"Program {errors.SYSTEM_PROGRAM_ID} failed: custom program error: 0x3e7"
    tx = _make_tx(
        instructions=[{"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"}],
        err={"InstructionError": [0, {"Custom": 999}]},
        log_messages=[
            f"Program {errors.SYSTEM_PROGRAM_ID} invoke [1]",
            log_fail,
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "unknown_error"
    assert res["decoded"] is False
    assert res["failure_confirmed"] is True
    assert res["confidence"] == "low"
    assert res["program_id"] == errors.SYSTEM_PROGRAM_ID
    assert res["error_code"] == "Custom: 999"
    assert res["evidence_log_line"] == log_fail


@pytest.mark.parametrize("log_messages", [None, []])
def test_diagnose_missing_logs_produces_inconclusive_diagnosis(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
    log_messages: list[str] | None,
) -> None:
    tx = _make_tx(
        instructions=[{"programId": errors.SPL_TOKEN_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Dc"}],
        err={"InstructionError": [0, {"Custom": 1}]},
        log_messages=log_messages,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["outcome"] == "failed_on_chain"
    assert res["diagnosis_status"] == "inconclusive"
    assert res["insufficient_evidence"] is True
    assert res["decoded"] is False
    assert res["failure_confirmed"] is False
    assert res["evidence_log_line"] is None
    assert res["confidence"] == "low"
    assert "missing" in res["diagnosis"].lower()


def test_diagnose_validator_log_truncated_produces_inconclusive_diagnosis(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": COMPUTE_BUDGET_ID, "accounts": [], "data": "AA"},
            {"programId": errors.SPL_TOKEN_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Dc"},
        ],
        err={"InstructionError": [1, {"Custom": 1}]},
        log_messages=[
            f"Program {COMPUTE_BUDGET_ID} invoke [1]",
            f"Program {COMPUTE_BUDGET_ID} success",
            f"Program {errors.SPL_TOKEN_PROGRAM_ID} invoke [1]",
            "Log truncated",
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "inconclusive"
    assert res["insufficient_evidence"] is True
    assert res["decoded"] is False
    assert res["failure_confirmed"] is False
    assert res["confidence"] == "low"
    assert "truncated" in res["diagnosis"].lower()


def test_diagnose_not_found_transaction(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    mock_tx_rpc(None)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["ok"] is True
    assert res["found"] is False
    assert res["outcome"] == "not_found"
    assert res["diagnosis_status"] == "not_found"
    assert res["decoded"] is None
    assert res["failure_confirmed"] is False
    assert res["findings"] == []


@pytest.mark.parametrize(
    "rpc_kwargs",
    [
        {"raise_exc": httpx.ReadTimeout(f"Timed out calling {SECRET_RPC_URL}")},
        {
            "status_code": 200,
            "error_payload": {
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32005, "message": f"Rate limited at {SECRET_RPC_URL}"},
            },
        },
        {"status_code": 500, "error_payload": {"error": f"Server fault on {SECRET_RPC_URL}"}},
    ],
)
def test_diagnose_rpc_errors_never_reported_as_on_chain_failure_or_leak_secrets(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
    rpc_kwargs: dict[str, Any],
) -> None:
    mock_tx_rpc(None, **rpc_kwargs)

    raw = tools.solana_diagnose_transaction({"signature": VALID_SIG})
    _assert_no_secrets(raw)
    res = json.loads(raw)

    assert res["ok"] is False
    assert res["outcome"] == "rpc_error"
    assert res["diagnosis_status"] == "rpc_error"
    assert res["status"] != "failed_on_chain"
    assert res["found"] is None


def test_diagnose_distinguishes_top_level_and_inner_instruction_indexes(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    inner_fail_line = f"Program {errors.SPL_TOKEN_PROGRAM_ID} failed: custom program error: 0x1"
    tx = _make_tx(
        instructions=[
            {"programId": COMPUTE_BUDGET_ID, "accounts": [], "data": "AA"},
            {"programId": CUSTOM_PROG_A, "accounts": [USER_WALLET], "data": "SWAP"},
        ],
        inner_instructions=[
            {
                "index": 1,
                "instructions": [
                    {"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [], "data": "11"},
                    {"programId": errors.SPL_TOKEN_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Dc"},
                ],
            }
        ],
        err={"InstructionError": [1, {"Custom": 1}]},
        log_messages=[
            f"Program {COMPUTE_BUDGET_ID} invoke [1]",
            f"Program {COMPUTE_BUDGET_ID} success",
            f"Program {CUSTOM_PROG_A} invoke [1]",
            "Program log: Instruction: Swap",
            f"Program {errors.SYSTEM_PROGRAM_ID} invoke [2]",
            f"Program {errors.SYSTEM_PROGRAM_ID} success",
            f"Program {errors.SPL_TOKEN_PROGRAM_ID} invoke [2]",
            "Program log: Error: insufficient funds",
            inner_fail_line,
            f"Program {CUSTOM_PROG_A} failed: custom program error: 0x1",
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res["diagnosis_status"] == "recognized_error"
    assert res["decoded"] is True
    assert res["instruction_index"] == 1
    assert res["inner_instruction"] == {"parent_instruction_index": 1, "inner_index": 1}
    assert res["program_id"] == errors.SPL_TOKEN_PROGRAM_ID
    assert res["error_name"] == "InsufficientFunds"
    assert res["evidence_log_line"] == inner_fail_line
    assert "0-based" in res["instruction_indexing_convention"]
    assert "parent_instruction_index" in res["instruction_indexing_convention"]


def test_diagnose_malformed_or_incomplete_metadata_handled_safely(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    # Case 1: meta is completely missing (None)
    tx_no_meta = {
        "slot": 100,
        "transaction": {"message": {"accountKeys": [], "instructions": []}},
        "meta": None,
    }
    mock_tx_rpc(tx_no_meta)
    res1 = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res1["ok"] is True
    assert res1["outcome"] == "unknown"
    assert res1["diagnosis_status"] == "inconclusive"
    assert res1["decoded"] is False
    assert res1["instruction_index"] is None

    # Case 2: out-of-range InstructionError index + invalid innerInstructions
    tx_oob = _make_tx(
        instructions=[{"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [], "data": "3Bxs"}],
        err={"InstructionError": [7, {"Custom": 1}]},
        log_messages=[f"Program {errors.SYSTEM_PROGRAM_ID} invoke [1]"],
    )
    mock_tx_rpc(tx_oob)
    res2 = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res2["ok"] is True
    assert res2["diagnosis_status"] == "inconclusive"
    assert res2["decoded"] is False
    assert res2["instruction_index"] is None
    assert res2["confidence"] == "low"

    # Case 3: malformed InstructionError object
    tx_bad_err = _make_tx(
        instructions=[{"programId": errors.SYSTEM_PROGRAM_ID, "accounts": [], "data": "3Bxs"}],
        err={"InstructionError": "corrupted"},
        log_messages=[f"Program {errors.SYSTEM_PROGRAM_ID} invoke [1]"],
    )
    mock_tx_rpc(tx_bad_err)
    res3 = json.loads(tools.solana_diagnose_transaction({"signature": VALID_SIG}))
    assert res3["ok"] is True
    assert res3["diagnosis_status"] == "inconclusive"
    assert res3["decoded"] is False
    assert res3["instruction_index"] is None


def test_diagnose_80_plus_logs_and_sanitization_and_bounds(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    filler = [f"Program log: step {i} https://evil-leak.invalid/secret?k=1" for i in range(85)]
    final_fail = f"Program {errors.SPL_TOKEN_PROGRAM_ID} failed: custom program error: 0x4"
    tx = _make_tx(
        instructions=[{"programId": errors.SPL_TOKEN_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Dc"}],
        err={"InstructionError": [0, {"Custom": 4}]},
        log_messages=[
            f"Program {errors.SPL_TOKEN_PROGRAM_ID} invoke [1]",
            *filler,
            final_fail,
        ],
    )
    mock_tx_rpc(tx)

    raw = tools.solana_diagnose_transaction({"signature": VALID_SIG})
    assert len(raw) <= tools.MAX_OUTPUT_CHARS
    assert "https://evil-leak.invalid" not in raw
    res = json.loads(raw)
    assert res["decoded"] is True
    assert res["error_name"] == "OwnerMismatch"
    assert res["evidence_log_line"] == final_fail
    assert res["logs"][-1] == final_fail


def test_diagnose_rejects_invalid_inputs_and_never_broadcasts(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    calls: list[dict[str, Any]] = []
    mock_tx_rpc(None, calls_out=calls)

    bad_keypair = json.loads(tools.solana_diagnose_transaction({"signature": [1] * 64}))
    assert bad_keypair["ok"] is False
    assert bad_keypair["outcome"] == "invalid_input"
    assert bad_keypair["diagnosis_status"] == "invalid_input"

    bad_sig = json.loads(tools.solana_diagnose_transaction({"signature": "not-valid"}))
    assert bad_sig["ok"] is False
    assert bad_sig["outcome"] == "invalid_input"

    bad_commit = json.loads(
        tools.solana_diagnose_transaction({"signature": VALID_SIG, "commitment": "processed"})
    )
    assert bad_commit["ok"] is False
    assert bad_commit["outcome"] == "invalid_input"

    assert calls == []
    assert "sendTransaction" not in rpc.READ_ONLY_RPC_METHODS
    assert "sendRawTransaction" not in rpc.READ_ONLY_RPC_METHODS
