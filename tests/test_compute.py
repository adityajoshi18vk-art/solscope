"""Unit and regression tests for solana_analyze_compute."""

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

import rpc  # noqa: E402
import tools  # noqa: E402

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _encode_base58(raw: bytes) -> str:
    if not raw:
        return ""
    n = int.from_bytes(raw, "big")
    chars: list[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_BASE58_ALPHABET[rem])
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * leading_zeros) + "".join(reversed(chars))


def _cb_heap(bytes_val: int) -> str:
    return _encode_base58(bytes([1]) + bytes_val.to_bytes(4, "little"))


def _cb_limit(units: int) -> str:
    return _encode_base58(bytes([2]) + units.to_bytes(4, "little"))


def _cb_price(micro_lamports: int) -> str:
    return _encode_base58(bytes([3]) + micro_lamports.to_bytes(8, "little"))


def _cb_loaded_accounts(bytes_val: int) -> str:
    return _encode_base58(bytes([4]) + bytes_val.to_bytes(4, "little"))


VALID_SIG = _encode_base58(bytes(range(1, 65)))
VALID_SIG_2 = _encode_base58(bytes([7] * 64))
DEVNET_FIXTURE_SIG = "3DyVPKSCabV7LnmiuncuKtswmFzCyc44B1gSMnrQDxWDK67fioRHJTS1STbzYzBja5wWwtX89EjoaAxsZt9ih4A2"
SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"
USER_WALLET = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin"
ED25519_PRECOMPILE = "Ed25519SigVerify111111111111111111111111111"
FIXTURE_PATH = ROOT_DIR / "tests" / "fixtures" / "devnet_failed_tx.json"

SECRET_RPC_URL = "https://rpc.compute-test.invalid/v1/?api-key=compute-secret-999"
SECRET_TOKENS = (
    "rpc.compute-test.invalid",
    "compute-secret-999",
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
        rpc.reset_client()
        rpc.get_client(transport=transport)
        return transport

    return _setup


def _make_tx(
    *,
    instructions: list[dict[str, Any]],
    fee: int | None = 5000,
    consumed: int | None = 1500,
    err: Any = None,
    log_messages: list[str] | None = None,
    signatures: list[str] | None = None,
    include_meta: bool = True,
) -> dict[str, Any]:
    meta: dict[str, Any] | None = None
    if include_meta:
        meta = {
            "err": err,
            "innerInstructions": [],
            "preBalances": [1_000_000_000],
            "postBalances": [1_000_000_000 - (fee or 0)],
        }
        if fee is not None:
            meta["fee"] = fee
        if consumed is not None:
            meta["computeUnitsConsumed"] = consumed
        if log_messages is not None:
            meta["logMessages"] = log_messages

    return {
        "slot": 340000001,
        "blockTime": 1730000123,
        "version": 0,
        "transaction": {
            "signatures": signatures if signatures is not None else [VALID_SIG],
            "message": {
                "accountKeys": [{"pubkey": USER_WALLET, "signer": True, "writable": True}],
                "instructions": instructions,
            },
        },
        "meta": meta,
    }


def _assert_no_secrets(raw_json: str) -> None:
    for token in SECRET_TOKENS:
        assert token not in raw_json


# ---------------------------------------------------------------------------
# Tests 1–18 + Regression Fixture + Requirements A–D
# ---------------------------------------------------------------------------


def test_1_and_16_no_compute_budget_instructions_no_invented_default(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    calls: list[dict[str, Any]] = []
    tx = _make_tx(
        instructions=[{"programId": SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"}],
        fee=5000,
        consumed=150,
    )
    mock_tx_rpc(tx, calls_out=calls)

    raw = tools.solana_analyze_compute({"signature": VALID_SIG})
    _assert_no_secrets(raw)
    res = json.loads(raw)

    assert len(calls) == 1
    assert calls[0]["method"] == "getTransaction"
    assert res["ok"] is True
    assert res["outcome"] == "succeeded"
    assert res["compute_budget_instructions"] == []
    assert res["requested_compute_unit_limit"] is None
    assert "not set explicitly" in res["requested_compute_unit_limit_note"]
    assert res["requested_compute_unit_price_micro_lamports"] is None
    assert res["compute_units_consumed"] == 150
    assert res["headroom_units"] is None
    assert res["headroom_percent"] is None
    assert res["near_limit"] is None
    assert res["priority_fee_lamports"] is None
    # Requirement C: default compute_unit_price is 0 in Agave, so 5000 * 1 + 0 matches fee=5000
    assert res["fee_cross_check"]["status"] == "consistent"
    assert res["fee_cross_check"]["priority_fee_lamports_used"] == 0
    assert res["fee_cross_check"]["expected_fee_lamports"] == 5000


def test_2_set_compute_unit_limit_only(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(250_000)},
            {"programId": SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"},
        ],
        fee=5000,
        consumed=50_000,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["requested_compute_unit_limit"] == 250_000
    assert res["requested_compute_unit_price_micro_lamports"] is None
    assert res["compute_units_consumed"] == 50_000
    assert res["headroom_units"] == 200_000
    assert res["headroom_percent"] == 80.0
    assert res["near_limit"] is False
    assert res["priority_fee_lamports"] is None
    assert res["fee_cross_check"]["status"] == "consistent"
    assert res["fee_cross_check"]["priority_fee_lamports_used"] == 0


def test_3_set_compute_unit_price_only(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(25_000)},
            {"programId": SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"},
        ],
        fee=10_000,
        consumed=40_000,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["requested_compute_unit_limit"] is None
    assert "not set explicitly" in res["requested_compute_unit_limit_note"]
    assert res["requested_compute_unit_price_micro_lamports"] == 25_000
    assert res["priority_fee_lamports"] is None
    assert res["fee_cross_check"]["status"] == "cannot_verify"


def test_4_both_limit_and_price_plus_heap_and_loaded_size(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    # limit = 200_000, price = 15_001 -> ceil(200_000 * 15_001 / 1_000_000) = 3001
    # expected fee with 2 signatures = 5000 * 2 + 3001 = 13_001
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_heap(65_536)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(200_000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(15_001)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_loaded_accounts(1_048_576)},
        ],
        fee=13_001,
        consumed=100_000,
        signatures=[VALID_SIG, VALID_SIG_2],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["requested_compute_unit_limit"] == 200_000
    assert res["requested_compute_unit_price_micro_lamports"] == 15_001
    assert res["requested_heap_frame_bytes"] == 65_536
    assert res["loaded_accounts_data_size_limit_bytes"] == 1_048_576
    assert res["priority_fee_lamports"] == 3001
    assert res["headroom_units"] == 100_000
    assert res["headroom_percent"] == 50.0
    assert res["near_limit"] is False
    assert res["transaction_signature_count"] == 2
    assert res["fee_cross_check"]["status"] == "consistent"
    assert res["fee_cross_check"]["expected_fee_lamports"] == 13_001


def test_5_incorrect_instruction_data_length_rejected_as_undecoded(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    bad_limit = _encode_base58(bytes([2, 1, 2, 3]))  # 4 bytes instead of 5
    bad_price = _encode_base58(bytes([3, 1, 2, 3, 4]))  # 5 bytes instead of 9
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": bad_limit},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": bad_price},
        ],
        fee=5000,
        consumed=0,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert len(res["compute_budget_instructions"]) == 2
    for item in res["compute_budget_instructions"]:
        assert item["decoded"] is False
        assert item["raw_data"] in (bad_limit, bad_price)
        assert "Invalid data length" in item["reason"]
    assert res["requested_compute_unit_limit"] is None
    assert res["requested_compute_unit_price_micro_lamports"] is None
    assert res["fee_cross_check"]["status"] == "cannot_verify"


def test_6_unknown_discriminator_and_deprecated_request_units_undecoded(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    deprecated_0 = _encode_base58(bytes([0, 1, 2, 3, 4, 5, 6, 7, 8]))
    unknown_99 = _encode_base58(bytes([99, 1, 2, 3, 4]))
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": deprecated_0},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": unknown_99},
        ],
        fee=5000,
        consumed=0,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    item0, item1 = res["compute_budget_instructions"]
    assert item0["discriminator"] == 0
    assert item0["variant"] == "RequestUnits"
    assert item0["decoded"] is False
    assert item0["deprecated"] is True
    assert item0["raw_data"] == deprecated_0

    assert item1["discriminator"] == 99
    assert item1["decoded"] is False
    assert item1["deprecated"] is False
    assert item1["raw_data"] == unknown_99
    assert res["fee_cross_check"]["status"] == "cannot_verify"


def test_7_duplicate_set_compute_unit_limit(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(100_000)},
            {"programId": SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(300_000)},
        ],
        fee=5000,
        consumed=0,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    dup = res["duplicates"]["set_compute_unit_limit"]
    assert dup["count"] == 2
    assert dup["is_duplicate"] is True
    assert dup["effective_value_determinable"] is False
    assert dup["effective_value_status"] == "ambiguous"
    assert dup["occurrences"] == [
        {"instruction_index": 0, "value": 100_000},
        {"instruction_index": 2, "value": 300_000},
    ]
    assert "DuplicateInstruction" in dup["runtime_behavior"]
    assert res["requested_compute_unit_limit"] is None
    assert res["priority_fee_lamports"] is None


def test_8_duplicate_set_compute_unit_price(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(200_000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(1000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(5000)},
        ],
        fee=5000,
        consumed=0,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    dup = res["duplicates"]["set_compute_unit_price"]
    assert dup["count"] == 2
    assert dup["is_duplicate"] is True
    assert dup["effective_value_determinable"] is False
    assert dup["effective_value_status"] == "ambiguous"
    assert dup["occurrences"] == [
        {"instruction_index": 1, "value": 1000},
        {"instruction_index": 2, "value": 5000},
    ]
    assert res["requested_compute_unit_price_micro_lamports"] is None
    assert res["priority_fee_lamports"] is None
    assert res["fee_cross_check"]["status"] == "cannot_verify"


def test_9_missing_compute_units_consumed(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(150_000)},
        ],
        fee=5000,
        consumed=None,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["requested_compute_unit_limit"] == 150_000
    assert res["compute_units_consumed"] is None
    assert res["headroom_units"] is None
    assert res["headroom_percent"] is None
    assert res["near_limit"] is None


def test_10_missing_fee_metadata(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(150_000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(10_000)},
        ],
        fee=None,
        consumed=1200,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["fee_lamports"] is None
    assert res["priority_fee_lamports"] == 1500
    assert res["fee_cross_check"]["status"] == "cannot_verify"
    assert "meta.fee" in res["fee_cross_check"]["reason"]


def test_11_and_requirement_b_fee_mismatch_and_precompile_cannot_verify(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    # Mismatch without precompile -> "mismatch (unexplained)" with required caveats
    tx_mismatch = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(100_000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(10_000)},
        ],
        fee=15_000,  # expected = 5000 + 1000 = 6000
        consumed=50_000,
    )
    mock_tx_rpc(tx_mismatch)
    res1 = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    fc1 = res1["fee_cross_check"]
    assert fc1["status"] == "mismatch (unexplained)"
    assert fc1["expected_fee_lamports"] == 6000
    assert fc1["actual_fee_lamports"] == 15_000
    assert fc1["difference_lamports"] == 9000
    caveats_joined = " ".join(fc1["caveats"]).lower()
    assert "ed25519" in caveats_joined and "secp256k1" in caveats_joined
    assert "per-signature" in caveats_joined

    # Precompile instruction present -> cannot_verify even if fee looks different or same
    tx_precompile = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(100_000)},
            {"programId": ED25519_PRECOMPILE, "accounts": [], "data": "11"},
        ],
        fee=10_000,
        consumed=5000,
    )
    mock_tx_rpc(tx_precompile)
    res2 = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res2["fee_cross_check"]["status"] == "cannot_verify"
    assert ED25519_PRECOMPILE in res2["fee_cross_check"]["reason"]


def test_12_and_13_fee_consistency_and_failed_tx_with_and_without_cu_exhaustion(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    # Failed tx NOT due to CU exhaustion -> keep compute metadata & error, compute_limit_exceeded=False
    tx_fail_other = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(200_000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(50_000)},
        ],
        fee=15_000,  # 5000 + ceil(200_000 * 50_000 / 1_000_000 = 10_000)
        consumed=190_000,
        err={"InstructionError": [1, {"Custom": 42}]},
        log_messages=[
            f"Program {SYSTEM_PROGRAM_ID} invoke [1]",
            f"Program {SYSTEM_PROGRAM_ID} failed: custom program error: 0x2a",
        ],
    )
    mock_tx_rpc(tx_fail_other)
    res_other = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res_other["outcome"] == "failed_on_chain"
    assert res_other["error"] == {"InstructionError": [1, {"Custom": 42}]}
    assert res_other["requested_compute_unit_limit"] == 200_000
    assert res_other["compute_units_consumed"] == 190_000
    assert res_other["near_limit"] is True
    assert res_other["compute_limit_exceeded"] is False
    assert res_other["fee_cross_check"]["status"] == "consistent"

    # Failed tx WITH explicit "exceeded CUs meter" log -> compute_limit_exceeded=True
    exhaust_line = "Program 9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin failed: exceeded CUs meter at BPF instruction"
    tx_fail_cu = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(200_000)},
        ],
        fee=5000,
        consumed=200_000,
        err={"InstructionError": [1, "ProgramFailedToComplete"]},
        log_messages=[exhaust_line],
    )
    mock_tx_rpc(tx_fail_cu)
    res_cu = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res_cu["outcome"] == "failed_on_chain"
    assert res_cu["compute_limit_exceeded"] is True
    assert exhaust_line in res_cu["compute_limit_exceeded_evidence"]


def test_14_not_found_and_15_rpc_errors(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    mock_tx_rpc(None)
    res_nf = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res_nf["ok"] is True
    assert res_nf["found"] is False
    assert res_nf["outcome"] == "not_found"

    mock_tx_rpc(None, raise_exc=httpx.ReadTimeout(f"timeout reaching {SECRET_RPC_URL}"))
    raw_rpc_err = tools.solana_analyze_compute({"signature": VALID_SIG})
    _assert_no_secrets(raw_rpc_err)
    res_err = json.loads(raw_rpc_err)
    assert res_err["ok"] is False
    assert res_err["outcome"] == "rpc_error"


def test_17_consumed_x_of_y_logs_not_treated_as_requested_limit(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    tx = _make_tx(
        instructions=[
            {"programId": SYSTEM_PROGRAM_ID, "accounts": [USER_WALLET], "data": "3Bxs"},
        ],
        fee=5000,
        consumed=12_345,
        log_messages=[
            f"Program {USER_WALLET} invoke [1]",
            f"Program {USER_WALLET} consumed 12195 of 200000 compute units",
            f"Program {USER_WALLET} success",
        ],
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["requested_compute_unit_limit"] is None
    assert "not set explicitly" in res["requested_compute_unit_limit_note"]
    assert res["compute_units_consumed"] == 12_345
    assert res["log_compute_observations_total"] == 1
    assert res["log_compute_observations"][0]["remaining_budget_units"] == 200_000


def test_18_near_limit_threshold_zero_limit_and_integer_arithmetic_edges(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    # Exact 90% boundary: 900 / 1000 -> True; 899 / 1000 -> False
    tx_90 = _make_tx(
        instructions=[{"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(1000)}],
        fee=5000,
        consumed=900,
    )
    mock_tx_rpc(tx_90)
    assert json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))["near_limit"] is True

    tx_899 = _make_tx(
        instructions=[{"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(1000)}],
        fee=5000,
        consumed=899,
    )
    mock_tx_rpc(tx_899)
    assert json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))["near_limit"] is False

    # Zero requested limit -> safe headroom_percent (None, no ZeroDivisionError), priority_fee=0
    tx_zero = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(0)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(500_000)},
        ],
        fee=5000,
        consumed=0,
    )
    mock_tx_rpc(tx_zero)
    res_zero = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res_zero["headroom_units"] == 0
    assert res_zero["headroom_percent"] is None
    assert res_zero["priority_fee_lamports"] == 0
    assert res_zero["fee_cross_check"]["status"] == "consistent"

    # Large micro_lamports value that would lose precision under float64:
    # limit = 1_400_000, price = (10**14 + 1)
    # 1_400_000 * (10**14 + 1) = 140_000_000_000_001_400_000 -> ceil(/1e6) = 140_000_000_000_002
    huge_price = 10**14 + 1
    expected_prio = (1_400_000 * huge_price + 999_999) // 1_000_000
    assert expected_prio == 140_000_000_000_002
    tx_huge = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(1_400_000)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(huge_price)},
        ],
        fee=5000 + expected_prio,
        consumed=100,
    )
    mock_tx_rpc(tx_huge)
    res_huge = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res_huge["priority_fee_lamports"] == expected_prio
    assert res_huge["fee_cross_check"]["status"] == "consistent"


def test_captured_devnet_failed_tx_regression_fixture(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
) -> None:
    assert FIXTURE_PATH.exists(), f"Missing captured devnet fixture: {FIXTURE_PATH}"
    fixture_data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8-sig"))
    assert isinstance(fixture_data, dict)

    calls: list[dict[str, Any]] = []
    mock_tx_rpc(fixture_data, calls_out=calls)

    raw = tools.solana_analyze_compute({"signature": DEVNET_FIXTURE_SIG})
    _assert_no_secrets(raw)
    res = json.loads(raw)

    assert len(calls) == 1
    assert calls[0]["method"] == "getTransaction"
    assert res["ok"] is True
    assert res["outcome"] == "failed_on_chain"
    assert res["error"] == {"InstructionError": [3, {"Custom": 21}]}
    assert res["requested_compute_unit_limit"] == 356_500
    assert res["effective_compute_unit_limit"] == 356_500
    assert res["compute_unit_limit_clamped"] is False
    assert res["compute_unit_limit_clamp_note"] is None
    assert res["requested_compute_unit_price_micro_lamports"] == 97_956
    assert res["loaded_accounts_data_size_limit_bytes"] == 67_108_864
    assert res["compute_units_consumed"] == 331_766
    assert res["headroom_units"] == 24_734
    assert res["headroom_percent"] == 6.94
    assert res["near_limit"] is True
    assert res["priority_fee_lamports"] == 34_922
    assert res["fee_lamports"] == 39_922
    assert res["transaction_signature_count"] == 1
    assert res["fee_cross_check"]["status"] == "consistent"
    assert res["fee_cross_check"]["expected_fee_lamports"] == 39_922
    assert res["compute_limit_exceeded"] is False
    assert res["log_compute_observations_total"] == 1
    assert res["log_compute_observations"][0]["consumed_units"] == 331_316
    assert res["log_compute_observations"][0]["remaining_budget_units"] == 356_050


def test_invalid_inputs_and_never_broadcasts(mock_tx_rpc: Callable[..., httpx.MockTransport]) -> None:
    calls: list[dict[str, Any]] = []
    mock_tx_rpc(None, calls_out=calls)

    bad_keypair = json.loads(tools.solana_analyze_compute({"signature": [1] * 64}))
    assert bad_keypair["ok"] is False
    assert bad_keypair["outcome"] == "invalid_input"

    bad_sig = json.loads(tools.solana_analyze_compute({"signature": "invalid-sig"}))
    assert bad_sig["ok"] is False
    assert bad_sig["outcome"] == "invalid_input"

    bad_commit = json.loads(
        tools.solana_analyze_compute({"signature": VALID_SIG, "commitment": "processed"})
    )
    assert bad_commit["ok"] is False
    assert bad_commit["outcome"] == "invalid_input"

    assert calls == []
    assert "sendTransaction" not in rpc.READ_ONLY_RPC_METHODS
    assert "sendRawTransaction" not in rpc.READ_ONLY_RPC_METHODS


@pytest.mark.parametrize(
    ("requested_limit", "expected_effective", "expect_clamped"),
    [
        (1_400_000, 1_400_000, False),
        (1_400_001, 1_400_000, True),
        (2_000_000, 1_400_000, True),
    ],
)
def test_max_compute_unit_limit_clamp_and_fee_consistency(
    mock_tx_rpc: Callable[..., httpx.MockTransport],
    requested_limit: int,
    expected_effective: int,
    expect_clamped: bool,
) -> None:
    # price = 1_000_000 -> 1 lamport per effective CU (1_400_000 prio at clamp)
    # Using price = 1_000_000 makes 1_400_001 * price differ from 1_400_000 * price!
    price = 1_000_000
    expected_prio = (expected_effective * price + 999_999) // 1_000_000
    consumed = 1_260_000  # 90% of 1_400_000 (but 63% of 2_000_000)

    tx = _make_tx(
        instructions=[
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_limit(requested_limit)},
            {"programId": tools.COMPUTE_BUDGET_PROGRAM_ID, "accounts": [], "data": _cb_price(price)},
        ],
        fee=5000 + expected_prio,
        consumed=consumed,
    )
    mock_tx_rpc(tx)

    res = json.loads(tools.solana_analyze_compute({"signature": VALID_SIG}))
    assert res["requested_compute_unit_limit"] == requested_limit
    assert res["effective_compute_unit_limit"] == expected_effective
    assert res["compute_unit_limit_clamped"] is expect_clamped
    if expect_clamped:
        assert "1400000" in res["compute_unit_limit_clamp_note"]
        assert str(requested_limit) in res["compute_unit_limit_clamp_note"]
    else:
        assert res["compute_unit_limit_clamp_note"] is None

    assert res["priority_fee_lamports"] == expected_prio
    assert res["headroom_units"] == expected_effective - consumed
    assert res["headroom_percent"] == 10.0
    assert res["near_limit"] is True
    assert res["fee_cross_check"]["status"] == "consistent"
    assert res["fee_cross_check"]["expected_fee_lamports"] == 5000 + expected_prio
    assert res["fee_cross_check"]["actual_fee_lamports"] == 5000 + expected_prio
