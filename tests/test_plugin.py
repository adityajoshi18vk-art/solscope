"""Plugin contract, handler behavior, security, and output-bounding tests for solscope."""

from __future__ import annotations

import base64
import importlib.util
import inspect
import json
import logging
from pathlib import Path
import re
import sys
import types
from typing import Any

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import __init__ as plugin_init  # noqa: E402
import rpc  # noqa: E402
import schemas  # noqa: E402
import tools  # noqa: E402

SAMPLE_PUBKEY = "11111111111111111111111111111111"
SAMPLE_PUBKEY_2 = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SAMPLE_PUBKEY_3 = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
SAMPLE_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
SAMPLE_SIG = "5" * 88  # valid 64-byte base58 signature? Let's construct exact 64-byte base58 below.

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
VALID_SIG_2 = _encode_base58(bytes([42] * 64))
VALID_TX_B64 = base64.b64encode(b"\x01" + b"\xab" * 64 + b"\x00" * 32).decode("ascii")
SECRET_RPC_URL = "https://secret-rpc.solscope.invalid/v0/rpc?api-key=super-secret-key-999"
SECRET_LEAK_TOKENS = (
    "secret-rpc.solscope.invalid",
    "super-secret-key-999",
    SECRET_RPC_URL,
)


class FakePluginContext:
    """Minimal stand-in for Hermes PluginContext used in contract tests."""

    def __init__(self, config: dict[str, Any] | None = None, *, raise_on_config: bool = False) -> None:
        self._config = dict(config or {})
        self._raise_on_config = raise_on_config
        self.registered_tools: list[dict[str, Any]] = []
        self.unload_callbacks: list[Any] = []

    def get_config(self, key: str, default: Any = None) -> Any:
        if self._raise_on_config:
            raise RuntimeError("config unreadable")
        return self._config.get(key, default)

    def register_tool(
        self,
        *,
        name: str,
        toolset: str,
        schema: dict[str, Any],
        handler: Any,
        override: bool = False,
        **extra: Any,
    ) -> None:
        self.registered_tools.append(
            {
                "name": name,
                "toolset": toolset,
                "schema": schema,
                "handler": handler,
                "override": override,
                "extra": extra,
            }
        )

    def on_unload(self, callback: Any) -> None:
        self.unload_callbacks.append(callback)


def _install_secret_scope(monkeypatch: pytest.MonkeyPatch, secret_value: str | None) -> None:
    agent_mod = types.ModuleType("agent")
    secret_scope_mod = types.ModuleType("agent.secret_scope")
    secret_scope_mod.get_secret = lambda key: secret_value if key == rpc.RPC_URL_SECRET_ENV else None  # type: ignore[attr-defined]
    agent_mod.secret_scope = secret_scope_mod  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "agent", agent_mod)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", secret_scope_mod)


def _parse_manifest_provides_tools() -> list[str]:
    text = (ROOT_DIR / "plugin.yaml").read_text(encoding="utf-8")
    tools_list: list[str] = []
    in_provides = False
    for line in text.splitlines():
        if re.match(r"^provides_tools:\s*$", line):
            in_provides = True
            continue
        if in_provides:
            match = re.match(r"^\s+-\s+([A-Za-z0-9_]+)\s*$", line)
            if match:
                tools_list.append(match.group(1))
            elif line.strip() and not line.lstrip().startswith("#"):
                break
    return tools_list


def _assert_no_secrets_in(text: str) -> None:
    for token in SECRET_LEAK_TOKENS:
        assert token not in text


@pytest.fixture(autouse=True)
def _clean_client() -> Any:
    rpc.reset_client()
    tools.configure_runtime(rpc.DEFAULT_TIMEOUT_SECONDS)
    yield
    rpc.reset_client()
    tools.configure_runtime(rpc.DEFAULT_TIMEOUT_SECONDS)


# ---------------------------------------------------------------------------
# Plugin Contract, Parity, and Lifecycle Tests
# ---------------------------------------------------------------------------


def test_register_contract_and_manifest_parity() -> None:
    ctx = FakePluginContext({"timeout_seconds": 12.5})
    plugin_init.register(ctx)

    manifest_tools = _parse_manifest_provides_tools()
    schema_names = [schema["name"] for schema in schemas.ALL_SCHEMAS]
    handler_names = list(tools.TOOL_HANDLERS.keys())
    registered_names = [entry["name"] for entry in ctx.registered_tools]

    assert manifest_tools == [
        "solana_check_rpc",
        "solana_analyze_transaction",
        "solana_get_account_info",
        "solana_simulate_transaction",
        "solana_diagnose_transaction",
        "solana_analyze_compute",
        "solana_get_recent_activity",
    ]
    assert registered_names == schema_names == handler_names == manifest_tools

    for entry in ctx.registered_tools:
        assert entry["toolset"] == "solscope"
        assert entry["override"] is False
        assert entry["schema"]["name"] == entry["name"]
        assert callable(entry["handler"])

    assert tools.get_runtime_timeout_seconds() == 12.5
    assert rpc.reset_client in ctx.unload_callbacks


def test_directory_plugin_package_import_and_unload_resets_client() -> None:
    ns_name = "hermes_plugins_test_ns"
    pkg_name = f"{ns_name}.solscope"
    ns_mod = types.ModuleType(ns_name)
    ns_mod.__path__ = []  # type: ignore[attr-defined]
    sys.modules[ns_name] = ns_mod

    try:
        spec = importlib.util.spec_from_file_location(
            pkg_name,
            ROOT_DIR / "__init__.py",
            submodule_search_locations=[str(ROOT_DIR)],
        )
        assert spec is not None and spec.loader is not None
        pkg_mod = importlib.util.module_from_spec(spec)
        pkg_mod.__package__ = pkg_name
        pkg_mod.__path__ = [str(ROOT_DIR)]  # type: ignore[attr-defined]
        sys.modules[pkg_name] = pkg_mod
        spec.loader.exec_module(pkg_mod)

        ctx = FakePluginContext({"timeout_seconds": 9.0})
        pkg_mod.register(ctx)
        assert [item["name"] for item in ctx.registered_tools] == _parse_manifest_provides_tools()

        pkg_rpc = sys.modules[f"{pkg_name}.rpc"]
        pkg_tools = sys.modules[f"{pkg_name}.tools"]
        assert pkg_tools.rpc is pkg_rpc

        client = pkg_rpc.get_client(timeout_seconds=9.0)
        assert pkg_rpc._client_slot.peek() is client
        for unload_fn in ctx.unload_callbacks:
            unload_fn()
        assert pkg_rpc._client_slot.peek() is None
        assert client._closed is True
    finally:
        for mod_key in [k for k in list(sys.modules) if k == ns_name or k.startswith(f"{ns_name}.")]:
            sys.modules.pop(mod_key, None)


@pytest.mark.parametrize("bad_timeout", [-1, 0, True, False, "not-a-number", float("nan"), float("inf"), None])
def test_register_safely_falls_back_on_invalid_timeout_config(bad_timeout: Any) -> None:
    ctx = FakePluginContext({"timeout_seconds": bad_timeout})
    plugin_init.register(ctx)
    assert tools.get_runtime_timeout_seconds() == rpc.DEFAULT_TIMEOUT_SECONDS


def test_register_safely_falls_back_when_get_config_raises() -> None:
    ctx = FakePluginContext(raise_on_config=True)
    plugin_init.register(ctx)
    assert tools.get_runtime_timeout_seconds() == rpc.DEFAULT_TIMEOUT_SECONDS


def test_schemas_contain_no_urls_and_handlers_accept_kwargs() -> None:
    dumped = json.dumps(schemas.ALL_SCHEMAS)
    assert not re.search(r"(?:https?|wss?)://", dumped, re.IGNORECASE)
    assert "api.devnet.solana.com" not in dumped

    for name, handler in tools.TOOL_HANDLERS.items():
        sig = inspect.signature(handler)
        assert "args" in sig.parameters
        assert any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()), name


# ---------------------------------------------------------------------------
# solana_check_rpc Tests
# ---------------------------------------------------------------------------


def test_check_rpc_defaults_to_devnet(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_secret_scope(monkeypatch, None)
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getHealth":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "ok"})
        if body["method"] == "getSlot":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": 123456})
        raise AssertionError(f"unexpected method: {body['method']}")

    rpc.get_client(transport=httpx.MockTransport(handler))
    raw = tools.solana_check_rpc({"commitment": "confirmed"}, parent_agent="ignored")
    assert isinstance(raw, str)
    data = json.loads(raw)

    assert data["ok"] is True
    assert data["network"] == "devnet"
    assert data["endpoint_source"] == "default_devnet"
    assert data["health"] == "ok"
    assert data["slot"] == 123456
    assert data["commitment"] == "confirmed"
    assert isinstance(data["latency_ms"], (int, float))
    assert seen_urls == [rpc.DEFAULT_DEVNET_RPC_URL, rpc.DEFAULT_DEVNET_RPC_URL]


def test_check_rpc_uses_secret_url_without_leaking_in_output_or_logs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)
    caplog.set_level(logging.DEBUG)

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == SECRET_RPC_URL
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getHealth":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "ok"})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": 777})

    rpc.get_client(transport=httpx.MockTransport(handler))
    raw = tools.solana_check_rpc(None)
    data = json.loads(raw)

    assert data["ok"] is True
    assert data["network"] == "custom"
    assert data["endpoint_source"] == "secret_config"
    assert data["slot"] == 777
    _assert_no_secrets_in(raw)
    _assert_no_secrets_in(caplog.text)


def test_check_rpc_unhealthy_node_minus_32005(monkeypatch: pytest.MonkeyPatch) -> None:
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getHealth":
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": body["id"], "error": {"code": -32005, "message": "Node is behind by 42 slots"}},
            )
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": 9001})

    rpc.get_client(transport=httpx.MockTransport(handler))
    raw = tools.solana_check_rpc({})
    data = json.loads(raw)

    assert data["ok"] is False
    assert data["health"] == "unhealthy"
    assert data["health_rpc_code"] == -32005
    assert data["slot"] == 9001
    _assert_no_secrets_in(raw)


def test_check_rpc_invalid_inputs_and_http_timeout_errors_scrubbed(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)

    bad_args = json.loads(tools.solana_check_rpc(["not", "a", "dict"]))  # type: ignore[arg-type]
    assert bad_args["ok"] is False
    assert bad_args["error"]["code"] == "INVALID_ARGUMENTS"

    bad_commit = json.loads(tools.solana_check_rpc({"commitment": "https://evil.example/leak"}))
    assert bad_commit["ok"] is False
    assert bad_commit["error"]["code"] == "INVALID_COMMITMENT"
    assert "evil.example" not in json.dumps(bad_commit)

    _install_secret_scope(monkeypatch, "http://insecure.example/rpc")
    http_cfg_err = json.loads(tools.solana_check_rpc({}))
    assert http_cfg_err["ok"] is False
    assert http_cfg_err["error"]["code"] == "INSECURE_RPC_URL"
    assert "insecure.example" not in json.dumps(http_cfg_err)

    rpc.reset_client()
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timeout reaching {SECRET_RPC_URL}", request=request)

    rpc.get_client(transport=httpx.MockTransport(timeout_handler))
    timeout_raw = tools.solana_check_rpc({})
    timeout_data = json.loads(timeout_raw)
    assert timeout_data["ok"] is False
    assert timeout_data["error"]["code"] == "TIMEOUT"
    _assert_no_secrets_in(timeout_raw)
    _assert_no_secrets_in(caplog.text)

    rpc.reset_client()
    caplog.clear()

    def status_err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            502,
            json={"error": {"code": -32000, "message": f"upstream failed at {SECRET_RPC_URL}"}},
            request=request,
        )

    rpc.get_client(transport=httpx.MockTransport(status_err_handler))
    http_raw = tools.solana_check_rpc({})
    http_data = json.loads(http_raw)
    assert http_data["ok"] is False
    assert http_data["error"]["code"] == "HTTP_ERROR"
    assert http_data["error"]["http_status"] == 502
    _assert_no_secrets_in(http_raw)
    _assert_no_secrets_in(caplog.text)


# ---------------------------------------------------------------------------
# solana_analyze_transaction Tests
# ---------------------------------------------------------------------------


def test_analyze_transaction_succeeded_with_parsed_unparsed_balances_and_inner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)
    unparsed_prog = "CustomProg111111111111111111111111111111111"

    tx_result = {
        "slot": 250000,
        "blockTime": 1700000000,
        "version": 0,
        "transaction": {
            "signatures": [VALID_SIG],
            "message": {
                "accountKeys": [
                    {"pubkey": SAMPLE_PUBKEY, "signer": True, "writable": True},
                    {"pubkey": SAMPLE_PUBKEY_2, "signer": False, "writable": True},
                    SAMPLE_PUBKEY_3,
                ],
                "instructions": [
                    {
                        "program": "system",
                        "programId": SAMPLE_PUBKEY,
                        "parsed": {
                            "type": "transfer",
                            "info": {"source": SAMPLE_PUBKEY, "destination": SAMPLE_PUBKEY_3, "lamports": 1000000},
                        },
                        "stackHeight": 1,
                    },
                    {
                        "programId": unparsed_prog,
                        "accounts": [SAMPLE_PUBKEY, SAMPLE_PUBKEY_2],
                        "data": "3Bxs4ThwRawBase58Payload",
                        "stackHeight": 1,
                    },
                ],
            },
        },
        "meta": {
            "err": None,
            "fee": 5000,
            "computeUnitsConsumed": 42150,
            "preBalances": [10_000_000, 2_000_000, 0],
            "postBalances": [8_995_000, 2_000_000, 1_000_000],
            "preTokenBalances": [
                {
                    "accountIndex": 1,
                    "mint": SAMPLE_MINT,
                    "owner": SAMPLE_PUBKEY,
                    "programId": SAMPLE_PUBKEY_2,
                    "uiTokenAmount": {"amount": "2500000", "decimals": 6, "uiAmountString": "2.5"},
                }
            ],
            "postTokenBalances": [
                {
                    "accountIndex": 1,
                    "mint": SAMPLE_MINT,
                    "owner": SAMPLE_PUBKEY,
                    "programId": SAMPLE_PUBKEY_2,
                    "uiTokenAmount": {"amount": "1000000", "decimals": 6, "uiAmountString": "1"},
                },
                {
                    "accountIndex": 2,
                    "mint": SAMPLE_MINT,
                    "owner": SAMPLE_PUBKEY_3,
                    "programId": SAMPLE_PUBKEY_2,
                    "uiTokenAmount": {"amount": "1500000", "decimals": 6, "uiAmountString": "1.5"},
                },
            ],
            "innerInstructions": [
                {
                    "index": 1,
                    "instructions": [
                        {
                            "program": "spl-token",
                            "programId": SAMPLE_PUBKEY_2,
                            "parsed": {"type": "transfer", "info": {"amount": "1500000"}},
                            "stackHeight": 2,
                        }
                    ],
                }
            ],
            "logMessages": ["Program 11111111111111111111111111111111 invoke [1]", "Program success"],
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "getTransaction"
        assert body["params"] == [
            VALID_SIG,
            {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0, "commitment": "finalized"},
        ]
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": tx_result})

    rpc.get_client(transport=httpx.MockTransport(handler))
    raw = tools.solana_analyze_transaction({"signature": VALID_SIG, "commitment": "finalized"})
    data = json.loads(raw)

    assert data["ok"] is True
    assert data["outcome"] == "succeeded"
    assert data["status"] == "succeeded"
    assert data["found"] is True
    assert data["error"] is None
    assert data["failing_instruction_index"] is None
    assert data["fee_lamports"] == 5000
    assert data["fee_sol"] == 0.000005
    assert data["compute_units_consumed"] == 42150

    assert data["instructions"][0]["decoding_status"] == "parsed"
    assert data["instructions"][0]["parsed"]["type"] == "transfer"
    assert data["instructions"][1]["decoding_status"] == "unparsed"
    assert data["instructions"][1]["parsed"] is None
    assert data["instructions"][1]["program_id"] == unparsed_prog
    assert data["instructions"][1]["accounts"] == [SAMPLE_PUBKEY, SAMPLE_PUBKEY_2]
    assert data["instructions"][1]["data"] == "3Bxs4ThwRawBase58Payload"

    assert len(data["inner_instructions"]) == 1
    assert data["inner_instructions"][0]["parent_instruction_index"] == 1
    assert data["inner_instructions"][0]["instructions"][0]["decoding_status"] == "parsed"

    assert len(data["sol_balance_changes"]) == 2
    assert data["sol_balance_changes"][0]["delta_lamports"] == -1_005_000
    assert data["sol_balance_changes"][1]["account"] == SAMPLE_PUBKEY_3
    assert data["sol_balance_changes"][1]["delta_lamports"] == 1_000_000

    assert len(data["token_balance_changes"]) == 2
    assert data["token_balance_changes"][0]["delta_amount"] == -1_500_000
    assert data["token_balance_changes"][0]["delta_ui_amount"] == "-1.5"
    assert data["token_balance_changes"][1]["delta_amount"] == 1_500_000
    assert data["token_balance_changes"][1]["delta_ui_amount"] == "1.5"
    assert data["logs_trust"] == "untrusted_program_logs"


def test_analyze_transaction_failed_on_chain_with_and_without_instruction_index(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)

    def make_tx(err_val: Any) -> dict[str, Any]:
        return {
            "slot": 10,
            "transaction": {"message": {"accountKeys": [], "instructions": []}},
            "meta": {"err": err_val, "fee": 5000, "logMessages": []},
        }

    def instr_err_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body["id"], "result": make_tx({"InstructionError": [2, {"Custom": 6001}]})},
        )

    rpc.get_client(transport=httpx.MockTransport(instr_err_handler))
    res1 = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert res1["outcome"] == "failed_on_chain"
    assert res1["status"] == "failed"
    assert res1["found"] is True
    assert res1["failing_instruction_index"] == 2
    assert res1["error"] == {"InstructionError": [2, {"Custom": 6001}]}

    rpc.reset_client()

    def non_instr_err_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body["id"], "result": make_tx("AccountNotFound")},
        )

    rpc.get_client(transport=httpx.MockTransport(non_instr_err_handler))
    res2 = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert res2["outcome"] == "failed_on_chain"
    assert res2["status"] == "failed"
    assert res2["found"] is True
    assert res2["failing_instruction_index"] is None
    assert res2["error"] == "AccountNotFound"


def test_analyze_transaction_not_found_and_rpc_error_strictly_separate(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)
    caplog.set_level(logging.DEBUG)

    def not_found_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": None})

    rpc.get_client(transport=httpx.MockTransport(not_found_handler))
    nf = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert nf["ok"] is True
    assert nf["outcome"] == "not_found"
    assert nf["status"] == "not_found"
    assert nf["found"] is False

    rpc.reset_client()

    def err_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text=f"Service down at {SECRET_RPC_URL}", request=request)

    rpc.get_client(transport=httpx.MockTransport(err_handler))
    raw_err = tools.solana_analyze_transaction({"signature": VALID_SIG})
    err = json.loads(raw_err)
    assert err["ok"] is False
    assert err["outcome"] == "rpc_error"
    assert err["status"] == "rpc_error"
    assert err["found"] is None
    _assert_no_secrets_in(raw_err)
    _assert_no_secrets_in(caplog.text)


@pytest.mark.parametrize(
    "bad_args",
    [
        None,
        "not-a-dict",
        {},
        {"signature": ""},
        {"signature": "not-base58-0OIl"},
        {"signature": SAMPLE_PUBKEY},  # 32 bytes instead of 64
        {"signature": "[1,2,3,4,5,6]"},
        {"signature": [1, 2, 3, 4]},
        {"signature": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
        {"signature": VALID_SIG, "commitment": "processed"},
    ],
)
def test_analyze_transaction_rejects_invalid_and_keypair_inputs(bad_args: Any) -> None:
    raw = tools.solana_analyze_transaction(bad_args)
    data = json.loads(raw)
    assert data["ok"] is False
    assert data["outcome"] == "invalid_input"
    assert data["status"] == "invalid_input"
    assert data["found"] is None
    assert "abandon" not in raw
    assert "[1,2,3,4,5,6]" not in raw


def test_analyze_transaction_sanitizes_untrusted_logs_and_caps_output_size(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)
    evil_logs = [
        "\x1b[31mFAKE_ERROR\x1b[0m \x1b]8;;https://phish.example/steal\x07click\x1b]8;;\x07 "
        "\u202ereversed\u2066bidi\u2069 \x00\x07\x7f\x9b31m https://evil.example/leak?token=abc"
    ] + [f"Program log #{i}: " + ("Z" * 500) for i in range(180)]

    huge_tx = {
        "slot": 500,
        "transaction": {
            "message": {
                "accountKeys": [SAMPLE_PUBKEY],
                "instructions": [
                    {
                        "programId": SAMPLE_PUBKEY_2,
                        "accounts": [SAMPLE_PUBKEY] * 25,
                        "data": "A" * 500,
                    }
                    for _ in range(40)
                ],
            }
        },
        "meta": {
            "err": None,
            "fee": 5000,
            "innerInstructions": [
                {
                    "index": 0,
                    "instructions": [{"programId": SAMPLE_PUBKEY, "accounts": [], "data": "B" * 300} for _ in range(50)],
                }
            ],
            "logMessages": evil_logs,
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": huge_tx})

    rpc.get_client(transport=httpx.MockTransport(handler))
    raw = tools.solana_analyze_transaction({"signature": VALID_SIG})
    assert len(raw) <= tools.MAX_OUTPUT_CHARS
    assert len(raw.encode("utf-8")) <= tools.MAX_OUTPUT_CHARS

    data = json.loads(raw)
    assert data["logs_trust"] == "untrusted_program_logs"
    assert data["logs_truncated"] is True
    assert data["truncated"] is True
    assert len(data["logs"]) >= 1
    first_log = data["logs"][0]
    assert "\x1b" not in first_log
    assert "\x00" not in first_log
    assert "\x07" not in first_log
    assert "\x7f" not in first_log
    assert "\x9b" not in first_log
    assert "\u202e" not in first_log
    assert "\u2066" not in first_log
    assert "phish.example" not in first_log
    assert "evil.example" not in first_log
    assert "[redacted-url]" in first_log


def test_analyze_transaction_handles_missing_token_amount_without_guessing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)

    tx_result = {
        "slot": 501,
        "transaction": {"message": {"accountKeys": [SAMPLE_PUBKEY, SAMPLE_PUBKEY_2], "instructions": []}},
        "meta": {
            "err": None,
            "fee": 5000,
            "preTokenBalances": [{"accountIndex": 1, "mint": SAMPLE_MINT, "uiTokenAmount": {"decimals": 6}}],
            "postTokenBalances": [{"accountIndex": 1, "mint": SAMPLE_MINT, "uiTokenAmount": {"amount": "500", "decimals": 6}}],
            "logMessages": [],
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": tx_result})

    rpc.get_client(transport=httpx.MockTransport(handler))
    res = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert res["outcome"] == "succeeded"
    assert len(res["token_balance_changes"]) == 1
    assert res["token_balance_changes"][0]["delta_amount"] is None
    assert res["token_balance_changes"][0]["delta_ui_amount"] is None


# ---------------------------------------------------------------------------
# solana_get_account_info Tests
# ---------------------------------------------------------------------------


def test_get_account_info_json_parsed_vs_unparsed_and_not_found(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)

    def parsed_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "getAccountInfo"
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "context": {"slot": 321},
                    "value": {
                        "lamports": 2_039_280,
                        "owner": SAMPLE_PUBKEY_2,
                        "executable": False,
                        "rentEpoch": 0,
                        "space": 165,
                        "data": {
                            "program": "spl-token",
                            "parsed": {"type": "account", "info": {"mint": SAMPLE_MINT}},
                            "space": 165,
                        },
                    },
                },
            },
        )

    rpc.get_client(transport=httpx.MockTransport(parsed_handler))
    parsed_res = json.loads(
        tools.solana_get_account_info({"address": SAMPLE_PUBKEY, "include_data_preview": True})
    )
    assert parsed_res["ok"] is True
    assert parsed_res["outcome"] == "found"
    assert parsed_res["found"] is True
    assert parsed_res["owner_label"] == "SPL Token"
    assert parsed_res["decoding_status"] == "jsonParsed"
    assert parsed_res["parsed"]["type"] == "account"
    assert "data_preview_base64" not in parsed_res

    rpc.reset_client()
    opaque_b64 = base64.b64encode(b"\x01\x02\x03\x04" * 80).decode("ascii")

    def unparsed_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "context": {"slot": 322},
                    "value": {
                        "lamports": 500_000_000,
                        "owner": "UnknownProgram11111111111111111111111111111",
                        "executable": True,
                        "rentEpoch": 10,
                        "data": [opaque_b64, "base64"],
                    },
                },
            },
        )

    rpc.get_client(transport=httpx.MockTransport(unparsed_handler))
    no_preview = json.loads(tools.solana_get_account_info({"address": SAMPLE_PUBKEY}))
    assert no_preview["outcome"] == "found"
    assert no_preview["decoding_status"] == "unparsed"
    assert no_preview["parsed"] is None
    assert no_preview["space"] == 320
    assert no_preview["owner_label"] is None
    assert "data_preview_base64" not in no_preview

    with_preview = json.loads(
        tools.solana_get_account_info({"address": SAMPLE_PUBKEY, "include_data_preview": True})
    )
    assert with_preview["decoding_status"] == "unparsed"
    assert with_preview["parsed"] is None
    assert with_preview["data_preview_truncated"] is True
    assert len(with_preview["data_preview_base64"]) <= tools.MAX_DATA_PREVIEW_CHARS

    rpc.reset_client()

    def not_found_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": body["id"], "result": {"context": {"slot": 323}, "value": None}},
        )

    rpc.get_client(transport=httpx.MockTransport(not_found_handler))
    nf = json.loads(tools.solana_get_account_info({"address": SAMPLE_PUBKEY}))
    assert nf["ok"] is True
    assert nf["outcome"] == "not_found"
    assert nf["status"] == "not_found"
    assert nf["found"] is False


def test_get_account_info_rpc_error_and_invalid_inputs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)
    caplog.set_level(logging.DEBUG)

    def err_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot connect to {SECRET_RPC_URL}", request=request)

    rpc.get_client(transport=httpx.MockTransport(err_handler))
    raw_err = tools.solana_get_account_info({"address": SAMPLE_PUBKEY})
    err = json.loads(raw_err)
    assert err["ok"] is False
    assert err["outcome"] == "rpc_error"
    assert err["found"] is None
    _assert_no_secrets_in(raw_err)
    _assert_no_secrets_in(caplog.text)

    for bad_args in (
        None,
        "bad",
        {},
        {"address": VALID_SIG},  # 64-byte signature / secret key rejected as address
        {"address": "[1,2,3,4]"},
        {"address": [1, 2, 3]},
        {"address": "word1 word2 word3 word4"},
        {"address": SAMPLE_PUBKEY, "include_data_preview": "yes"},
        {"address": SAMPLE_PUBKEY, "commitment": "bad"},
    ):
        res = json.loads(tools.solana_get_account_info(bad_args))  # type: ignore[arg-type]
        assert res["ok"] is False
        assert res["outcome"] == "invalid_input"
        assert res["found"] is None


# ---------------------------------------------------------------------------
# solana_simulate_transaction Tests
# ---------------------------------------------------------------------------


def test_simulate_transaction_success_never_broadcasts_and_includes_disclaimer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)
    seen_methods: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_methods.append(body["method"])
        assert body["method"] == "simulateTransaction"
        assert body["method"] not in ("sendTransaction", "sendRawTransaction", "requestAirdrop")
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "context": {"slot": 999},
                    "value": {
                        "err": None,
                        "logs": ["Program 11111111111111111111111111111111 invoke [1]", "Program success"],
                        "unitsConsumed": 1234,
                        "returnData": {"programId": SAMPLE_PUBKEY, "data": ["AQID", "base64"]},
                        "innerInstructions": [
                            {
                                "index": 0,
                                "instructions": [
                                    {"programId": SAMPLE_PUBKEY_2, "accounts": [SAMPLE_PUBKEY], "data": "3Bxs"}
                                ],
                            }
                        ],
                    },
                },
            },
        )

    rpc.get_client(transport=httpx.MockTransport(handler))
    res = json.loads(tools.solana_simulate_transaction({"transaction_base64": VALID_TX_B64}))

    assert seen_methods == ["simulateTransaction"]
    assert res["ok"] is True
    assert res["outcome"] == "succeeded"
    assert res["status"] == "succeeded"
    assert res["broadcast"] is False
    assert "Success in simulation does not guarantee success on-chain" in res["simulation_disclaimer"]
    assert res["units_consumed"] == 1234
    assert res["return_data"]["decoding_status"] == "unparsed"
    assert res["inner_instructions"][0]["instructions"][0]["decoding_status"] == "unparsed"
    assert res["logs_trust"] == "untrusted_program_logs"


def test_simulate_transaction_failure_rpc_error_sanitization_and_invalid_inputs(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)
    caplog.set_level(logging.DEBUG)

    def fail_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "context": {"slot": 1000},
                    "value": {
                        "err": {"InstructionError": [1, "Custom"]},
                        "logs": ["\x1b[31mbad\x1b[0m \u202ehidden https://evil.example/a?k=1"] * 90,
                        "unitsConsumed": 850,
                    },
                },
            },
        )

    rpc.get_client(transport=httpx.MockTransport(fail_handler))
    raw_fail = tools.solana_simulate_transaction({"transaction_base64": VALID_TX_B64})
    assert len(raw_fail) <= tools.MAX_OUTPUT_CHARS
    fail_res = json.loads(raw_fail)
    assert fail_res["ok"] is True
    assert fail_res["outcome"] == "failed_on_chain"
    assert fail_res["status"] == "failed"
    assert fail_res["broadcast"] is False
    assert fail_res["failing_instruction_index"] == 1
    assert fail_res["logs_truncated"] is True
    assert "\x1b" not in fail_res["logs"][0]
    assert "\u202e" not in fail_res["logs"][0]
    assert "evil.example" not in fail_res["logs"][0]
    _assert_no_secrets_in(raw_fail)
    _assert_no_secrets_in(caplog.text)

    rpc.reset_client()
    caplog.clear()

    def rpc_err_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"timeout on {SECRET_RPC_URL}", request=request)

    rpc.get_client(transport=httpx.MockTransport(rpc_err_handler))
    raw_rpc_err = tools.solana_simulate_transaction({"transaction_base64": VALID_TX_B64})
    rpc_err = json.loads(raw_rpc_err)
    assert rpc_err["ok"] is False
    assert rpc_err["outcome"] == "rpc_error"
    assert rpc_err["broadcast"] is False
    _assert_no_secrets_in(raw_rpc_err)
    _assert_no_secrets_in(caplog.text)

    rpc.reset_client()
    http_called = False

    def should_not_be_called(request: httpx.Request) -> httpx.Response:
        nonlocal http_called
        http_called = True
        return httpx.Response(200, json={})

    rpc.get_client(transport=httpx.MockTransport(should_not_be_called))
    oversized_b64 = base64.b64encode(b"x" * 1233).decode("ascii")
    for bad_args in (
        None,
        "bad",
        {},
        {"transaction_base64": "not-valid-base64!!!"},
        {"transaction_base64": oversized_b64},
        {"transaction_base64": "[1,2,3]"},
        {"transaction_base64": [1, 2, 3]},
        {"transaction_base64": VALID_TX_B64, "sig_verify": True, "replace_recent_blockhash": True},
        {"transaction_base64": VALID_TX_B64, "sig_verify": "true"},
        {"transaction_base64": VALID_TX_B64, "commitment": "nope"},
    ):
        bad_res = json.loads(tools.solana_simulate_transaction(bad_args))  # type: ignore[arg-type]
        assert bad_res["ok"] is False
        assert bad_res["outcome"] == "invalid_input"
        assert bad_res["broadcast"] is False
    assert http_called is False


# ---------------------------------------------------------------------------
# Security & Edge-Case Regression Tests (#2, #4, #5, #6, #9)
# ---------------------------------------------------------------------------


def test_outer_exception_and_rpc_error_scrub_bare_secret_host_and_token(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    _install_secret_scope(monkeypatch, SECRET_RPC_URL)
    caplog.set_level(logging.DEBUG)

    class ExplodingClient:
        def check_rpc(self, *, commitment: str | None = None) -> dict[str, Any]:
            raise RuntimeError("connect failed for SECRET-RPC.SOLSCOPE.INVALID key super-secret-key-999")

        def get_transaction(self, signature: str, *, commitment: str | None = None) -> dict[str, Any]:
            raise rpc.RpcError(
                "RPC_ERROR",
                "failed on SECRET-RPC.SOLSCOPE.INVALID token=super-secret-key-999",
                network="custom",
            )

    monkeypatch.setattr(rpc, "get_client", lambda **kwargs: ExplodingClient())

    raw_check = tools.solana_check_rpc({})
    check_data = json.loads(raw_check)
    assert check_data["ok"] is False
    assert check_data["error"]["code"] == "INTERNAL_ERROR"
    assert "SECRET-RPC.SOLSCOPE.INVALID" not in raw_check
    _assert_no_secrets_in(raw_check)

    raw_tx = tools.solana_analyze_transaction({"signature": VALID_SIG})
    tx_data = json.loads(raw_tx)
    assert tx_data["ok"] is False
    assert tx_data["outcome"] == "rpc_error"
    assert "SECRET-RPC.SOLSCOPE.INVALID" not in raw_tx
    _assert_no_secrets_in(raw_tx)
    assert "SECRET-RPC.SOLSCOPE.INVALID" not in caplog.text
    _assert_no_secrets_in(caplog.text)


@pytest.mark.parametrize("meta_value", [None, "omit"])
def test_analyze_transaction_missing_or_null_meta_returns_unknown_outcome(
    monkeypatch: pytest.MonkeyPatch,
    meta_value: Any,
) -> None:
    _install_secret_scope(monkeypatch, None)
    tx_result: dict[str, Any] = {
        "slot": 42,
        "transaction": {"message": {"accountKeys": [SAMPLE_PUBKEY], "instructions": []}},
    }
    if meta_value is None:
        tx_result["meta"] = None

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": tx_result})

    rpc.get_client(transport=httpx.MockTransport(handler))
    res = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert res["ok"] is True
    assert res["found"] is True
    assert res["outcome"] == "unknown"
    assert res["status"] == "unknown"
    assert res["error"] is None
    assert res["failing_instruction_index"] is None


def test_check_rpc_and_error_json_responses_are_size_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)

    class OversizedClient:
        def check_rpc(self, *, commitment: str | None = None) -> dict[str, Any]:
            return {
                "ok": False,
                "network": "devnet",
                "endpoint_source": "default_devnet",
                "commitment": "finalized",
                "health": "unhealthy",
                "slot": None,
                "latency_ms": 1.0,
                "health_latency_ms": 0.5,
                "slot_latency_ms": 0.5,
                "health_detail": "H" * 20000,
                "slot_error": "S" * 20000,
            }

        def get_account_info(self, address: str, *, commitment: str | None = None) -> dict[str, Any]:
            raise RuntimeError("X" * 20000)

    monkeypatch.setattr(rpc, "get_client", lambda **kwargs: OversizedClient())

    raw_check = tools.solana_check_rpc({})
    assert len(raw_check) <= tools.MAX_OUTPUT_CHARS
    assert len(raw_check.encode("utf-8")) <= tools.MAX_OUTPUT_CHARS
    check_data = json.loads(raw_check)
    assert check_data["truncated"] is True
    assert len(check_data["health_detail"]) <= tools.MAX_ERROR_MESSAGE_CHARS
    assert len(check_data["slot_error"]) <= tools.MAX_ERROR_MESSAGE_CHARS

    raw_acct_err = tools.solana_get_account_info({"address": SAMPLE_PUBKEY})
    assert len(raw_acct_err) <= tools.MAX_OUTPUT_CHARS
    assert len(raw_acct_err.encode("utf-8")) <= tools.MAX_OUTPUT_CHARS
    acct_err = json.loads(raw_acct_err)
    assert acct_err["ok"] is False
    assert acct_err["outcome"] == "rpc_error"
    assert len(acct_err["error"]["message"]) <= tools.MAX_ERROR_MESSAGE_CHARS


def test_negative_instruction_error_index_yields_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTransaction":
            result = {
                "slot": 100,
                "transaction": {"message": {"accountKeys": [], "instructions": []}},
                "meta": {"err": {"InstructionError": [-1, "InvalidArgument"]}, "fee": 5000},
            }
        else:
            result = {
                "context": {"slot": 101},
                "value": {"err": {"InstructionError": [-2, "Custom"]}, "logs": []},
            }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    rpc.get_client(transport=httpx.MockTransport(handler))
    tx_res = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert tx_res["outcome"] == "failed_on_chain"
    assert tx_res["failing_instruction_index"] is None

    sim_res = json.loads(tools.solana_simulate_transaction({"transaction_base64": VALID_TX_B64}))
    assert sim_res["outcome"] == "failed_on_chain"
    assert sim_res["failing_instruction_index"] is None


def test_large_lamports_preserve_exact_decimal_sol_strings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)
    large_lamports = 10**18 + 1  # > 2**53; float loses the trailing 1 lamport

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTransaction":
            result = {
                "slot": 200,
                "transaction": {"message": {"accountKeys": [SAMPLE_PUBKEY], "instructions": []}},
                "meta": {
                    "err": None,
                    "fee": large_lamports,
                    "preBalances": [large_lamports + 5000],
                    "postBalances": [5000],
                    "logMessages": [],
                },
            }
        else:
            result = {
                "context": {"slot": 201},
                "value": {
                    "lamports": large_lamports,
                    "owner": SAMPLE_PUBKEY,
                    "executable": False,
                    "rentEpoch": 0,
                    "data": ["", "base64"],
                },
            }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    rpc.get_client(transport=httpx.MockTransport(handler))
    tx_res = json.loads(tools.solana_analyze_transaction({"signature": VALID_SIG}))
    assert tx_res["fee_lamports"] == large_lamports
    assert tx_res["fee_sol_str"] == "1000000000.000000001"
    assert isinstance(tx_res["fee_sol"], float)
    assert tx_res["sol_balance_changes"][0]["delta_lamports"] == -large_lamports
    assert tx_res["sol_balance_changes"][0]["delta_sol_str"] == "-1000000000.000000001"

    acct_res = json.loads(tools.solana_get_account_info({"address": SAMPLE_PUBKEY}))
    assert acct_res["lamports"] == large_lamports
    assert acct_res["sol_str"] == "1000000000.000000001"
    assert isinstance(acct_res["sol"], float)


# ---------------------------------------------------------------------------
# Head + Tail Log Truncation Regression Tests (#42)
# ---------------------------------------------------------------------------


def test_analyze_and_simulate_keep_head_and_tail_logs_above_max_log_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)
    logs_85 = [f"Program log line {i}" for i in range(84)] + [
        "Program Error: Instruction #2 failed with custom program error: 0x1771"
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTransaction":
            result = {
                "slot": 300,
                "transaction": {"message": {"accountKeys": [SAMPLE_PUBKEY], "instructions": []}},
                "meta": {"err": {"InstructionError": [2, {"Custom": 6001}]}, "fee": 5000, "logMessages": logs_85},
            }
        else:
            result = {
                "context": {"slot": 301},
                "value": {
                    "err": {"InstructionError": [2, {"Custom": 6001}]},
                    "logs": logs_85,
                    "unitsConsumed": 1500,
                },
            }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    rpc.get_client(transport=httpx.MockTransport(handler))

    for raw_json in (
        tools.solana_analyze_transaction({"signature": VALID_SIG}),
        tools.solana_simulate_transaction({"transaction_base64": VALID_TX_B64}),
    ):
        assert len(raw_json) <= tools.MAX_OUTPUT_CHARS
        data = json.loads(raw_json)
        assert data["logs_total"] == 85
        assert data["logs_truncated"] is True
        assert data["truncated"] is True
        assert len(data["logs"]) == tools.MAX_LOG_LINES
        # Keeps start lines and most lines from the end with exact omission marker.
        assert data["logs"][0] == "Program log line 0"
        assert data["logs"][7] == "Program log line 7"
        assert data["logs"][8] == "... [26 log lines omitted]"
        assert data["logs"][9] == "Program log line 34"
        assert data["logs"][-2] == "Program log line 83"
        assert data["logs"][-1] == "Program Error: Instruction #2 failed with custom program error: 0x1771"


def test_analyze_and_simulate_keep_head_and_tail_logs_when_output_ceiling_exceeded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_secret_scope(monkeypatch, None)
    # 85 long log lines (~25KB total) force _enforce_output_ceiling to shrink logs below MAX_LOG_LINES.
    long_logs_85 = [f"Program log {i:02d}: " + ("X" * 240) for i in range(84)] + [
        "Program Error: FINAL_FAILURE_REASON_LINE"
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getTransaction":
            result = {
                "slot": 302,
                "transaction": {
                    "message": {
                        "accountKeys": [SAMPLE_PUBKEY],
                        "instructions": [
                            {"programId": SAMPLE_PUBKEY_2, "accounts": [SAMPLE_PUBKEY] * 12, "data": "A" * 220}
                            for _ in range(15)
                        ],
                    }
                },
                "meta": {"err": {"InstructionError": [0, "Custom"]}, "fee": 5000, "logMessages": long_logs_85},
            }
        else:
            result = {
                "context": {"slot": 303},
                "value": {
                    "err": {"InstructionError": [0, "Custom"]},
                    "logs": long_logs_85,
                    "unitsConsumed": 2000,
                    "innerInstructions": [
                        {
                            "index": 0,
                            "instructions": [
                                {"programId": SAMPLE_PUBKEY_2, "accounts": [SAMPLE_PUBKEY] * 10, "data": "B" * 200}
                                for _ in range(15)
                            ],
                        }
                    ],
                },
            }
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": result})

    rpc.get_client(transport=httpx.MockTransport(handler))

    for raw_json in (
        tools.solana_analyze_transaction({"signature": VALID_SIG}),
        tools.solana_simulate_transaction({"transaction_base64": VALID_TX_B64}),
    ):
        assert len(raw_json) <= tools.MAX_OUTPUT_CHARS
        assert len(raw_json.encode("utf-8")) <= tools.MAX_OUTPUT_CHARS
        data = json.loads(raw_json)
        assert data["logs_total"] == 85
        assert data["logs_truncated"] is True
        assert data["truncated"] is True
        assert len(data["logs"]) < tools.MAX_LOG_LINES
        assert len(data["logs"]) >= 3
        assert data["logs"][0].startswith("Program log 00: ")
        assert data["logs"][-1] == "Program Error: FINAL_FAILURE_REASON_LINE"

        omission_markers = [
            (idx, line)
            for idx, line in enumerate(data["logs"])
            if re.fullmatch(r"\.\.\. \[\d+ log lines? omitted\]", line)
        ]
        assert len(omission_markers) == 1
        marker_idx, marker_line = omission_markers[0]
        omitted_count = int(re.search(r"(\d+)", marker_line).group(1))  # type: ignore[union-attr]
        head_kept = marker_idx
        tail_kept = len(data["logs"]) - marker_idx - 1
        assert head_kept >= 1
        assert tail_kept > head_kept
        assert head_kept + omitted_count + tail_kept == 85
