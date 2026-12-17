"""Unit tests for solscope rpc.py using pytest and httpx.MockTransport."""

from __future__ import annotations

import base64
import json
import logging
import sys
import types
from pathlib import Path

import httpx
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import rpc  # noqa: E402

SAMPLE_SIG = (
    "5VERv8NMvzbJMEkV8xnrLkEaWRtSz9CosKDYjCJjBRnbJLgp8uirBgmQpjKhoR4tjF3ZpRzrFmBV6UjKdiSZkQUW"
)
SECRET_URL = "https://secret-provider.example.invalid/v2/rpc?api-key=SUPER_SECRET_TOKEN_987"


@pytest.fixture(autouse=True)
def _reset_singleton() -> None:
    rpc.reset_client()
    yield
    rpc.reset_client()


def test_default_devnet_when_secret_unset_and_ignores_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # AGENTS.md Rule 3: never fall back to bare os.environ.
    monkeypatch.setenv("SOLSCOPE_RPC_URL", "https://should-not-be-read-from-env.example")
    monkeypatch.delitem(sys.modules, "agent.secret_scope", raising=False)
    monkeypatch.delitem(sys.modules, "agent", raising=False)

    url, network, source = rpc.resolve_rpc_endpoint()
    assert url == rpc.DEFAULT_DEVNET_RPC_URL
    assert network == "devnet"
    assert source == "default_devnet"

    # Blank secret string also falls back to devnet.
    url2, network2, source2 = rpc.resolve_rpc_endpoint(secret_getter=lambda _: "   ")
    assert (url2, network2, source2) == (rpc.DEFAULT_DEVNET_RPC_URL, "devnet", "default_devnet")


def test_secret_scope_custom_rpc_url(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_agent = types.ModuleType("agent")
    fake_scope = types.ModuleType("agent.secret_scope")
    fake_scope.get_secret = lambda key: SECRET_URL if key == "SOLSCOPE_RPC_URL" else None
    fake_agent.secret_scope = fake_scope
    monkeypatch.setitem(sys.modules, "agent", fake_agent)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", fake_scope)

    url, network, source = rpc.resolve_rpc_endpoint()
    assert url == SECRET_URL
    assert network == "custom"
    assert source == "secret_config"


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "not-a-url",
        "http://api.devnet.solana.com",
        "http://127.0.0.1:8899",
        "http://localhost:8899",
        "ws://api.devnet.solana.com",
        "wss://api.devnet.solana.com",
        "ftp://api.devnet.solana.com",
        "https://",
        "https:///only-path",
        "https://user:secretpass@rpc.example.invalid/v1",
        "https://user@rpc.example.invalid/v1",
        "https://@rpc.example.invalid/v1",
        " https://rpc.example.invalid",
        "https://rpc.example.invalid ",
        "https://rpc.example.invalid/path with space",
        "https://rpc.example.invalid/\nX-Evil: 1",
        "https://rpc.example.invalid/\x00",
        "https://rpc.example.invalid:99999",
        "https://rpc.example.invalid:notaport",
    ],
)
def test_validate_https_rpc_url_rejects_invalid_and_never_echoes_url(bad_url: str) -> None:
    with pytest.raises(rpc.RpcConfigError) as exc_info:
        rpc.validate_https_rpc_url(bad_url)
    msg = str(exc_info.value)
    rep = repr(exc_info.value)
    assert "secretpass" not in msg and "secretpass" not in rep
    assert "rpc.example.invalid" not in msg and "rpc.example.invalid" not in rep
    assert "api.devnet.solana.com" not in msg and "api.devnet.solana.com" not in rep


def test_scrub_urls_redacts_schemes_userinfo_paths_and_queries() -> None:
    raw = (
        "Failed calling https://user:pw@my-node.example.com:8443/v1/abc?api-key=secret123&x=1, "
        "fallback http://127.0.0.1:8899/rpc. Also wss://[::1]:8900/ws?t=9 and ws://host/s!"
    )
    cleaned = rpc.scrub_urls(raw)
    assert "my-node.example.com" not in cleaned
    assert "secret123" not in cleaned
    assert "user:pw" not in cleaned
    assert "127.0.0.1" not in cleaned
    assert "::1" not in cleaned
    assert cleaned.count("[redacted-url]") == 4
    assert cleaned.endswith("!")


@pytest.mark.parametrize(
    "forbidden_method",
    [
        "sendTransaction",
        "sendRawTransaction",
        "requestAirdrop",
        "getBalance",
        "getSignaturesForAddress",
        "",
        "notAMethod",
    ],
)
def test_disallowed_rpc_methods_rejected_before_http_io(forbidden_method: str) -> None:
    calls = 0
    secret_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "ok"})

    def secret_getter(name: str) -> str | None:
        nonlocal secret_calls
        secret_calls += 1
        return SECRET_URL

    client = rpc.SolanaRpcClient(
        secret_getter=secret_getter,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(rpc.RpcMethodNotAllowedError):
            client.call(forbidden_method)
        assert calls == 0
        assert secret_calls == 0
    finally:
        client.close()


def test_client_repr_hides_secret_url() -> None:
    client = rpc.SolanaRpcClient(
        timeout_seconds=12.5,
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "ok"})),
    )
    try:
        rep = repr(client)
        assert "SUPER_SECRET_TOKEN_987" not in rep
        assert "secret-provider.example.invalid" not in rep
        assert "https://" not in rep
    finally:
        client.close()


@pytest.mark.parametrize("status_code", [301, 302, 307, 308])
def test_http_redirects_are_blocked_and_never_followed(status_code: int) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(
            status_code,
            headers={"Location": "https://attacker.example.invalid/steal?k=1"},
        )

    client = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(rpc.RpcError) as exc_info:
            client.call("getSlot")
        assert calls == 1
        assert exc_info.value.code == "HTTP_REDIRECT_BLOCKED"
        assert exc_info.value.http_status == status_code
        assert "attacker.example.invalid" not in str(exc_info.value)
        assert "SUPER_SECRET_TOKEN_987" not in str(exc_info.value)
    finally:
        client.close()


def test_timeout_http_and_request_errors_scrub_urls_and_caplog(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout(f"Read timed out for {SECRET_URL}", request=request)

    def connect_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"Failed connecting to {SECRET_URL}", request=request)

    def http_error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "error": {"code": -32000, "message": f"Invalid key for {SECRET_URL}"},
            },
        )

    with caplog.at_level(logging.DEBUG):
        # 1. Timeout
        c1 = rpc.SolanaRpcClient(
            timeout_seconds=1.5,
            secret_getter=lambda _: SECRET_URL,
            transport=httpx.MockTransport(timeout_handler),
        )
        with pytest.raises(rpc.RpcError) as exc1:
            c1.call("getSlot")
        c1.close()
        assert exc1.value.code == "TIMEOUT"
        assert "SUPER_SECRET_TOKEN_987" not in str(exc1.value)
        assert "secret-provider.example.invalid" not in str(exc1.value)

        # 2. Request / Connect error
        c2 = rpc.SolanaRpcClient(
            secret_getter=lambda _: SECRET_URL,
            transport=httpx.MockTransport(connect_handler),
        )
        with pytest.raises(rpc.RpcError) as exc2:
            c2.call("getSlot")
        c2.close()
        assert exc2.value.code == "NETWORK_ERROR"
        assert "SUPER_SECRET_TOKEN_987" not in str(exc2.value)
        assert "secret-provider.example.invalid" not in str(exc2.value)

        # 3. HTTPStatusError with URL in JSON error body
        c3 = rpc.SolanaRpcClient(
            secret_getter=lambda _: SECRET_URL,
            transport=httpx.MockTransport(http_error_handler),
        )
        with pytest.raises(rpc.RpcError) as exc3:
            c3.call("getSlot")
        c3.close()
        assert exc3.value.code == "HTTP_ERROR"
        assert exc3.value.http_status == 401
        assert "SUPER_SECRET_TOKEN_987" not in str(exc3.value)
        assert "secret-provider.example.invalid" not in str(exc3.value)

    assert "SUPER_SECRET_TOKEN_987" not in caplog.text
    assert "secret-provider.example.invalid" not in caplog.text


def test_check_rpc_healthy_default_devnet_and_log_scrubbing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen_methods: list[tuple[str, list]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_methods.append((body["method"], body["params"]))
        if body["method"] == "getHealth":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "ok"})
        if body["method"] == "getSlot":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": 345678901})
        raise AssertionError(f"Unexpected method {body['method']}")

    with caplog.at_level(logging.DEBUG):
        client = rpc.SolanaRpcClient(
            secret_getter=lambda _: SECRET_URL,
            transport=httpx.MockTransport(handler),
        )
        try:
            res = client.check_rpc(commitment="confirmed")
        finally:
            client.close()

    assert seen_methods == [
        ("getHealth", []),
        ("getSlot", [{"commitment": "confirmed"}]),
    ]
    assert res["ok"] is True
    assert res["network"] == "custom"
    assert res["endpoint_source"] == "secret_config"
    assert res["commitment"] == "confirmed"
    assert res["health"] == "ok"
    assert res["slot"] == 345678901
    assert res["latency_ms"] >= 0.0
    assert res["health_latency_ms"] >= 0.0
    assert res["slot_latency_ms"] >= 0.0
    serialized = json.dumps(res)
    assert "SUPER_SECRET_TOKEN_987" not in serialized
    assert "secret-provider.example.invalid" not in serialized
    assert "SUPER_SECRET_TOKEN_987" not in caplog.text
    assert "secret-provider.example.invalid" not in caplog.text


def test_check_rpc_unhealthy_32005_still_queries_slot() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["method"] == "getHealth":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": {
                        "code": -32005,
                        "message": f"Node is behind by 42 slots at {SECRET_URL}",
                    },
                },
            )
        if body["method"] == "getSlot":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": 120})
        raise AssertionError(f"Unexpected method {body['method']}")

    client = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(handler),
    )
    try:
        res = client.check_rpc()
    finally:
        client.close()

    assert res["ok"] is False
    assert res["network"] == "devnet"
    assert res["endpoint_source"] == "default_devnet"
    assert res["health"] == "unhealthy"
    assert res["health_rpc_code"] == -32005
    assert "Node is behind by 42 slots" in res["health_detail"]
    assert "SUPER_SECRET_TOKEN_987" not in res["health_detail"]
    assert res["slot"] == 120
    assert res["latency_ms"] >= 0.0


def test_check_rpc_rejects_invalid_commitment() -> None:
    client = rpc.SolanaRpcClient(
        transport=httpx.MockTransport(lambda req: pytest.fail("HTTP should not run"))
    )
    try:
        with pytest.raises(rpc.RpcConfigError):
            client.check_rpc(commitment="invalid")
    finally:
        client.close()


def test_validate_signature_accepts_64_bytes_and_rejects_secrets() -> None:
    assert rpc.validate_signature(SAMPLE_SIG) == SAMPLE_SIG
    assert rpc.validate_signature("1" * 64) == "1" * 64

    bad_inputs = [
        "",
        "   \t\n  ",
        "[12, 34, 56, 78, 90]",
        [1, 2, 3, 4],
        b"\x01" * 64,
        "abandon ability able about above absent absorb abstract absurd abuse access accident",
        "11111111111111111111111111111111",  # 32-byte pubkey, not 64-byte signature
        "0OIlinvalidbase58chars",
        "1" * 65,  # 65 bytes
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError) as exc_info:
            rpc.validate_signature(bad)  # type: ignore[arg-type]
        if isinstance(bad, str) and len(bad) > 4:
            assert bad not in str(exc_info.value)


def test_get_transaction_found_not_found_and_errors() -> None:
    captured_params: list = []

    def found_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "getTransaction"
        captured_params.append(body["params"])
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {"slot": 999, "meta": {"err": None, "fee": 5000}},
            },
        )

    c1 = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(found_handler),
    )
    try:
        out = c1.get_transaction(SAMPLE_SIG, commitment="finalized")
    finally:
        c1.close()

    assert captured_params == [
        [
            SAMPLE_SIG,
            {
                "encoding": "jsonParsed",
                "maxSupportedTransactionVersion": 0,
                "commitment": "finalized",
            },
        ]
    ]
    assert out["network"] == "devnet"
    assert out["endpoint_source"] == "default_devnet"
    assert out["commitment"] == "finalized"
    assert out["result"]["slot"] == 999
    assert out["latency_ms"] >= 0.0

    # Not found -> result is None (not an error)
    c2 = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": None})
        ),
    )
    try:
        not_found = c2.get_transaction(SAMPLE_SIG)
    finally:
        c2.close()
    assert not_found["commitment"] == "confirmed"
    assert not_found["result"] is None

    # JSON-RPC error -> raises RpcError (never returns result=None)
    c3 = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32602, "message": f"Bad param for {SECRET_URL}"},
                },
            )
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as exc_info:
            c3.get_transaction(SAMPLE_SIG)
        assert exc_info.value.rpc_code == -32602
        assert "SUPER_SECRET_TOKEN_987" not in str(exc_info.value)
    finally:
        c3.close()

    # Invalid commitment ("processed" rejected for getTransaction) and bad sig before HTTP I/O
    c4 = rpc.SolanaRpcClient(
        transport=httpx.MockTransport(lambda req: pytest.fail("HTTP should not run"))
    )
    try:
        with pytest.raises(ValueError):
            c4.get_transaction(SAMPLE_SIG, commitment="processed")
        with pytest.raises(ValueError):
            c4.get_transaction("[1, 2, 3, 4]")
    finally:
        c4.close()

    # Transport timeout / HTTP error / redirect during get_transaction scrubs secret URL
    c5 = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(302, headers={"Location": "https://evil.example.invalid/redir"})
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as redir_exc:
            c5.get_transaction(SAMPLE_SIG)
        assert redir_exc.value.code == "HTTP_REDIRECT_BLOCKED"
        assert "SUPER_SECRET_TOKEN_987" not in str(redir_exc.value)
        assert "evil.example.invalid" not in str(redir_exc.value)
    finally:
        c5.close()

    # Malformed non-dict result in get_transaction raises RpcError
    c6 = rpc.SolanaRpcClient(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "unexpected"})
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as malformed_exc:
            c6.get_transaction(SAMPLE_SIG)
        assert malformed_exc.value.code == "MALFORMED_RPC_RESPONSE"
    finally:
        c6.close()

    # Closed client raises RpcError cleanly
    c6.close()
    with pytest.raises(rpc.RpcError) as closed_exc:
        c6.get_transaction(SAMPLE_SIG)
    assert closed_exc.value.code == "CLIENT_CLOSED"


def test_known_programs_are_valid_32_byte_pubkeys() -> None:
    assert "11111111111111111111111111111111" in rpc.KNOWN_PROGRAMS
    assert "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA" in rpc.KNOWN_PROGRAMS
    for prog_id, label in rpc.KNOWN_PROGRAMS.items():
        assert isinstance(label, str) and label
        assert rpc.validate_pubkey(prog_id) == prog_id


def test_validate_pubkey_accepts_32_bytes_and_rejects_secrets() -> None:
    sys_prog = "11111111111111111111111111111111"
    spl_prog = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
    assert rpc.validate_pubkey(sys_prog) == sys_prog
    assert rpc.validate_pubkey(spl_prog) == spl_prog

    bad_inputs = [
        "",
        "   \t\n  ",
        "[12, 34, 56, 78, 90]",
        [1, 2, 3] * 10,
        b"\x01" * 32,
        "abandon ability able about above absent absorb abstract absurd abuse access accident",
        SAMPLE_SIG,  # 64-byte signature / secret key must be rejected!
        "1" * 64,  # 64-byte all-zero keypair must be rejected!
        "1" * 31,  # 31 bytes
        "1" * 33,  # 33 bytes
        "0OIlinvalidbase58chars",
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError) as exc_info:
            rpc.validate_pubkey(bad)  # type: ignore[arg-type]
        if isinstance(bad, str) and len(bad) > 4:
            assert bad not in str(exc_info.value)


def test_validate_transaction_base64() -> None:
    valid_min = base64.b64encode(b"\x01").decode("ascii")
    valid_max = base64.b64encode(b"\xab" * rpc.MAX_TRANSACTION_BYTES).decode("ascii")
    assert rpc.validate_transaction_base64(valid_min) == valid_min
    assert rpc.validate_transaction_base64(valid_max) == valid_max

    too_big = base64.b64encode(b"\xab" * (rpc.MAX_TRANSACTION_BYTES + 1)).decode("ascii")
    bad_inputs = [
        "",
        "   \n\t ",
        f" {valid_min}",
        f"{valid_min}\n",
        f"{valid_min} {valid_min}",
        f"{valid_min}\x00",
        "[1, 2, 3, 4]",
        [1, 2, 3],
        b"\x01\x02",
        "abandon ability able about above absent absorb abstract absurd abuse access accident",
        "not-valid-base64!!!",
        "AAA",  # bad padding
        too_big,
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError) as exc_info:
            rpc.validate_transaction_base64(bad)  # type: ignore[arg-type]
        if isinstance(bad, str) and len(bad) > 8:
            assert bad not in str(exc_info.value)


def test_get_account_info_found_not_found_and_errors() -> None:
    pubkey = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
    seen: list = []

    def found_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["method"] == "getAccountInfo"
        seen.append(body["params"])
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "context": {"slot": 444555},
                    "value": {
                        "lamports": 1_500_000_000,
                        "owner": "11111111111111111111111111111111",
                        "executable": False,
                        "rentEpoch": 361,
                        "space": 82,
                        "data": {"program": "spl-token", "parsed": {"type": "mint", "info": {"decimals": 6}}},
                    },
                },
            },
        )

    c1 = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(found_handler),
    )
    try:
        res = c1.get_account_info(pubkey, commitment="finalized")
    finally:
        c1.close()

    assert seen == [[pubkey, {"encoding": "jsonParsed", "commitment": "finalized"}]]
    assert res["network"] == "devnet"
    assert res["endpoint_source"] == "default_devnet"
    assert res["commitment"] == "finalized"
    assert res["slot"] == 444555
    assert res["value"]["lamports"] == 1_500_000_000
    assert res["latency_ms"] >= 0.0

    # Account not found -> value is None
    c2 = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": 1, "result": {"context": {"slot": 555}, "value": None}},
            )
        ),
    )
    try:
        nf = c2.get_account_info(pubkey)
    finally:
        c2.close()
    assert nf["commitment"] == "confirmed"
    assert nf["slot"] == 555
    assert nf["value"] is None

    # RPC error scrubs secret URL
    c3 = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32602, "message": f"Invalid param at {SECRET_URL}"},
                },
            )
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as exc_info:
            c3.get_account_info(pubkey)
        assert exc_info.value.rpc_code == -32602
        assert "SUPER_SECRET_TOKEN_987" not in str(exc_info.value)
    finally:
        c3.close()

    # Invalid pubkey (including 64-byte sig) and invalid commitment rejected before HTTP I/O
    c4 = rpc.SolanaRpcClient(
        transport=httpx.MockTransport(lambda req: pytest.fail("HTTP should not run"))
    )
    try:
        with pytest.raises(ValueError):
            c4.get_account_info(SAMPLE_SIG)
        with pytest.raises(ValueError):
            c4.get_account_info("[1, 2, 3]")
        with pytest.raises(ValueError):
            c4.get_account_info(pubkey, commitment="bogus")
    finally:
        c4.close()


def test_simulate_transaction_success_failure_flags_and_errors() -> None:
    tx_b64 = base64.b64encode(b"\x01\x02\x03\x04\x05").decode("ascii")
    seen_methods: list[str] = []
    seen_params: list = []

    def sim_ok_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        seen_methods.append(body["method"])
        seen_params.append(body["params"])
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "context": {"slot": 777888},
                    "value": {
                        "err": None,
                        "logs": ["Program 11111111111111111111111111111111 invoke [1]", "Program success"],
                        "unitsConsumed": 150,
                        "returnData": None,
                    },
                },
            },
        )

    c1 = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(sim_ok_handler),
    )
    try:
        res = c1.simulate_transaction(
            tx_b64,
            commitment="processed",
            sig_verify=False,
            replace_recent_blockhash=True,
        )
    finally:
        c1.close()

    assert seen_methods == ["simulateTransaction"]
    assert "sendTransaction" not in seen_methods
    assert "sendRawTransaction" not in seen_methods
    assert seen_params == [
        [
            tx_b64,
            {
                "encoding": "base64",
                "commitment": "processed",
                "sigVerify": False,
                "replaceRecentBlockhash": True,
            },
        ]
    ]
    assert res["network"] == "custom"
    assert res["endpoint_source"] == "secret_config"
    assert res["commitment"] == "processed"
    assert res["slot"] == 777888
    assert res["value"]["err"] is None
    assert res["value"]["unitsConsumed"] == 150
    assert res["latency_ms"] >= 0.0

    # Simulation on-chain failure payload
    c2 = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "context": {"slot": 888999},
                        "value": {
                            "err": {"InstructionError": [1, {"Custom": 6001}]},
                            "logs": ["Program failed"],
                            "unitsConsumed": 4200,
                        },
                    },
                },
            )
        ),
    )
    try:
        fail_res = c2.simulate_transaction(tx_b64)
    finally:
        c2.close()
    assert fail_res["value"]["err"] == {"InstructionError": [1, {"Custom": 6001}]}
    assert fail_res["slot"] == 888999

    # RPC error + URL scrubbing
    c3 = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": -32002, "message": f"Simulation failed at {SECRET_URL}"},
                },
            )
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as exc_info:
            c3.simulate_transaction(tx_b64)
        assert exc_info.value.rpc_code == -32002
        assert "SUPER_SECRET_TOKEN_987" not in str(exc_info.value)
    finally:
        c3.close()

    # Conflicting flags, bad types, invalid commitment, bad base64 rejected before HTTP I/O
    c4 = rpc.SolanaRpcClient(
        transport=httpx.MockTransport(lambda req: pytest.fail("HTTP should not run"))
    )
    try:
        with pytest.raises(ValueError):
            c4.simulate_transaction(tx_b64, sig_verify=True, replace_recent_blockhash=True)
        with pytest.raises(ValueError):
            c4.simulate_transaction(tx_b64, sig_verify="yes")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            c4.simulate_transaction(tx_b64, replace_recent_blockhash=1)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            c4.simulate_transaction(tx_b64, commitment="invalid")
        with pytest.raises(ValueError):
            c4.simulate_transaction("[1, 2, 3]")
    finally:
        c4.close()


def test_get_client_singleton_and_reset_client() -> None:
    transport = httpx.MockTransport(
        lambda req: httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": "ok"})
    )
    c1 = rpc.get_client(timeout_seconds=7.0, secret_getter=lambda _: None, transport=transport)
    c2 = rpc.get_client(timeout_seconds=99.0)
    assert c1 is c2
    assert c1.timeout_seconds == 7.0

    rpc.reset_client()
    c3 = rpc.get_client(timeout_seconds=8.0, secret_getter=lambda _: None, transport=transport)
    assert c3 is not c1
    assert c3.timeout_seconds == 8.0


def test_case_insensitive_host_query_token_scrubbing_and_configured_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mixed_secret = (
        "https://My-Secret-Node.Example.Invalid:8443/v2/rpc"
        "?api-key=TOP_SECRET_KEY_987&team=alpha12&short=ab"
    )
    raw = (
        "DNS lookup failed for my-secret-node.example.invalid and "
        "MY-SECRET-NODE.EXAMPLE.INVALID:8443; rejected token TOP_SECRET_KEY_987 "
        "for team alpha12"
    )
    cleaned = rpc._sanitize_error_text(raw, secret_url=mixed_secret)
    assert "my-secret-node.example.invalid" not in cleaned.lower()
    assert "TOP_SECRET_KEY_987" not in cleaned
    assert "alpha12" not in cleaned

    # scrub_with_configured_secret resolves agent.secret_scope automatically and swallows lookup errors
    fake_agent = types.ModuleType("agent")
    fake_scope = types.ModuleType("agent.secret_scope")
    fake_scope.get_secret = lambda key: mixed_secret if key == "SOLSCOPE_RPC_URL" else None
    fake_agent.secret_scope = fake_scope
    monkeypatch.setitem(sys.modules, "agent", fake_agent)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", fake_scope)

    scrubbed = rpc.scrub_with_configured_secret(raw)
    assert "my-secret-node.example.invalid" not in scrubbed.lower()
    assert "TOP_SECRET_KEY_987" not in scrubbed
    assert "alpha12" not in scrubbed

    def boom(_name: str) -> str:
        raise RuntimeError("unscoped secret")

    fake_scope.get_secret = boom
    fallback_scrub = rpc.scrub_with_configured_secret(f"Failed at {mixed_secret}")
    assert "TOP_SECRET_KEY_987" not in fallback_scrub
    assert "my-secret-node.example.invalid" not in fallback_scrub.lower()


def test_httpx_log_filter_scrubs_non_url_args_and_exc_info(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        httpx_logger = logging.getLogger("httpx")
        try:
            raise RuntimeError(f"trace boom at {SECRET_URL}")
        except RuntimeError:
            httpx_logger.error(
                "Transport detail %s count=%d",
                {"endpoint": SECRET_URL},
                42,
                exc_info=True,
            )
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": 555})

    with caplog.at_level(logging.DEBUG):
        client = rpc.SolanaRpcClient(
            secret_getter=lambda _: SECRET_URL,
            transport=httpx.MockTransport(handler),
        )
        try:
            res, _ = client.call("getSlot")
            assert res == 555
        finally:
            client.close()

    assert "SUPER_SECRET_TOKEN_987" not in caplog.text
    assert "secret-provider.example.invalid" not in caplog.text
    for rec in caplog.records:
        assert rec.exc_info is None
    assert "count=42" in caplog.text


def test_client_disables_trust_env_and_clears_cookies_between_calls() -> None:
    seen_cookie_headers: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_cookie_headers.append(request.headers.get("cookie"))
        return httpx.Response(
            200,
            headers={"Set-Cookie": "rpc_session=leak_me_not; Path=/; HttpOnly"},
            json={"jsonrpc": "2.0", "id": 1, "result": 100},
        )

    client = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client._client.trust_env is False
        client.call("getSlot")
        assert len(client._client.cookies) == 0
        client.call("getSlot")
        assert len(client._client.cookies) == 0
        assert seen_cookie_headers == [None, None]
    finally:
        client.close()


def test_response_body_and_error_message_size_caps() -> None:
    class _ChunkedStream(httpx.SyncByteStream):
        def __iter__(self):
            chunk = b"x" * (512 * 1024)
            for _ in range(5):  # 2.5 MiB > MAX_RESPONSE_BYTES (2 MiB)
                yield chunk

    c1 = rpc.SolanaRpcClient(
        secret_getter=lambda _: None,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, stream=_ChunkedStream())
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as size_exc:
            c1.call("getSlot")
        assert size_exc.value.code == "RESPONSE_TOO_LARGE"
    finally:
        c1.close()

    huge_msg = f"Failed at {SECRET_URL} " + ("Z" * 3000)
    c2 = rpc.SolanaRpcClient(
        secret_getter=lambda _: SECRET_URL,
        transport=httpx.MockTransport(
            lambda req: httpx.Response(
                500,
                json={"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": huge_msg}},
            )
        ),
    )
    try:
        with pytest.raises(rpc.RpcError) as err_exc:
            c2.call("getSlot")
        assert err_exc.value.code == "HTTP_ERROR"
        assert len(err_exc.value.message) <= rpc.MAX_RPC_ERROR_CHARS
        assert "SUPER_SECRET_TOKEN_987" not in err_exc.value.message
        assert "secret-provider.example.invalid" not in err_exc.value.message
    finally:
        c2.close()


def test_secret_scope_errors_fail_closed_with_rpc_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SOLSCOPE_RPC_URL", "https://should-never-fallback-to-env.example")

    class UnscopedSecretError(RuntimeError):
        pass

    fake_agent = types.ModuleType("agent")
    fake_scope = types.ModuleType("agent.secret_scope")

    def raise_unscoped(_name: str) -> str:
        raise UnscopedSecretError(
            "SOLSCOPE_RPC_URL not scoped while reading https://secret.example.invalid/?k=secret123"
        )

    fake_scope.get_secret = raise_unscoped
    fake_agent.secret_scope = fake_scope
    monkeypatch.setitem(sys.modules, "agent", fake_agent)
    monkeypatch.setitem(sys.modules, "agent.secret_scope", fake_scope)

    with pytest.raises(rpc.RpcConfigError) as exc_info:
        rpc.resolve_rpc_endpoint()
    assert exc_info.value.code == "SECRET_SCOPE_ERROR"
    assert exc_info.value.network == "custom"
    assert "secret123" not in str(exc_info.value)
    assert "secret.example.invalid" not in str(exc_info.value)
