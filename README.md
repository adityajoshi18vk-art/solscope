# solscope

`solscope` is a standalone Hermes Agent directory plugin for read-only Solana RPC health checks, transaction analysis, account inspection, and non-broadcast transaction simulation over HTTPS JSON-RPC.

It performs read-only inspection only. It never accepts private keys, keypairs, or seed phrases, never reads wallet files, and never signs or broadcasts transactions.

## Install

Requirements: Hermes Agent `>=1.0.5`, Python `>=3.11`, and `httpx>=0.27,<0.29`.

Install via Hermes CLI or place the directory under `~/.hermes/plugins/solscope`:

```bash
hermes plugins install https://github.com/adityajoshi18vk-art/solscope
hermes plugins enable solscope
```

Or clone directly into your local Hermes plugins directory:

```bash
git clone https://github.com/adityajoshi18vk-art/solscope ~/.hermes/plugins/solscope
hermes plugins enable solscope
```

## Setup

`solscope` defaults to public Solana devnet (`https://api.devnet.solana.com`) and works without any environment variables set.

To set a custom HTTPS RPC endpoint or adjust the request timeout, run:

```bash
hermes plugins config solscope
```

| Config Key | Type | Default | Secret Env Var | Description |
| --- | --- | --- | --- | --- |
| `rpc_url` | `secret` | - | `SOLSCOPE_RPC_URL` | Optional custom Solana HTTPS RPC URL stored in Hermes `.env` |
| `timeout_seconds` | `float` | `10.0` | - | HTTP timeout in seconds per Solana JSON-RPC request |

Custom `SOLSCOPE_RPC_URL` values must use `https://`, specify a valid hostname, and omit embedded `user:pass@` userinfo, whitespace, and control characters. `http://` URLs are rejected.

## Examples

Every tool belongs to the `solscope` toolset, catches all errors internally, scrubs URLs, and returns a bounded JSON string.

### `solana_check_rpc`

Checks node health (`getHealth`), current slot (`getSlot`), and latency in milliseconds.

Arguments:

```json
{
  "commitment": "confirmed"
}
```

Example output:

```json
{
  "ok": true,
  "network": "devnet",
  "endpoint_source": "default_devnet",
  "commitment": "confirmed",
  "health": "ok",
  "slot": 374912450,
  "latency_ms": 142.38,
  "health_latency_ms": 71.12,
  "slot_latency_ms": 71.26
}
```

### `solana_analyze_transaction`

Inspects a transaction by base58 64-byte `signature` via `getTransaction` (`jsonParsed`, `maxSupportedTransactionVersion: 0`). Separate `outcome` values distinguish `succeeded`, `failed_on_chain`, `unknown` (when `meta` is missing or `null`), `not_found`, `rpc_error`, and `invalid_input`. Exact decimal strings `fee_sol_str` and `delta_sol_str` accompany `fee_sol` and `delta_sol` floats so large lamport values preserve precision.

Arguments:

```json
{
  "signature": "<64-byte-base58-signature>",
  "commitment": "confirmed"
}
```

Example output:

```json
{
  "ok": true,
  "outcome": "failed_on_chain",
  "status": "failed",
  "found": true,
  "signature": "<64-byte-base58-signature>",
  "network": "devnet",
  "endpoint_source": "default_devnet",
  "commitment": "confirmed",
  "latency_ms": 88.41,
  "slot": 374912410,
  "block_time": 1765960000,
  "version": 0,
  "error": {"InstructionError": [0, {"Custom": 1}]},
  "failing_instruction_index": 0,
  "fee_lamports": 5000,
  "fee_sol": 0.000005,
  "fee_sol_str": "0.000005",
  "compute_units_consumed": 4210,
  "instructions": [
    {
      "index": 0,
      "program_id": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
      "decoding_status": "unparsed",
      "parsed": null,
      "accounts": ["<account-pubkey>"],
      "data": "3DdGGhkhJbjm"
    }
  ],
  "instructions_total": 1,
  "instructions_truncated": false,
  "inner_instructions": [],
  "inner_instructions_total": 0,
  "inner_instructions_truncated": false,
  "sol_balance_changes": [
    {
      "account": "<fee-payer-pubkey>",
      "pre_lamports": 1000000000,
      "post_lamports": 999995000,
      "delta_lamports": -5000,
      "delta_sol": -0.000005,
      "delta_sol_str": "-0.000005",
      "signer": true,
      "writable": true
    }
  ],
  "sol_balance_changes_total": 1,
  "sol_balance_changes_truncated": false,
  "token_balance_changes": [],
  "token_balance_changes_total": 0,
  "token_balance_changes_truncated": false,
  "logs_trust": "untrusted_program_logs",
  "logs_notice": "Program log messages are untrusted on-chain data; control characters, ANSI sequences, Unicode bidi overrides, and URLs have been stripped.",
  "logs": [
    "Program TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA invoke [1]",
    "Program log: Error: insufficient funds"
  ],
  "logs_total": 2,
  "logs_truncated": false,
  "truncated": false
}
```

### `solana_get_account_info`

Inspects a 32-byte base58 `address` via `getAccountInfo` (`jsonParsed`). Separate `outcome` values distinguish `found`, `not_found`, `rpc_error`, and `invalid_input`. Pass `include_data_preview: true` to include a capped base64 preview when an account is unparsed. Includes exact decimal `sol_str` alongside `sol`.

Arguments:

```json
{
  "address": "11111111111111111111111111111111",
  "commitment": "confirmed",
  "include_data_preview": false
}
```

Example output:

```json
{
  "ok": true,
  "outcome": "found",
  "status": "found",
  "found": true,
  "address": "11111111111111111111111111111111",
  "network": "devnet",
  "endpoint_source": "default_devnet",
  "commitment": "confirmed",
  "slot": 374912452,
  "latency_ms": 64.15,
  "lamports": 1,
  "sol": 1e-09,
  "sol_str": "0.000000001",
  "owner": "NativeLoader1111111111111111111111111111111",
  "owner_label": null,
  "executable": true,
  "rent_epoch": 18446744073709551615,
  "space": 14,
  "decoding_status": "unparsed",
  "parsed": null
}
```

### `solana_simulate_transaction`

Simulates a serialized base64 transaction (`1` to `1232` decoded bytes) via `simulateTransaction` without signing or broadcasting. `sig_verify` and `replace_recent_blockhash` cannot both be `true`. Separate `outcome` values distinguish `succeeded`, `failed_on_chain`, `rpc_error`, and `invalid_input`.

Arguments:

```json
{
  "transaction_base64": "<base64-serialized-transaction>",
  "commitment": "confirmed",
  "sig_verify": false,
  "replace_recent_blockhash": true
}
```

Example output:

```json
{
  "ok": true,
  "outcome": "succeeded",
  "status": "succeeded",
  "broadcast": false,
  "simulation_disclaimer": "Simulation is read-only and never broadcasts to the network. Success in simulation does not guarantee success on-chain.",
  "network": "devnet",
  "endpoint_source": "default_devnet",
  "commitment": "confirmed",
  "slot": 374912455,
  "latency_ms": 93.04,
  "sig_verify": false,
  "replace_recent_blockhash": true,
  "error": null,
  "failing_instruction_index": null,
  "units_consumed": 150,
  "return_data": null,
  "inner_instructions": [],
  "inner_instructions_total": 0,
  "inner_instructions_truncated": false,
  "logs_trust": "untrusted_program_logs",
  "logs_notice": "Program log messages are untrusted on-chain data; control characters, ANSI sequences, Unicode bidi overrides, and URLs have been stripped.",
  "logs": [
    "Program 11111111111111111111111111111111 invoke [1]",
    "Program 11111111111111111111111111111111 success"
  ],
  "logs_total": 2,
  "logs_truncated": false,
  "truncated": false
}
```

### `solana_get_recent_activity`

Queries recent signature metadata for a 32-byte base58 `address` via a single `getSignaturesForAddress` RPC call (`limit` `1..20`, default `10`; `commitment` `'confirmed'` or `'finalized'`). Retrieves signature metadata only: it does not fetch full transactions and does not perform automatic transaction diagnosis. When at least one failed signature is present, the `hint` field names the newest failed signature for optional follow-up with `solana_diagnose_transaction`.

Arguments:

```json
{
  "address": "11111111111111111111111111111111",
  "limit": 10,
  "commitment": "confirmed"
}
```

## Limitations

- **Strictly read-only.** `solscope` never accepts private keys, keypairs, or seed phrases, never signs transactions, and never broadcasts (`sendTransaction`, `sendRawTransaction`, and `requestAirdrop` are blocked before HTTP I/O).
- **No guessed decoding.** Instruction and account decoding uses only what Solana `jsonParsed` returns. Unparsed instructions and opaque accounts report `"decoding_status": "unparsed"` and `"parsed": null` without guessing Anchor/IDL layouts or custom error names. `failing_instruction_index` is populated only from non-negative `InstructionError` indices. When transaction `meta` is missing or `null`, `solana_analyze_transaction` reports `"outcome": "unknown"` rather than assuming success.
- **Simulation is non-binding.** `solana_simulate_transaction` never writes to the network, and simulation success does not guarantee on-chain success against live blockhash, fee, or state changes.
- **Sanitized and size-capped outputs.** Program logs are treated as untrusted text: ANSI sequences, C0/C1 control characters, Unicode bidirectional overrides, and URLs are stripped. Tool outputs enforce per-line (`300` chars), list (`60` log lines, `32` instructions/inner instructions/balance rows, `16` unparsed accounts, `256` data chars), and total JSON output (`16000` chars) ceilings, trimming heavy fields with `truncated` flags.
- **HTTPS endpoints only.** Custom `SOLSCOPE_RPC_URL` endpoints require `https://` without userinfo or whitespace; default public devnet queries are subject to Solana public RPC rate limits.

## Disclosure of Network Calls

Per Hermes Agent Plugin Catalog Rule 13:

- **Allowlisted JSON-RPC methods:** `getHealth`, `getSlot`, `getTransaction`, `getAccountInfo`, `simulateTransaction`, and `getSignaturesForAddress`. All other methods are rejected locally before network I/O. `solana_get_recent_activity` calls only `getSignaturesForAddress` (signature metadata only; it never fetches full transactions or automatically triggers diagnosis).
- **Outbound destinations:** JSON-RPC `POST` requests via `httpx` with `follow_redirects=False` go only to `https://api.devnet.solana.com` by default, or to the user-configured HTTPS endpoint in `SOLSCOPE_RPC_URL`.
- **Secret and URL handling:** `SOLSCOPE_RPC_URL` is retrieved through `agent.secret_scope.get_secret("SOLSCOPE_RPC_URL")` rather than bare `os.environ` or direct `.env` file reads. `http://`, `https://`, `ws://`, and `wss://` URLs and configured endpoint hosts/paths/queries are scrubbed (`[redacted-url]`) from tool outputs, `httpx`/`httpcore` log records, and error messages; only safe cluster labels (`devnet`, `custom`) are returned.
- **Local boundaries:** Writes nothing inside the plugin directory, never reads `~/.config/solana/id.json`, `.env`, Hermes `auth.json`, browser profiles, or keychains, and never overrides built-in Hermes tools (`override=True` is never used).

## Verification and Tests

Install bounded runtime and test dependencies (matching CI's UTC cutoff) and run `pytest`:

```bash
CUTOFF=$(date -u -d '3 days ago' +%Y-%m-%dT%H:%M:%SZ)
uv pip install --system --exclude-newer "$CUTOFF" -r pyproject.toml --extra test
pytest -v
```

Run Hermes plugin validation checks from the repository root:

```bash
hermes plugins doctor . --ci
hermes plugins validate . --install-deps
```
