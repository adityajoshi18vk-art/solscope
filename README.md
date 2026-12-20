# solscope

`solscope` is a standalone Hermes Agent directory plugin (`0.2.0`) providing a read-only Solana debugger over HTTPS JSON-RPC: RPC health checks, transaction failure analysis, evidence-backed failure diagnosis, compute-budget and priority-fee analysis, public account inspection, non-broadcast transaction simulation, and recent activity discovery.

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

## Available Tools

Every tool belongs to the `solscope` toolset, catches all errors internally, scrubs RPC URLs and configured credentials, and returns a bounded JSON string (`MAX_OUTPUT_CHARS = 16000`).

### 1. `solana_check_rpc`

- **Purpose:** Check RPC node health, current slot, cluster label, and request latency in milliseconds.
- **RPC requests:** Makes two read-only calls (`getHealth`, then `getSlot`).
- **Arguments:**
  - `commitment` *(optional string)*: `"processed"`, `"confirmed"`, or `"finalized"`. Omit to use node default (`"finalized"` reported when omitted).
- **Important output fields:** `ok`, `network` (`"devnet"` or `"custom"`), `endpoint_source`, `commitment`, `health` (`"ok"` or `"unhealthy"`), `slot`, `latency_ms`, `health_latency_ms`, `slot_latency_ms`, plus `health_detail`, `health_rpc_code`, `slot_error` when degraded.
- **Error handling:** Returns `ok: false` JSON on invalid arguments/commitment, unhealthy node errors (such as `-32005`), HTTP/timeout failures, or invalid endpoint config.
- **Limitations:** Reports node health and slot only; public devnet is subject to upstream RPC rate limits.

Example arguments:

```json
{
  "commitment": "confirmed"
}
```

### 2. `solana_analyze_transaction`

- **Purpose:** Fetch and inspect a single transaction's execution outcome, instructions, inner instructions, logs, compute units, fee, and SOL/token balance changes.
- **RPC requests:** Makes one `getTransaction` call (`encoding: "jsonParsed"`, `maxSupportedTransactionVersion: 0`).
- **Arguments:**
  - `signature` *(required string)*: Base58-encoded 64-byte transaction signature.
  - `commitment` *(optional string)*: `"confirmed"` or `"finalized"`. Defaults to `"confirmed"`.
- **Important output fields:** `ok`, `outcome` (`"succeeded"`, `"failed_on_chain"`, `"unknown"`, `"not_found"`, `"rpc_error"`, `"invalid_input"`), `status`, `found`, `signature`, `slot`, `block_time`, `version`, `error`, `failing_instruction_index` (0-based top-level index from `InstructionError`, or `null`), `fee_lamports`, `fee_sol`, `fee_sol_str`, `compute_units_consumed`, `instructions`, `inner_instructions`, `sol_balance_changes` (including `delta_sol_str`), `token_balance_changes`, `logs_trust`, `logs_notice`, `logs`, `truncated`.
- **Error handling:** Separates on-chain failures, missing metadata (`outcome: "unknown"`), missing transactions (`outcome: "not_found"`), RPC transport/protocol errors (`outcome: "rpc_error"`), and invalid signatures/keypair arrays (`outcome: "invalid_input"`).
- **Limitations:** Does not guess binary instruction layouts or custom error names (`decoding_status: "unparsed"`). Truncates logs/lists/output to configured ceilings (`60` log lines preserving head and failure-relevant tail, `32` instructions/balance rows, `16000` chars max).

Example arguments:

```json
{
  "signature": "<64-byte-base58-signature>",
  "commitment": "confirmed"
}
```

### 3. `solana_diagnose_transaction`

- **Purpose:** Produce an evidence-backed diagnosis of a transaction failure by correlating `meta.err`, instruction metadata, invocation/CPI logs, and a verified static error registry.
- **RPC requests:** Reuses the single `getTransaction` fetch path (`encoding: "jsonParsed"`, `maxSupportedTransactionVersion: 0`) — makes one RPC call per invocation.
- **Arguments:**
  - `signature` *(required string)*: Base58-encoded 64-byte transaction signature.
  - `commitment` *(optional string)*: `"confirmed"` or `"finalized"`. Defaults to `"confirmed"`.
- **Important output fields:**
  - `ok`, `outcome`, `status`, `diagnosis_status` (`"succeeded"`, `"recognized_error"`, `"unknown_error"`, `"inconclusive"`, `"not_found"`, `"rpc_error"`, `"invalid_input"`), `insufficient_evidence`, `failure_confirmed` (`true` when the on-chain failure is explicitly confirmed by program logs, `false` otherwise).
  - `diagnosis`: Human-readable diagnosis summary grounded in observed transaction evidence.
  - `decoded`: `true` when matched to a verified entry in the static error registry; `false` when the error is unknown, unmapped, or lacks sufficient evidence; `null` when no error occurred (`succeeded`, `not_found`, `invalid_input`, `rpc_error`).
  - `error` and `error_code`: Sanitized raw transaction error from `meta.err` and formatted error code string (e.g., `"Custom: 21"`). When `decoded` is `true`, `error_name`, `error_number`, `registry_group`, and `source_url` are also populated.
  - `instruction_index`: 0-based **top-level** instruction index matching `InstructionError[0]` and `transaction.message.instructions`, or `null` when unavailable/unverified.
  - `inner_instruction`: Separate `{"parent_instruction_index": int, "inner_index": int}` object when a failure occurred in a CPI/inner instruction established by logs and `meta.innerInstructions`, or `null`. Documented in `instruction_indexing_convention`.
  - `program_id` and `program_label`: Failing program ID (for CPIs, the innermost failing program rather than the outer wrapper) when established, plus any known program label.
  - `evidence_log_line`: Exact sanitized log line supporting the finding (`Program <pid> failed: ...` or `Program log: AnchorError ...`), or `null` when missing/truncated.
  - `confidence`:
    - `"high"`: Reserved exclusively for `decoded: true` findings backed by an explicit log line (`evidence_log_line` present and `failure_confirmed: true`).
    - `"medium"`: Fallback if `decoded: true` without an explicit `evidence_log_line` (currently missing/truncated failure logs classify as `"inconclusive"` first).
    - `"low"`: Used whenever `decoded` is `false` — both for undecoded custom/unknown program errors with explicit failure log evidence (`failure_confirmed: true`) and for `"inconclusive"` diagnoses caused by missing `meta`, missing/validator-truncated logs, out-of-range error indices, or log/instruction mismatches (`failure_confirmed: false`).
    - `null`: Non-error states (`succeeded`, `not_found`, `invalid_input`, `rpc_error`).
  - `findings`: Structured array containing each finding's `finding`, `instruction_index`, `inner_instruction`, `program_id`, `error_code`, `decoded`, `failure_confirmed`, `evidence_log_line`, `confidence` (plus registry fields when decoded).
- **Verified static registry & anti-guessing guarantees:**
  - Known verified error codes are decoded **strictly gated by program identity** for System Program (`11111111111111111111111111111111`, codes `0..8`), SPL Token (`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA`, codes `0..19` — never reused for Token-2022), and Associated Token Account (`ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL`, code `0`), and for Anchor framework errors (`100..5000`) **only** when logs contain an explicit `AnchorError ... Error Code: <Name>. Error Number: <Num>.` line matching both name and code.
  - Unknown programs (e.g., Token-2022 or custom programs) and unmapped codes (including bare `Custom: N` in Anchor's numeric range or user Anchor errors `>= 6000`) stay raw and undecoded (`decoded: false`); the tool never invents explanations.
- **Error handling & limitations:** RPC/network errors never masquerade as on-chain transaction failures (`outcome: "rpc_error"`). Validator-truncated logs (`"Log truncated"`), missing `logMessages`, or missing `meta` yield `"diagnosis_status": "inconclusive"` with `insufficient_evidence: true`.

Example arguments:

```json
{
  "signature": "<64-byte-base58-signature>",
  "commitment": "confirmed"
}
```

### 4. `solana_analyze_compute`

- **Purpose:** Inspect `ComputeBudget111111111111111111111111111111` instructions, requested vs. effective compute unit limit, CU consumption, headroom, integer priority fee, and fee cross-check.
- **RPC requests:** Reuses the single `getTransaction` fetch path (`encoding: "jsonParsed"`, `maxSupportedTransactionVersion: 0`) — makes one RPC call per invocation.
- **Arguments:**
  - `signature` *(required string)*: Base58-encoded 64-byte transaction signature.
  - `commitment` *(optional string)*: `"confirmed"` or `"finalized"`. Defaults to `"confirmed"`.
- **Important output fields:** `ok`, `outcome` (`"succeeded"`, `"failed_on_chain"`, `"unknown"`, `"not_found"`, `"rpc_error"`, `"invalid_input"`), `error`, `compute_budget_instructions` (`RequestHeapFrame`, `SetComputeUnitLimit`, `SetComputeUnitPrice`, `SetLoadedAccountsDataSizeLimit`; discriminator `0` `RequestUnits` flagged `deprecated: true, decoded: false`; wrong-length/unknown discriminators reported `decoded: false`), `requested_compute_unit_limit` (`null` + `"not set explicitly"` when absent; never invents a default), `effective_compute_unit_limit` (`min(requested, 1_400_000)` per Agave `MAX_COMPUTE_UNIT_LIMIT`), `compute_unit_limit_clamped`, `compute_unit_limit_clamp_note`, `requested_compute_unit_price_micro_lamports`, `requested_heap_frame_bytes`, `loaded_accounts_data_size_limit_bytes`, `compute_units_consumed`, `headroom_units`, `headroom_percent`, `near_limit` (90% integer heuristic + `near_limit_heuristic`), `priority_fee_lamports` (exact integer `ceil(effective_limit * price / 1_000_000)` when both limit and price are explicitly set), `fee_lamports`, `transaction_signature_count`, `duplicates` (flags duplicate `SetComputeUnitLimit` or `SetComputeUnitPrice` as ambiguous without guessing), `fee_cross_check` (`"consistent"`, `"mismatch (unexplained)"`, or `"cannot_verify"`), `compute_limit_exceeded` (`true` only on explicit `exceeded CUs meter` / `ComputationalBudgetExceeded` evidence), `log_compute_observations` (`consumed X of Y` remaining budget logs, never substituted for requested limit).
- **Error handling & limitations:** Preserves compute and fee metrics even when `outcome` is `"failed_on_chain"`. Fee cross-check treats absent `SetComputeUnitPrice` as runtime default `0` micro-lamports, returns `"cannot_verify"` when ed25519/secp256k1/secp256r1 precompile instructions or missing/ambiguous inputs exist, and notes precompile signature fees and per-signature rate changes on `"mismatch (unexplained)"`.

Example arguments:

```json
{
  "signature": "<64-byte-base58-signature>",
  "commitment": "confirmed"
}
```

### 5. `solana_get_account_info`

- **Purpose:** Inspect an on-chain Solana account's existence, lamport/SOL balance, owner program, executable status, rent epoch, byte size, and `jsonParsed` state.
- **RPC requests:** Makes one `getAccountInfo` call (`encoding: "jsonParsed"`).
- **Arguments:**
  - `address` *(required string)*: Base58-encoded 32-byte public key.
  - `commitment` *(optional string)*: `"processed"`, `"confirmed"`, or `"finalized"`. Defaults to `"confirmed"`.
  - `include_data_preview` *(optional boolean)*: Defaults to `false`. When `true` and account data is opaque binary, includes a capped base64 preview (`256` chars).
- **Important output fields:** `ok`, `outcome` (`"found"`, `"not_found"`, `"rpc_error"`, `"invalid_input"`), `status`, `found`, `address`, `network`, `commitment`, `slot`, `latency_ms`, `lamports`, `sol`, `sol_str`, `owner`, `owner_label`, `executable`, `rent_epoch`, `space`, `decoding_status`, `parsed`, `data_preview_base64`.
- **Error handling & limitations:** Rejects keypair arrays, 64-byte secret keys, and seed phrases cleanly without echoing input. Never guesses opaque binary account layouts (`decoding_status: "unparsed"`).

Example arguments:

```json
{
  "address": "11111111111111111111111111111111",
  "commitment": "confirmed",
  "include_data_preview": false
}
```

### 6. `solana_simulate_transaction`

- **Purpose:** Simulate a serialized transaction in read-only mode to inspect execution errors, consumed compute units, return data, inner instructions, and logs without signing or broadcasting.
- **RPC requests:** Makes one `simulateTransaction` call (`encoding: "base64"`, `sigVerify`, `replaceRecentBlockhash`). Never broadcasts (`broadcast: false`).
- **Arguments:**
  - `transaction_base64` *(required string)*: Base64-encoded serialized transaction (`1..1232` decoded bytes).
  - `commitment` *(optional string)*: `"processed"`, `"confirmed"`, or `"finalized"`. Defaults to `"confirmed"`.
  - `sig_verify` *(optional boolean)*: Defaults to `false`. Cannot both be `true` with `replace_recent_blockhash`.
  - `replace_recent_blockhash` *(optional boolean)*: Defaults to `true`.
- **Important output fields:** `ok`, `outcome` (`"succeeded"`, `"failed_on_chain"`, `"rpc_error"`, `"invalid_input"`), `status`, `broadcast` (`false`), `simulation_disclaimer`, `network`, `commitment`, `slot`, `latency_ms`, `error`, `failing_instruction_index`, `units_consumed`, `return_data`, `inner_instructions`, `logs_trust`, `logs_notice`, `logs`, `truncated`.
- **Error handling & limitations:** Simulation success does not guarantee on-chain success against live blockhash, fee, or state changes. Rejects empty/oversized payloads, conflicting flags, and raw key material before network I/O.

Example arguments:

```json
{
  "transaction_base64": "<base64-serialized-transaction>",
  "commitment": "confirmed",
  "sig_verify": false,
  "replace_recent_blockhash": true
}
```

### 7. `solana_get_recent_activity`

- **Purpose:** Retrieve recent transaction signature metadata for a public address in newest-first order and surface the newest failed signature for optional follow-up.
- **RPC requests:** Makes one `getSignaturesForAddress` call (`[address, {"limit": limit, "commitment": commitment}]`). Retrieves signature metadata only — never calls `getTransaction`, never fetches full transactions, and never invokes `solana_diagnose_transaction`.
- **Arguments:**
  - `address` *(required string)*: Base58-encoded 32-byte public key.
  - `limit` *(optional integer)*: Strict integer from `1` to `20` (defaults to `10`). Booleans, floats, strings, and explicit `null` are rejected before any RPC call.
  - `commitment` *(optional string)*: `"confirmed"` or `"finalized"` (`"processed"` is rejected before any RPC call). Defaults to `"confirmed"`.
- **Important output fields:** `ok`, `outcome` (`"ok"`, `"empty"`, `"rpc_error"`, `"invalid_input"`), `empty`, `address`, `network`, `commitment`, `limit`, `latency_ms`, `total`, `failed`, `succeeded`, `unknown` (`total == failed + succeeded + unknown`, computed before truncation), `hint` (names the most recent failed signature for optional `solana_diagnose_transaction` inspection, or `null`), `notice` (`"No signatures are visible for this address to the configured RPC."` on empty results), `completeness_notice`, `entries` (`signature`, `slot`, `block_time`, `status`, `error`, `memo`, `confirmation_status`; non-dict entries preserved with `malformed: true` and `status: "unknown"`), `memo_trust` (`"untrusted_memo_text"`) and `memo_notice` (when any memo is present), `truncated`, `memos_truncated`, `errors_truncated`.
- **Error handling & limitations:** Never converts RPC failures or malformed responses into empty results. Untrusted memos strip control chars, ANSI escapes, Unicode bidi overrides, and URLs (capped at `256` chars); output ceiling trimming shortens/drops memos first, then error details, keeping `signature`, `slot`, `block_time`, `status`, and `confirmation_status` intact. Results are node-retained history only and not complete account history.

Example arguments:

```json
{
  "address": "11111111111111111111111111111111",
  "limit": 10,
  "commitment": "confirmed"
}
```

## General Limitations

- **Strictly read-only.** `solscope` never accepts private keys, keypairs, or seed phrases, never signs transactions, and never broadcasts (`sendTransaction`, `sendRawTransaction`, and `requestAirdrop` are blocked locally before HTTP I/O).
- **No guessed decoding.** Arbitrary binary instruction/account layouts and unmapped custom program errors stay raw/undecoded.
- **Sanitized and size-capped outputs.** Untrusted program logs and memo strings strip ANSI sequences, C0/C1 control characters, Unicode bidirectional overrides, and URLs. Serialized JSON responses are capped at `16000` characters (`MAX_OUTPUT_CHARS`).
- **HTTPS endpoints only.** Custom `SOLSCOPE_RPC_URL` values require `https://` without embedded credentials (`user:pass@`), whitespace, or control characters.

## Disclosure of Network Calls (Rule 13)

- **Allowlisted JSON-RPC methods (`rpc.READ_ONLY_RPC_METHODS`):**
  1. `getHealth`
  2. `getSlot`
  3. `getTransaction`
  4. `getAccountInfo`
  5. `simulateTransaction`
  6. `getSignaturesForAddress`
  All other JSON-RPC methods (including `sendTransaction`, `sendRawTransaction`, and `requestAirdrop`) are rejected locally before network I/O.
- **Outbound destinations:** JSON-RPC `POST` requests via `httpx` with `follow_redirects=False` and `trust_env=False` go only to the user's configured HTTPS endpoint in `SOLSCOPE_RPC_URL`, or to public Solana devnet (`https://api.devnet.solana.com`) by default when `SOLSCOPE_RPC_URL` is unset.
- **Per-tool network behavior:**
  - Transaction analysis, diagnosis, and compute analysis each make a single `getTransaction` call (`jsonParsed`, `maxSupportedTransactionVersion: 0`).
  - Simulation calls `simulateTransaction` in read-only mode (`broadcast: false`) without signing or submitting transactions to validators/mempool for execution.
  - Recent activity calls only `getSignaturesForAddress` for signature metadata and performs no full transaction retrieval (`getTransaction`) and no automatic diagnosis.
- **No new network destinations or credentials in `0.2.0`:** All network calls go exclusively to the same configured Solana JSON-RPC endpoint (or default devnet), and `SOLSCOPE_RPC_URL` remains the sole secret config/environment key (`agent.secret_scope.get_secret("SOLSCOPE_RPC_URL")`). `http://`, `https://`, `ws://`, and `wss://` URLs and configured endpoint hosts/paths/queries are scrubbed (`[redacted-url]`) from tool outputs, `httpx`/`httpcore` logs, and errors.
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
