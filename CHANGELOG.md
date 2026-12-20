# Changelog

All notable changes to `solscope` are documented in this file.

## [0.2.0]

`solscope` remains strictly read-only: it never accepts private keys or seed phrases, never reads wallet files, and never signs or broadcasts transactions.

### Added
- **Evidence-backed transaction diagnosis (`solana_diagnose_transaction`):** Combines `getTransaction` metadata, top-level vs. inner/CPI invocation tracing, sanitized log evidence, and a verified static error registry (`errors.py`) covering Solana System Program (`0..8`), SPL Token (`0..19`, not reused for Token-2022), Associated Token Account (`0`), and explicit `AnchorError` framework logs (`100..5000`), leaving unknown programs and unmapped custom codes undecoded.
- **Compute-budget and priority-fee analysis (`solana_analyze_compute`):** Decodes `ComputeBudget111111111111111111111111111111` instructions (`RequestHeapFrame`, `SetComputeUnitLimit`, `SetComputeUnitPrice`, `SetLoadedAccountsDataSizeLimit`, plus flagging deprecated discriminator `0`), applies runtime `1,400,000` CU limit clamping while retaining raw requested limits, reports duplicate instructions as ambiguous, computes integer priority fees (`ceil(effective_limit * price / 1_000_000)`), headroom, and a 90% near-limit heuristic, and cross-checks `meta.fee` against base signature and priority fees with precompile and rate-change caveats.
- **Recent activity and failure discovery (`solana_get_recent_activity`):** Queries `getSignaturesForAddress` (signature metadata only, `limit` `1..20` defaulting to `10`, `"confirmed"`/`"finalized"` commitments) and returns newest-first entries, sanitized untrusted memos, pre-truncation status counts (`total == failed + succeeded + unknown`), and a `hint` pointing to the newest failed signature without fetching full transactions or auto-running diagnosis.

### Improved
- **Tool outputs and error handling:** Standardized diagnosis confidence levels (`"high"` only for decoded findings with explicit log evidence; `"low"` with `failure_confirmed` distinction for undecoded or inconclusive cases), preserved compute/fee visibility on failed transactions, and added memo-first, error-second output ceiling truncation in recent activity responses.
- **Security and network disclosure documentation:** Updated `README.md` with complete documentation of all seven tools, all six allowlisted JSON-RPC methods (`getHealth`, `getSlot`, `getTransaction`, `getAccountInfo`, `simulateTransaction`, `getSignaturesForAddress`), and explicit confirmation that no new network destinations or credentials were added.
