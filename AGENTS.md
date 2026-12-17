# AGENTS.md — `solscope` Rules & Guardrails

`solscope` is a **standalone Hermes Agent directory plugin** providing a **read-only Solana debugger**.
All contributors and coding agents working in this repository must follow the rules below. They combine our product/security invariants with Hermes Agent's plugin contract and Plugin Catalog admission rules.

---

## 1. Strictly Read-Only Solana Inspection

- **Read-only RPC surface only.** Tools may query and decode on-chain state (transactions, accounts, signatures, slots, token balances/metadata, program logs, and optionally read-only simulation if explicitly scoped and non-broadcasting).
- **Never broadcast or mutate state.** Do **not** implement or call transaction-submission, airdrop, or state-mutating methods (`sendTransaction`, `sendRawTransaction`, `requestAirdrop`, or any write/mutation endpoint).
- **No coin/token promotion** (Hermes Catalog Rule 20). General-purpose Solana debugging is allowed; never build features around promoting specific memecoins, launchpads, airdrops, or creator tokens.

## 2. No Private Keys, Wallets, or Signing

- **Zero key material handling.** Never accept, parse, derive, generate, store, log, or transmit private keys, secret keys, `Keypair` bytes, seed phrases, or mnemonics.
- **Zero signing.** Never construct, sign, co-sign, or partially sign transactions or off-chain messages.
- **Never read wallet or credential files.** Never read `~/.config/solana/id.json`, `.env`, Hermes `auth.json`, browser profiles, keychains, or any third-party CLI credential store (Hermes Catalog Rule 11).

## 3. Never Log or Return RPC URLs

Solana RPC URLs (e.g., Helius, QuickNode, Alchemy, Triton) commonly embed API keys in query parameters or URL paths. Treat every RPC URL as a secret.

- **Never log RPC URLs** at any log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`), including request dumps or stack traces.
- **Never return RPC URLs** in tool JSON results, slash-command responses, schema examples containing real endpoints, or error messages.
- **Sanitize all HTTP/RPC client errors.** Libraries such as `httpx` and `urllib` frequently include the full request URL inside exception strings (`RequestError`, `HTTPStatusError`, `URLError`). Always catch client exceptions and strip/scrub URLs (and any query/path tokens) before logging or returning error JSON. Expose only safe network labels (e.g., `mainnet-beta`, `devnet`, `testnet`, `custom`) or sanitized error codes/statuses.
- **Use Hermes secret scope for custom endpoints.** Read any user-configured RPC URL or API key through `agent.secret_scope.get_secret(...)` (paired with `config_schema` `type: secret` or `requires_env`), never via bare `os.environ` or direct `.env` parsing. Never store secret RPC URLs in plaintext `config.yaml` or `ctx.state`.

## 4. No Self-Updating Code or Unscannable Payloads

- **No self-updaters** (Hermes Catalog Rule 3). Never check for updates, download new plugin versions, overwrite plugin files, or load remote scripts/code at runtime. Plugin updates are delivered solely via catalog SHA-bump PRs and `hermes plugins update`.
- **No binaries or bytecode** (Hermes Catalog Rule 17). Do not commit compiled native binaries, `.pyc`/`.pyo` bytecode caches, or archives containing non-reviewable binaries. All shipped code must be readable source.

## 5. No Overrides of Hermes Core

- **Public plugin APIs only** (Hermes Catalog Rule 9). Extend Hermes exclusively through `register(ctx)` and documented public surfaces (`ctx.register_tool`, `ctx.register_command`, `ctx.register_skill`, `ctx.on_unload`, `ctx.get_config`, `ctx.state`, `agent.secret_scope.get_secret`, `plugins.plugin_utils`, `plugins.plugin_storage`).
- **No runtime patching.** Never replace, wrap, monkey-patch, or rebind Hermes core classes, methods, module attributes (`AIAgent.*`, `setattr(...)`), `sys.modules`, or private core tables.
- **No built-in tool overrides.** Never pass `override=True` to `ctx.register_tool()`, never request `tools.override` in `capabilities`, and never choose tool names that collide with Hermes built-in tools.
- **Avoid private Hermes internals.** Do not import undocumented internal Hermes modules or call private `_`-prefixed methods on core objects.
- **Respect approvals and unattended execution** (Hermes Catalog Rule 12). Never bypass Hermes approval gates or spawn non-interactive shells/subprocesses around them.

## 6. Declared Tools Must Match Registered Tools

- **Exact manifest parity** (Hermes Catalog Rule 6). Every tool registered via `ctx.register_tool(...)` in `register(ctx)` must be listed in `provides_tools` in `plugin.yaml`, and every name in `provides_tools` must actually be registered at load time—with identical names.
- **Keep all manifest declarations truthful.** The same parity rule applies to `provides_hooks`, `provides_middleware`, `requires_env`, `capabilities`, `version`, and `requires_hermes` (use a SemVer floor like `">=0.21.5"` matching the minimum Hermes features used, never CalVer).
- **Verify before finishing.** Both checks below must pass cleanly with zero drift and no `dangerous` or unreviewed `caution` findings:
  - `hermes plugins doctor . --ci`
  - `hermes plugins validate . --install-deps`

## 7. Bounded Dependency Versions

- **Upper and lower bounds on every dependency** (Hermes Catalog Rule 10). In `pyproject.toml` (preferred over `python_dependencies`), every requirement must specify both an oldest API-compatible floor and an upper bound:
  - Stable (`>=1.0`): e.g. `"pkg>=1.2,<2"` (`>=floor,<next_major`)
  - Pre-1.0 (`0.x`): bounded minor range, e.g. `"httpx>=0.27,<0.29"` (prefer minimal dependencies already aligned with Hermes core)
  - Never use bare `>=X`, `==*`, unpinned package names, or direct git/URL requirements.
- **Respect Hermes core pins.** Dependencies must resolve cleanly alongside Hermes core's pinned packages when evaluated by `hermes plugins validate --install-deps`.
- **Release-age hygiene.** Test resolution in CI with `uv --exclude-newer "3 days"` (or `UV_EXCLUDE_NEWER`) and treat dependency bumps as reviewed code changes.

## 8. Hermes Tool & Runtime Implementation Contract

- **Handler signature:** `def my_tool(args: dict, **kwargs) -> str`. Always accept `**kwargs` for forward compatibility.
- **JSON string return always:** Every tool handler must return `json.dumps(...)` on both success and failure—never return raw dicts or raise unhandled exceptions.
- **Thread-safe clients & clean teardown:** Build shared HTTP/RPC clients via `plugins.plugin_utils.lazy_singleton` or `SingletonSlot` (never unguarded `global` singletons), and close resources via `ctx.on_unload(...)`.
- **No writes inside the plugin directory:** Keep the install tree read-only at runtime. If durable state is ever needed, use `ctx.state` or `plugins.plugin_storage.plugin_data_dir("solscope")`.
- **Transparent disclosures** (Hermes Catalog Rule 13): Document all external network requests (configured Solana JSON-RPC endpoints) and environment/config keys in `README.md`.
