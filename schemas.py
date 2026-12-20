"""Hermes tool schema definitions for the read-only solscope plugin."""

from __future__ import annotations

from typing import Any

SOLANA_CHECK_RPC: dict[str, Any] = {
    "name": "solana_check_rpc",
    "description": (
        "Run a read-only Solana JSON-RPC check using getHealth and getSlot to report "
        "node health, current slot, cluster label, and request latency in milliseconds. "
        "Uses the configured SOLSCOPE_RPC_URL secret when set, otherwise defaults to "
        "public Solana devnet. Strictly read-only: never handles keys, signs, mutates "
        "state, or returns RPC URLs."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "commitment": {
                "type": "string",
                "enum": ["processed", "confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level passed to getSlot "
                    "('processed', 'confirmed', or 'finalized'). Omit to use the node default."
                ),
            },
        },
        "required": [],
    },
}

SOLANA_ANALYZE_TRANSACTION: dict[str, Any] = {
    "name": "solana_analyze_transaction",
    "description": (
        "Fetch and analyze a Solana transaction in read-only mode via getTransaction "
        "(encoding jsonParsed, maxSupportedTransactionVersion 0). Returns distinct status "
        "outcomes (succeeded, failed_on_chain, not_found, rpc_error, invalid_input), "
        "failing instruction index when InstructionError includes an integer index, error "
        "details, sanitized and size-capped program logs, inner instructions, fee, compute "
        "units, and SOL/token balance changes. Uses only explicit jsonParsed data without "
        "guessing unparsed instruction layouts or custom error names, and never returns RPC URLs."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "signature": {
                "type": "string",
                "description": (
                    "Base58-encoded 64-byte Solana transaction signature to inspect. "
                    "Never pass private keys, keypair byte arrays, or seed phrases."
                ),
            },
            "commitment": {
                "type": "string",
                "enum": ["confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level ('confirmed' or 'finalized'). "
                    "Defaults to 'confirmed'."
                ),
            },
        },
        "required": ["signature"],
    },
}

SOLANA_GET_ACCOUNT_INFO: dict[str, Any] = {
    "name": "solana_get_account_info",
    "description": (
        "Inspect an on-chain Solana account in read-only mode via getAccountInfo "
        "(encoding jsonParsed). Returns existence, lamports/SOL balance, owner program, "
        "known program label, executable flag, rent epoch, data size, and parsed state "
        "only when jsonParsed explicitly provides it (never guesses opaque binary layouts "
        "and never returns RPC URLs)."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "address": {
                "type": "string",
                "description": (
                    "Base58-encoded 32-byte Solana account public key. Never pass "
                    "private keys, 64-byte secret keys, keypair arrays, or seed phrases."
                ),
            },
            "commitment": {
                "type": "string",
                "enum": ["processed", "confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level ('processed', 'confirmed', or "
                    "'finalized'). Defaults to 'confirmed'."
                ),
            },
            "include_data_preview": {
                "type": "boolean",
                "description": (
                    "Optional boolean (default false). When true and account data is "
                    "unparsed binary, include a capped base64 preview."
                ),
            },
        },
        "required": ["address"],
    },
}

SOLANA_SIMULATE_TRANSACTION: dict[str, Any] = {
    "name": "solana_simulate_transaction",
    "description": (
        "Run a strictly read-only, non-broadcast transaction simulation via "
        "simulateTransaction (never broadcasts and never signs). Returns simulation "
        "status, failing instruction index when InstructionError includes an integer "
        "index, error details, sanitized and capped program logs, compute units consumed, "
        "and a caveat that simulation success does not guarantee on-chain success. Never "
        "returns RPC URLs."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "transaction_base64": {
                "type": "string",
                "description": (
                    "Strict base64-encoded serialized Solana transaction (1 to 1232 "
                    "decoded bytes)."
                ),
            },
            "commitment": {
                "type": "string",
                "enum": ["processed", "confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level ('processed', 'confirmed', or "
                    "'finalized'). Defaults to 'confirmed'."
                ),
            },
            "sig_verify": {
                "type": "boolean",
                "description": (
                    "Optional boolean (default false). Verify transaction signatures "
                    "during simulation. Cannot be true with replace_recent_blockhash."
                ),
            },
            "replace_recent_blockhash": {
                "type": "boolean",
                "description": (
                    "Optional boolean (default false). Substitute a recent blockhash "
                    "during simulation. Cannot be true with sig_verify."
                ),
            },
        },
        "required": ["transaction_base64"],
    },
}

SOLANA_DIAGNOSE_TRANSACTION: dict[str, Any] = {
    "name": "solana_diagnose_transaction",
    "description": (
        "Produce an evidence-backed diagnosis of a Solana transaction failure in "
        "read-only mode (single getTransaction call with jsonParsed encoding). "
        "Correlates InstructionError top-level index, CPI/inner instruction stack, "
        "exact sanitized program log lines, and a verified static error registry "
        "(System Program, SPL Token, Associated Token Account, and Anchor framework). "
        "Unknown programs/codes remain undecoded and never guessed."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "signature": {
                "type": "string",
                "description": (
                    "Base58-encoded 64-byte Solana transaction signature to diagnose. "
                    "Never pass private keys, keypair byte arrays, or seed phrases."
                ),
            },
            "commitment": {
                "type": "string",
                "enum": ["confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level ('confirmed' or 'finalized'). "
                    "Defaults to 'confirmed'."
                ),
            },
        },
        "required": ["signature"],
    },
}

SOLANA_ANALYZE_COMPUTE: dict[str, Any] = {
    "name": "solana_analyze_compute",
    "description": (
        "Inspect Solana transaction compute-budget configuration, CU consumption, "
        "headroom, integer priority fee, and signature/fee cross-check in read-only "
        "mode via a single getTransaction call. Decodes ComputeBudget111111111111111111111111111111 "
        "instructions strictly by verified Borsh layout without inventing default limits."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "signature": {
                "type": "string",
                "description": (
                    "Base58-encoded 64-byte Solana transaction signature to inspect. "
                    "Never pass private keys, keypair byte arrays, or seed phrases."
                ),
            },
            "commitment": {
                "type": "string",
                "enum": ["confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level ('confirmed' or 'finalized'). "
                    "Defaults to 'confirmed'."
                ),
            },
        },
        "required": ["signature"],
    },
}

SOLANA_GET_RECENT_ACTIVITY: dict[str, Any] = {
    "name": "solana_get_recent_activity",
    "description": (
        "Fetch recent transaction signature metadata for a Solana address in "
        "read-only mode via a single getSignaturesForAddress RPC call (no full "
        "transactions are fetched and no automatic diagnosis is performed). "
        "Returns newest-first signature entries, status counts, sanitized memos, "
        "and a follow-up hint naming the newest failed signature when present."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "address": {
                "type": "string",
                "description": (
                    "Base58-encoded 32-byte Solana public key. Never pass "
                    "private keys, 64-byte secret keys, keypair arrays, or seed phrases."
                ),
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 20,
                "description": (
                    "Optional maximum number of signatures to return (integer 1 to 20, "
                    "defaults to 10)."
                ),
            },
            "commitment": {
                "type": "string",
                "enum": ["confirmed", "finalized"],
                "description": (
                    "Optional Solana commitment level ('confirmed' or 'finalized'; "
                    "'processed' is not supported). Defaults to 'confirmed'."
                ),
            },
        },
        "required": ["address"],
    },
}

ALL_SCHEMAS: tuple[dict[str, Any], ...] = (
    SOLANA_CHECK_RPC,
    SOLANA_ANALYZE_TRANSACTION,
    SOLANA_GET_ACCOUNT_INFO,
    SOLANA_SIMULATE_TRANSACTION,
    SOLANA_DIAGNOSE_TRANSACTION,
    SOLANA_ANALYZE_COMPUTE,
    SOLANA_GET_RECENT_ACTIVITY,
)

__all__ = [
    "SOLANA_CHECK_RPC",
    "SOLANA_ANALYZE_TRANSACTION",
    "SOLANA_GET_ACCOUNT_INFO",
    "SOLANA_SIMULATE_TRANSACTION",
    "SOLANA_DIAGNOSE_TRANSACTION",
    "SOLANA_ANALYZE_COMPUTE",
    "SOLANA_GET_RECENT_ACTIVITY",
    "ALL_SCHEMAS",
]
