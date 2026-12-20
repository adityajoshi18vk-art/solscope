"""Verified static error registry for read-only Solana transaction diagnosis.

Every numeric error code and description in this module is transcribed from an
official upstream source pinned by commit SHA and line numbers. Lookups are
strictly gated on verified program identity or explicit Anchor log signatures;
numeric codes are never shared across distinct programs.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterator

SYSTEM_PROGRAM_ID: str = "11111111111111111111111111111111"
SPL_TOKEN_PROGRAM_ID: str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID: str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ASSOCIATED_TOKEN_PROGRAM_ID: str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL"
ANCHOR_FRAMEWORK_SCOPE: str = "anchor_framework"

# Pinned upstream sources
SYSTEM_PROGRAM_SOURCE_COMMIT: str = "c64de3982894f2f52d21ce84d89b7eae54fb2424"
SYSTEM_PROGRAM_SOURCE_URL: str = (
    "https://github.com/anza-xyz/solana-sdk/blob/"
    "c64de3982894f2f52d21ce84d89b7eae54fb2424/system-interface/src/error.rs"
)

SPL_TOKEN_SOURCE_COMMIT: str = "a33cf713bb4372a7fdfd530deb43d72db6c5b939"
SPL_TOKEN_SOURCE_URL: str = (
    "https://github.com/solana-program/token/blob/"
    "a33cf713bb4372a7fdfd530deb43d72db6c5b939/interface/src/error.rs"
)

ASSOCIATED_TOKEN_SOURCE_COMMIT: str = "efac70a21530802adc55b61259469d8c309b5d09"
ASSOCIATED_TOKEN_SOURCE_URL: str = (
    "https://github.com/solana-program/associated-token-account/blob/"
    "efac70a21530802adc55b61259469d8c309b5d09/interface/src/error.rs"
)

ANCHOR_SOURCE_COMMIT: str = "bcc23b3d53cddae86db1a5aebe1d4ff758199cfc"
ANCHOR_SOURCE_URL: str = (
    "https://github.com/solana-foundation/anchor/blob/"
    "bcc23b3d53cddae86db1a5aebe1d4ff758199cfc/lang/error/src/lib.rs"
)


@dataclass(frozen=True)
class RegistryEntry:
    """Single verified error code definition with traceable upstream provenance."""

    group: str
    program_id: str
    code: int
    name: str
    meaning: str
    source_url: str
    source_commit: str
    source_lines: str


@dataclass(frozen=True)
class ParsedAnchorLogError:
    """Structured fields parsed from an explicit AnchorError program log line."""

    error_name: str
    error_number: int
    error_message: str | None
    raw_line: str


# Official Anchor log formats emitted by AnchorError::log (lang/error/src/lib.rs L589-610):
# - "Program log: AnchorError occurred. Error Code: <Name>. Error Number: <Num>. Error Message: <Msg>."
# - "Program log: AnchorError thrown in <file>:<line>. Error Code: <Name>. Error Number: <Num>. Error Message: <Msg>."
# - "Program log: AnchorError caused by account: <acct>. Error Code: <Name>. Error Number: <Num>. Error Message: <Msg>."
_ANCHOR_LOG_RE = re.compile(
    r"AnchorError\b.*?\bError Code:\s*([A-Za-z_][A-Za-z0-9_]*)\.\s*"
    r"Error Number:\s*(\d+)\.(?:\s*Error Message:\s*(.+?)\.?)?$"
)


def _sys(code: int, name: str, meaning: str, source_lines: str) -> RegistryEntry:
    return RegistryEntry(
        group="system_program",
        program_id=SYSTEM_PROGRAM_ID,
        code=code,
        name=name,
        meaning=meaning,
        source_url=SYSTEM_PROGRAM_SOURCE_URL,
        source_commit=SYSTEM_PROGRAM_SOURCE_COMMIT,
        source_lines=source_lines,
    )


def _spl(code: int, name: str, meaning: str, source_lines: str) -> RegistryEntry:
    return RegistryEntry(
        group="spl_token",
        program_id=SPL_TOKEN_PROGRAM_ID,
        code=code,
        name=name,
        meaning=meaning,
        source_url=SPL_TOKEN_SOURCE_URL,
        source_commit=SPL_TOKEN_SOURCE_COMMIT,
        source_lines=source_lines,
    )


def _ata(code: int, name: str, meaning: str, source_lines: str) -> RegistryEntry:
    return RegistryEntry(
        group="associated_token_account",
        program_id=ASSOCIATED_TOKEN_PROGRAM_ID,
        code=code,
        name=name,
        meaning=meaning,
        source_url=ASSOCIATED_TOKEN_SOURCE_URL,
        source_commit=ASSOCIATED_TOKEN_SOURCE_COMMIT,
        source_lines=source_lines,
    )


def _anchor(code: int, name: str, meaning: str, source_lines: str) -> RegistryEntry:
    return RegistryEntry(
        group="anchor_framework",
        program_id=ANCHOR_FRAMEWORK_SCOPE,
        code=code,
        name=name,
        meaning=meaning,
        source_url=ANCHOR_SOURCE_URL,
        source_commit=ANCHOR_SOURCE_COMMIT,
        source_lines=source_lines,
    )


# ---------------------------------------------------------------------------
# A. Solana System Program (11111111111111111111111111111111)
# Source: https://github.com/anza-xyz/solana-sdk/blob/c64de3982894f2f52d21ce84d89b7eae54fb2424/system-interface/src/error.rs
# ---------------------------------------------------------------------------
SYSTEM_PROGRAM_ERRORS: dict[int, RegistryEntry] = {
    0: _sys(0, "AccountAlreadyInUse", "An account with the same address already exists.", "L14-15, L91, L126"),
    1: _sys(1, "ResultWithNegativeLamports", "Account does not have enough SOL to perform the operation.", "L16-17, L92-94, L127"),
    2: _sys(2, "InvalidProgramId", "Cannot assign account to this program id.", "L18-19, L95, L128"),
    3: _sys(3, "InvalidAccountDataLength", "Cannot allocate account data of this length.", "L20-21, L96, L129"),
    4: _sys(4, "MaxSeedLengthExceeded", "Length of requested seed is too long.", "L22-23, L97, L130"),
    5: _sys(5, "AddressWithSeedMismatch", "Provided address does not match addressed derived from seed.", "L24-25, L98-100, L131"),
    6: _sys(6, "NonceNoRecentBlockhashes", "Advancing stored nonce requires a populated RecentBlockhashes sysvar.", "L26-27, L101-103, L132"),
    7: _sys(7, "NonceBlockhashNotExpired", "Stored nonce is still in recent_blockhashes.", "L28-29, L104, L133"),
    8: _sys(8, "NonceUnexpectedBlockhashValue", "Specified nonce does not match stored nonce.", "L30-31, L105-107, L134"),
}


# ---------------------------------------------------------------------------
# B. SPL Token Program (TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA)
# Source: https://github.com/solana-program/token/blob/a33cf713bb4372a7fdfd530deb43d72db6c5b939/interface/src/error.rs
# Note: Token-2022 (TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb) is a distinct program
# and must NEVER reuse SPL Token mappings.
# ---------------------------------------------------------------------------
SPL_TOKEN_ERRORS: dict[int, RegistryEntry] = {
    0: _spl(0, "NotRentExempt", "Lamport balance below rent-exempt threshold", "L14-16, L90"),
    1: _spl(1, "InsufficientFunds", "Insufficient funds for the operation requested", "L17-19, L91"),
    2: _spl(2, "InvalidMint", "Invalid Mint", "L20-22, L92"),
    3: _spl(3, "MintMismatch", "Account not associated with this Mint", "L23-25, L93"),
    4: _spl(4, "OwnerMismatch", "Owner does not match", "L26-28, L94"),
    5: _spl(5, "FixedSupply", "This token's supply is fixed and new tokens cannot be minted", "L31-33, L95"),
    6: _spl(6, "AlreadyInUse", "The account cannot be initialized because it is already being used", "L34-36, L96"),
    7: _spl(7, "InvalidNumberOfProvidedSigners", "Invalid number of provided signers", "L37-39, L97"),
    8: _spl(8, "InvalidNumberOfRequiredSigners", "Invalid number of required signers", "L40-42, L98"),
    9: _spl(9, "UninitializedState", "State is uninitialized", "L43-45, L99"),
    10: _spl(10, "NativeNotSupported", "Instruction does not support native tokens", "L48-50, L100"),
    11: _spl(11, "NonNativeHasBalance", "Non-native account can only be closed if its balance is zero", "L51-53, L101"),
    12: _spl(12, "InvalidInstruction", "Invalid instruction", "L54-56, L102"),
    13: _spl(13, "InvalidState", "State is invalid for requested operation", "L57-59, L103"),
    14: _spl(14, "Overflow", "Operation overflowed", "L60-62, L104"),
    15: _spl(15, "AuthorityTypeNotSupported", "Account does not support specified authority type", "L65-67, L105"),
    16: _spl(16, "MintCannotFreeze", "This token mint cannot freeze accounts", "L68-70, L106"),
    17: _spl(17, "AccountFrozen", "Account is frozen; all account operations will fail", "L71-73, L107"),
    18: _spl(18, "MintDecimalsMismatch", "Mint decimals mismatch between the client and mint", "L74-76, L108"),
    19: _spl(19, "NonNativeNotSupported", "Instruction does not support non-native tokens", "L77-79, L109"),
}


# ---------------------------------------------------------------------------
# C. Associated Token Account Program (ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL)
# Source: https://github.com/solana-program/associated-token-account/blob/efac70a21530802adc55b61259469d8c309b5d09/interface/src/error.rs
# ---------------------------------------------------------------------------
ASSOCIATED_TOKEN_ERRORS: dict[int, RegistryEntry] = {
    0: _ata(
        0,
        "InvalidOwner",
        "Associated token account owner does not match address derivation",
        "L12-13, L22-23",
    ),
}


# ---------------------------------------------------------------------------
# D. Anchor Framework ErrorCode (lang/error/src/lib.rs, offset = 0)
# Source: https://github.com/solana-foundation/anchor/blob/bcc23b3d53cddae86db1a5aebe1d4ff758199cfc/lang/error/src/lib.rs
# Rule: Decode ONLY when program logs contain an explicit AnchorError log line
# naming Error Code and Error Number. Never match bare Custom: N by number alone.
# ---------------------------------------------------------------------------
ANCHOR_FRAMEWORK_ERRORS: dict[int, RegistryEntry] = {
    100: _anchor(100, "InstructionMissing", "Instruction discriminator not provided", "L53"),
    101: _anchor(101, "InstructionFallbackNotFound", "The instruction discriminator did not match any instruction, and no fallback function is defined", "L59"),
    102: _anchor(102, "InstructionDidNotDeserialize", "The program could not deserialize the given instruction", "L62"),
    103: _anchor(103, "InstructionDidNotSerialize", "The program could not serialize the given instruction", "L65"),
    1000: _anchor(1000, "IdlInstructionStub", "The program was compiled without idl instructions", "L70"),
    1001: _anchor(1001, "IdlInstructionInvalidProgram", "Invalid program given to the IDL instruction", "L73"),
    1002: _anchor(1002, "IdlAccountNotEmpty", "IDL account must be empty in order to resize, try closing first", "L76"),
    1500: _anchor(1500, "EventInstructionStub", "The program was compiled without `event-cpi` feature", "L81"),
    2000: _anchor(2000, "ConstraintMut", "A mut constraint was violated", "L86"),
    2001: _anchor(2001, "ConstraintHasOne", "A has one constraint was violated", "L89"),
    2002: _anchor(2002, "ConstraintSigner", "A signer constraint was violated", "L92"),
    2003: _anchor(2003, "ConstraintRaw", "A raw constraint was violated", "L95"),
    2004: _anchor(2004, "ConstraintOwner", "An owner constraint was violated", "L98"),
    2005: _anchor(2005, "ConstraintRentExempt", "A rent exemption constraint was violated", "L101"),
    2006: _anchor(2006, "ConstraintSeeds", "A seeds constraint was violated", "L104"),
    2007: _anchor(2007, "ConstraintExecutable", "An executable constraint was violated", "L107"),
    2008: _anchor(2008, "ConstraintState", "Deprecated Error, feel free to replace with something else", "L110"),
    2009: _anchor(2009, "ConstraintAssociated", "An associated constraint was violated", "L113"),
    2010: _anchor(2010, "ConstraintAssociatedInit", "An associated init constraint was violated", "L116"),
    2011: _anchor(2011, "ConstraintClose", "A close constraint was violated", "L119"),
    2012: _anchor(2012, "ConstraintAddress", "An address constraint was violated", "L122"),
    2013: _anchor(2013, "ConstraintZero", "Expected zero account discriminant", "L125"),
    2014: _anchor(2014, "ConstraintTokenMint", "A token mint constraint was violated", "L128"),
    2015: _anchor(2015, "ConstraintTokenOwner", "A token owner constraint was violated", "L131"),
    2016: _anchor(2016, "ConstraintMintMintAuthority", "A mint mint authority constraint was violated", "L136"),
    2017: _anchor(2017, "ConstraintMintFreezeAuthority", "A mint freeze authority constraint was violated", "L139"),
    2018: _anchor(2018, "ConstraintMintDecimals", "A mint decimals constraint was violated", "L142"),
    2019: _anchor(2019, "ConstraintSpace", "A space constraint was violated", "L145"),
    2020: _anchor(2020, "ConstraintAccountIsNone", "A required account for the constraint is None", "L148"),
    2021: _anchor(2021, "ConstraintTokenTokenProgram", "A token account token program constraint was violated", "L153"),
    2022: _anchor(2022, "ConstraintMintTokenProgram", "A mint token program constraint was violated", "L156"),
    2023: _anchor(2023, "ConstraintAssociatedTokenTokenProgram", "An associated token account token program constraint was violated", "L159"),
    2024: _anchor(2024, "ConstraintMintGroupPointerExtension", "A group pointer extension constraint was violated", "L164"),
    2025: _anchor(2025, "ConstraintMintGroupPointerExtensionAuthority", "A group pointer extension authority constraint was violated", "L167"),
    2026: _anchor(2026, "ConstraintMintGroupPointerExtensionGroupAddress", "A group pointer extension group address constraint was violated", "L170"),
    2027: _anchor(2027, "ConstraintMintGroupMemberPointerExtension", "A group member pointer extension constraint was violated", "L173"),
    2028: _anchor(2028, "ConstraintMintGroupMemberPointerExtensionAuthority", "A group member pointer extension authority constraint was violated", "L176"),
    2029: _anchor(2029, "ConstraintMintGroupMemberPointerExtensionMemberAddress", "A group member pointer extension member address constraint was violated", "L179"),
    2030: _anchor(2030, "ConstraintMintMetadataPointerExtension", "A metadata pointer extension constraint was violated", "L182"),
    2031: _anchor(2031, "ConstraintMintMetadataPointerExtensionAuthority", "A metadata pointer extension authority constraint was violated", "L185"),
    2032: _anchor(2032, "ConstraintMintMetadataPointerExtensionMetadataAddress", "A metadata pointer extension metadata address constraint was violated", "L188"),
    2033: _anchor(2033, "ConstraintMintCloseAuthorityExtension", "A close authority extension constraint was violated", "L191"),
    2034: _anchor(2034, "ConstraintMintCloseAuthorityExtensionAuthority", "A close authority extension authority constraint was violated", "L194"),
    2035: _anchor(2035, "ConstraintMintPermanentDelegateExtension", "A permanent delegate extension constraint was violated", "L197"),
    2036: _anchor(2036, "ConstraintMintPermanentDelegateExtensionDelegate", "A permanent delegate extension delegate constraint was violated", "L200"),
    2037: _anchor(2037, "ConstraintMintTransferHookExtension", "A transfer hook extension constraint was violated", "L203"),
    2038: _anchor(2038, "ConstraintMintTransferHookExtensionAuthority", "A transfer hook extension authority constraint was violated", "L206"),
    2039: _anchor(2039, "ConstraintMintTransferHookExtensionProgramId", "A transfer hook extension transfer hook program id constraint was violated", "L209"),
    2040: _anchor(2040, "ConstraintDuplicateMutableAccount", "A duplicate mutable account constraint was violated", "L212"),
    2041: _anchor(2041, "AccountAlreadyMigrated", "Account is already migrated", "L217"),
    2042: _anchor(2042, "AccountNotMigrated", "Account must be migrated before exiting", "L220"),
    2043: _anchor(2043, "ConstraintMintPausableExtension", "A pausable extension constraint was violated", "L224"),
    2044: _anchor(2044, "ConstraintMintPausableAuthority", "A pausable extension authority constraint was violated", "L227"),
    2500: _anchor(2500, "RequireViolated", "A require expression was violated", "L232"),
    2501: _anchor(2501, "RequireEqViolated", "A require_eq expression was violated", "L235"),
    2502: _anchor(2502, "RequireKeysEqViolated", "A require_keys_eq expression was violated", "L238"),
    2503: _anchor(2503, "RequireNeqViolated", "A require_neq expression was violated", "L241"),
    2504: _anchor(2504, "RequireKeysNeqViolated", "A require_keys_neq expression was violated", "L244"),
    2505: _anchor(2505, "RequireGtViolated", "A require_gt expression was violated", "L247"),
    2506: _anchor(2506, "RequireGteViolated", "A require_gte expression was violated", "L250"),
    3000: _anchor(3000, "AccountDiscriminatorAlreadySet", "The account discriminator was already set on this account", "L255"),
    3001: _anchor(3001, "AccountDiscriminatorNotFound", "The account data is too small to contain a discriminator", "L258"),
    3002: _anchor(3002, "AccountDiscriminatorMismatch", "Account discriminator did not match what was expected", "L261"),
    3003: _anchor(3003, "AccountDidNotDeserialize", "Failed to deserialize the account because the account data may be too small for the expected type", "L267"),
    3004: _anchor(3004, "AccountDidNotSerialize", "Failed to serialize the account because the account may be too small to hold the data", "L270"),
    3005: _anchor(3005, "AccountNotEnoughKeys", "Not enough account keys given to the instruction", "L273"),
    3006: _anchor(3006, "AccountNotMutable", "The given account is not mutable", "L276"),
    3007: _anchor(3007, "AccountOwnedByWrongProgram", "The given account is owned by a different program than expected", "L279"),
    3008: _anchor(3008, "InvalidProgramId", "Program ID was not as expected", "L282"),
    3009: _anchor(3009, "InvalidProgramExecutable", "Program account is not executable", "L285"),
    3010: _anchor(3010, "AccountNotSigner", "The given account did not sign", "L288"),
    3011: _anchor(3011, "AccountNotSystemOwned", "The given account is not owned by the system program", "L291"),
    3012: _anchor(3012, "AccountNotInitialized", "The program expected this account to be already initialized", "L294"),
    3013: _anchor(3013, "AccountNotProgramData", "The given account is not a program data account", "L297"),
    3014: _anchor(3014, "AccountNotAssociatedTokenAccount", "The given account is not the associated token account", "L300"),
    3015: _anchor(3015, "AccountSysvarMismatch", "The given public key does not match the required sysvar", "L303"),
    3016: _anchor(3016, "AccountReallocExceedsLimit", "The account reallocation exceeds the MAX_PERMITTED_DATA_INCREASE limit", "L306"),
    3017: _anchor(3017, "AccountDuplicateReallocs", "The account was duplicated for more than one reallocation", "L309"),
    4100: _anchor(4100, "DeclaredProgramIdMismatch", "The declared program id does not match the actual program id", "L314"),
    4101: _anchor(4101, "TryingToInitPayerAsProgramAccount", "You cannot/should not initialize the payer account as a program account", "L317"),
    4102: _anchor(4102, "InvalidNumericConversion", "Error during numeric conversion", "L320"),
    5000: _anchor(5000, "Deprecated", "The API being used is deprecated and should no longer be used", "L325"),
}


PROGRAM_REGISTRIES: dict[str, dict[int, RegistryEntry]] = {
    SYSTEM_PROGRAM_ID: SYSTEM_PROGRAM_ERRORS,
    SPL_TOKEN_PROGRAM_ID: SPL_TOKEN_ERRORS,
    ASSOCIATED_TOKEN_PROGRAM_ID: ASSOCIATED_TOKEN_ERRORS,
}


def lookup_program_error(program_id: str | None, code: int) -> RegistryEntry | None:
    """Look up a custom numeric error strictly gated by verified program identity."""
    if not isinstance(program_id, str) or isinstance(code, bool) or not isinstance(code, int):
        return None
    registry = PROGRAM_REGISTRIES.get(program_id)
    if registry is None:
        return None
    return registry.get(code)


def parse_anchor_error_log(line: str) -> ParsedAnchorLogError | None:
    """Parse an explicit AnchorError log line; returns None if not an AnchorError log."""
    if not isinstance(line, str) or "AnchorError" not in line:
        return None
    match = _ANCHOR_LOG_RE.search(line)
    if match is None:
        return None
    error_name = match.group(1)
    try:
        error_number = int(match.group(2))
    except ValueError:
        return None
    raw_msg = match.group(3)
    error_message = raw_msg.strip() if isinstance(raw_msg, str) and raw_msg.strip() else None
    return ParsedAnchorLogError(
        error_name=error_name,
        error_number=error_number,
        error_message=error_message,
        raw_line=line,
    )


def lookup_anchor_framework_error(parsed: ParsedAnchorLogError) -> RegistryEntry | None:
    """Decode an Anchor framework error only when code and variant name both verify."""
    entry = ANCHOR_FRAMEWORK_ERRORS.get(parsed.error_number)
    if entry is None:
        return None
    if entry.name != parsed.error_name:
        return None
    return entry


def iter_registry_entries() -> Iterator[RegistryEntry]:
    """Yield every static registry entry across all verified error groups."""
    yield from SYSTEM_PROGRAM_ERRORS.values()
    yield from SPL_TOKEN_ERRORS.values()
    yield from ASSOCIATED_TOKEN_ERRORS.values()
    yield from ANCHOR_FRAMEWORK_ERRORS.values()


__all__ = [
    "SYSTEM_PROGRAM_ID",
    "SPL_TOKEN_PROGRAM_ID",
    "TOKEN_2022_PROGRAM_ID",
    "ASSOCIATED_TOKEN_PROGRAM_ID",
    "ANCHOR_FRAMEWORK_SCOPE",
    "SYSTEM_PROGRAM_SOURCE_COMMIT",
    "SYSTEM_PROGRAM_SOURCE_URL",
    "SPL_TOKEN_SOURCE_COMMIT",
    "SPL_TOKEN_SOURCE_URL",
    "ASSOCIATED_TOKEN_SOURCE_COMMIT",
    "ASSOCIATED_TOKEN_SOURCE_URL",
    "ANCHOR_SOURCE_COMMIT",
    "ANCHOR_SOURCE_URL",
    "RegistryEntry",
    "ParsedAnchorLogError",
    "SYSTEM_PROGRAM_ERRORS",
    "SPL_TOKEN_ERRORS",
    "ASSOCIATED_TOKEN_ERRORS",
    "ANCHOR_FRAMEWORK_ERRORS",
    "PROGRAM_REGISTRIES",
    "lookup_program_error",
    "parse_anchor_error_log",
    "lookup_anchor_framework_error",
    "iter_registry_entries",
]
