"""Typed token-transfer records parsed at the provider boundary.

Providers return these instead of Etherscan-shaped dicts. ``value_raw`` stays
in base token units; decimal scaling happens later, when the token registry
decimals are known. ``token_symbol`` is the symbol of the contract that was
queried, not a field from the payload.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation

from usdt_monitor_bot.constants import MAX_VALID_BLOCK_NUMBER

# 9999-12-31 23:59:59 UTC. datetime.fromtimestamp accepts this and rejects larger values.
_MAX_UNIX_TIMESTAMP = 253_402_300_799


@dataclass(frozen=True)
class TokenTransfer:
    """One ERC-20 transfer, normalized across providers."""

    tx_hash: str
    from_address: str
    to_address: str
    value_raw: str
    block_number: int
    timestamp: int
    token_symbol: str


@dataclass(frozen=True)
class TokenTransferBatch:
    """Parsed transfers plus how the raw payload was treated.

    ``max_block_seen`` includes rows dropped for a bad hash, address, timestamp,
    or value. The checker advances the cursor past that block when at least one
    row parsed, so a single malformed tip is not fetched forever.

    ``dropped_count`` is the number of raw rows that did not become a transfer.
    A non-empty payload with zero transfers is a total parse failure: the
    checker must not advance the checkpoint, or a provider shape change would
    skip every transfer while the cursor walked forward.
    """

    transfers: list[TokenTransfer]
    max_block_seen: int
    dropped_count: int = 0


def _canonical_fields(raw: dict) -> dict:
    """Map a Moralis ERC-20 transfer onto the Etherscan field names.

    Etherscan and Blockscout payloads already use those names and are returned
    unchanged. Blockscout may still send an int block or an ISO timestamp;
    the parsers below accept both.
    """
    if "transaction_hash" in raw or "block_timestamp" in raw:
        # Leave missing value and timestamp unset. Substituting "0" would
        # keep the row, so a renamed Moralis field would not fail over.
        return {
            "hash": raw.get("transaction_hash") or "",
            "from": raw.get("from_address") or "",
            "to": raw.get("to_address") or "",
            "value": raw.get("value"),
            "blockNumber": raw.get("block_number", 0),
            "timeStamp": raw.get("block_timestamp"),
        }
    return raw


def _as_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.lstrip("-").isdigit():
            return int(text)
    return None


def _bounded_unix(ts: int) -> int | None:
    """Return ``ts`` when ``fromtimestamp`` can store it, else None."""
    if 0 <= ts <= _MAX_UNIX_TIMESTAMP:
        return ts
    return None


def _as_unix_timestamp(value: object) -> int | None:
    if value is None or value == "":
        return None
    parsed = _as_int(value)
    if parsed is not None:
        return _bounded_unix(parsed)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    try:
        ts = int(dt.timestamp())
    except (OSError, OverflowError, ValueError):
        return None
    return _bounded_unix(ts)


def _value_raw(value: object) -> str | None:
    """Return the base-unit amount as a string, or None if it is not usable.

    The string is not scaled. Callers that need a human amount divide by the
    token decimals later. ERC-20 base units are integers, so a fractional
    amount is rejected. Integral scientific notation (``"1E6"``) is accepted.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        if value < 0:
            return None
        return str(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            amount = Decimal(text)
        except InvalidOperation:
            return None
        if not amount.is_finite() or amount < 0:
            return None
        if amount != amount.to_integral_value():
            return None
        return text
    return None


def observed_block_number(fields: dict) -> int | None:
    """In-range block from a canonical payload, or None."""
    block = _as_int(fields.get("blockNumber"))
    if block is None or not (0 < block <= MAX_VALID_BLOCK_NUMBER):
        return None
    return block


def parse_token_transfer(raw: dict, token_symbol: str) -> TokenTransfer | None:
    """Parse one provider row. Returns None when the row cannot be processed.

    ``token_symbol`` is taken from the caller. Payload fields such as
    ``tokenSymbol`` are ignored so a dirty response cannot relabel the transfer.
    """
    if not isinstance(raw, dict):
        return None
    fields = _canonical_fields(raw)
    tx_hash = fields.get("hash")
    if not isinstance(tx_hash, str) or not tx_hash:
        logging.debug("Dropping token transfer with missing hash")
        return None
    short = tx_hash[:16]
    from_address = fields.get("from")
    to_address = fields.get("to")
    if (
        not isinstance(from_address, str)
        or not from_address
        or not isinstance(to_address, str)
        or not to_address
    ):
        logging.debug(f"Dropping token transfer {short}: missing address")
        return None
    block_number = observed_block_number(fields)
    if block_number is None:
        logging.debug(f"Dropping token transfer {short}: invalid block")
        return None
    timestamp = _as_unix_timestamp(fields.get("timeStamp"))
    if timestamp is None:
        logging.debug(f"Dropping token transfer {short}: invalid timestamp")
        return None
    value_raw = _value_raw(fields.get("value"))
    if value_raw is None:
        logging.debug(f"Dropping token transfer {short}: invalid value")
        return None
    return TokenTransfer(
        tx_hash=tx_hash,
        from_address=from_address,
        to_address=to_address,
        value_raw=value_raw,
        block_number=block_number,
        timestamp=timestamp,
        token_symbol=token_symbol,
    )


def result_list(data: object) -> list | None:
    """Return ``data["result"]`` when it is a list.

    A missing key, null, or other type is not an empty page. Callers must
    fail the request so a renamed field cannot look like "no transfers".
    """
    if not isinstance(data, dict):
        return None
    result = data.get("result")
    if isinstance(result, list):
        return result
    return None


def parse_token_transfer_batch(rows: list, token_symbol: str) -> TokenTransferBatch:
    """Parse a page of provider rows, dropping unusable ones.

    A row with a valid block number still contributes to ``max_block_seen``
    when the rest of the row is rejected. A non-list payload is one dropped
    row and no transfers, so the fallback chain treats it as a provider failure.
    """
    label = token_symbol or "unknown"
    if not isinstance(rows, list):
        logging.warning(f"Token transfer payload for {label} was not a list")
        return TokenTransferBatch(transfers=[], max_block_seen=0, dropped_count=1)

    transfers: list[TokenTransfer] = []
    max_block_seen = 0
    dropped_count = 0
    for raw in rows:
        if not isinstance(raw, dict):
            dropped_count += 1
            continue
        fields = _canonical_fields(raw)
        block = observed_block_number(fields)
        if block is not None and block > max_block_seen:
            max_block_seen = block
        parsed = parse_token_transfer(fields, token_symbol)
        if parsed is None:
            dropped_count += 1
            continue
        transfers.append(parsed)
    if rows and not transfers:
        logging.warning(
            f"All {dropped_count} token transfer rows dropped for {label}"
        )
    elif dropped_count and transfers:
        kept = len(transfers)
        logging.warning(
            f"Dropped {dropped_count}/{dropped_count + kept} "
            f"token transfer rows for {label}"
        )
    return TokenTransferBatch(
        transfers=transfers,
        max_block_seen=max_block_seen,
        dropped_count=dropped_count,
    )
