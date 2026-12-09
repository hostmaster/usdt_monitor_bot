"""Tests for parsing provider rows into TokenTransfer."""

import logging
from decimal import Decimal

from usdt_monitor_bot.constants import MAX_VALID_BLOCK_NUMBER
from usdt_monitor_bot.token_transfer import (
    parse_token_transfer,
    parse_token_transfer_batch,
    result_list,
)
from usdt_monitor_bot.transaction_parser import convert_to_transaction_metadata

NOW = 1678886400


def _etherscan_row(**overrides):
    row = {
        "hash": "0xabc",
        "from": "0xsender",
        "to": "0xrecipient",
        "value": "1000000",
        "blockNumber": "19000000",
        "timeStamp": str(NOW),
        "tokenSymbol": "DAI",
    }
    row.update(overrides)
    return row


def test_parse_uses_caller_symbol_not_payload():
    parsed = parse_token_transfer(_etherscan_row(), "USDT")
    assert parsed is not None
    assert parsed.token_symbol == "USDT"
    assert parsed.tx_hash == "0xabc"
    assert parsed.value_raw == "1000000"
    assert parsed.block_number == 19000000
    assert parsed.timestamp == NOW


def test_parse_naive_iso_timestamp_is_utc():
    parsed = parse_token_transfer(
        _etherscan_row(timeStamp="2023-03-15T12:00:00"),
        "USDT",
    )
    assert parsed is not None
    assert parsed.timestamp == 1678881600


def test_result_list_accepts_only_a_list():
    assert result_list({"result": []}) == []
    assert result_list({"result": [{"hash": "0x1"}]}) == [{"hash": "0x1"}]
    assert result_list({"status": "1"}) is None
    assert result_list({"result": None}) is None
    assert result_list({"result": {"data": []}}) is None
    assert result_list(["not-a-dict"]) is None


def test_batch_non_list_payload_is_one_drop(caplog):
    with caplog.at_level(logging.WARNING):
        batch = parse_token_transfer_batch("not-a-list", "USDT")
    assert batch.transfers == []
    assert batch.dropped_count == 1
    assert "was not a list" in caplog.text


def test_parse_accepts_int_block_and_iso_timestamp():
    parsed = parse_token_transfer(
        _etherscan_row(blockNumber=19000000, timeStamp="2023-03-15T12:00:00Z"),
        "USDC",
    )
    assert parsed is not None
    assert parsed.block_number == 19000000
    assert parsed.timestamp > 1_600_000_000


def test_moralis_missing_value_or_timestamp_is_dropped():
    base = {
        "transaction_hash": "0xtxhash1",
        "block_number": "19000000",
        "block_timestamp": "2023-03-15T12:00:00.000Z",
        "from_address": "0xsender",
        "to_address": "0xrecipient",
        "value": "1000000",
    }
    missing_value = dict(base)
    del missing_value["value"]
    missing_timestamp = dict(base)
    del missing_timestamp["block_timestamp"]
    assert parse_token_transfer(missing_value, "USDT") is None
    assert parse_token_transfer(missing_timestamp, "USDT") is None

    batch = parse_token_transfer_batch([missing_value, missing_timestamp], "USDT")
    assert batch.transfers == []
    assert batch.dropped_count == 2
    assert batch.max_block_seen == 19000000


def test_parse_moralis_shape_keeps_raw_value():
    raw = {
        "transaction_hash": "0xtxhash1",
        "block_number": "19000000",
        "block_timestamp": "2023-03-15T12:00:00.000Z",
        "from_address": "0xsender",
        "to_address": "0xrecipient",
        "value": "1000000",
        "token_symbol": "USDT",
    }
    parsed = parse_token_transfer(raw, "USDT")
    assert parsed is not None
    assert parsed.tx_hash == "0xtxhash1"
    assert parsed.from_address == "0xsender"
    assert parsed.value_raw == "1000000"
    assert parsed.block_number == 19000000
    raw["value"] = "0"
    zero = parse_token_transfer(raw, "USDT")
    assert zero is not None
    assert zero.value_raw == "0"


def test_parse_drops_missing_hash_invalid_timestamp_and_value():
    assert parse_token_transfer(_etherscan_row(hash=""), "USDT") is None
    assert parse_token_transfer(_etherscan_row(**{"from": ""}), "USDT") is None
    assert (
        parse_token_transfer(_etherscan_row(timeStamp="not-a-timestamp"), "USDT")
        is None
    )
    assert parse_token_transfer(_etherscan_row(value="not-a-number"), "USDT") is None
    assert parse_token_transfer(_etherscan_row(value="1.5"), "USDT") is None


def test_parse_rejects_timestamp_fromtimestamp_cannot_store():
    row = _etherscan_row(timeStamp="99999999999999999", blockNumber="250")
    assert parse_token_transfer(row, "USDT") is None
    batch = parse_token_transfer_batch([row], "USDT")
    assert batch.transfers == []
    assert batch.dropped_count == 1
    assert batch.max_block_seen == 250


def test_parse_accepts_integral_scientific_notation():
    parsed = parse_token_transfer(_etherscan_row(value="1E6"), "USDT")
    assert parsed is not None
    assert parsed.value_raw == "1E6"


def test_batch_records_block_of_rejected_row(caplog):
    valid = _etherscan_row(hash="0xgood", blockNumber="100")
    bad_timestamp = _etherscan_row(
        hash="0xbad", blockNumber="250", timeStamp="not-a-timestamp"
    )
    with caplog.at_level(logging.WARNING):
        batch = parse_token_transfer_batch([valid, bad_timestamp], "USDT")
    assert [tx.tx_hash for tx in batch.transfers] == ["0xgood"]
    assert batch.max_block_seen == 250
    assert batch.dropped_count == 1
    assert "Dropped 1/2 token transfer rows for USDT" in caplog.text


def test_batch_warns_when_every_row_is_dropped(caplog):
    bad = _etherscan_row(timeStamp="not-a-timestamp", blockNumber="250")
    with caplog.at_level(logging.WARNING):
        batch = parse_token_transfer_batch([bad, "not-a-dict"], "USDT")
    assert batch.transfers == []
    assert batch.dropped_count == 2
    assert batch.max_block_seen == 250
    assert "All 2 token transfer rows dropped for USDT" in caplog.text


def test_batch_ignores_out_of_range_block(caplog):
    row = _etherscan_row(blockNumber=str(MAX_VALID_BLOCK_NUMBER + 1))
    with caplog.at_level(logging.WARNING):
        batch = parse_token_transfer_batch([row], "USDT")
    assert batch.transfers == []
    assert batch.max_block_seen == 0
    assert batch.dropped_count == 1
    assert "All 1 token transfer rows dropped for USDT" in caplog.text


def test_convert_scales_base_units():
    parsed = parse_token_transfer(_etherscan_row(value="2500000"), "USDT")
    assert parsed is not None
    metadata = convert_to_transaction_metadata(parsed, 6)
    assert metadata.value == Decimal("2.5")
    assert metadata.tx_hash == "0xabc"
