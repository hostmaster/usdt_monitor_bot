# tests/test_checker.py
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import ANY, AsyncMock, MagicMock

import pytest

from usdt_monitor_bot.checker import TransactionChecker
from usdt_monitor_bot.etherscan import (
    EtherscanError,
    EtherscanRateLimitError,
)
from usdt_monitor_bot.spam_detector import SpamDetector
from usdt_monitor_bot.token_transfer import TokenTransfer, TokenTransferBatch
from usdt_monitor_bot.transaction_parser import (
    filter_transactions,
    parse_timestamp,
)

# --- Constants ---
ADDR1 = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
ADDR2 = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
USER1 = 101
USER2 = 202
BLOCK_ADDR1_START = 1000
USDT_CONTRACT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
USDC_CONTRACT = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
NOW_TS = int(datetime.now(UTC).timestamp())


# --- Helper Functions ---
def create_mock_tx(
    block_number: int,
    from_addr: str,
    to_addr: str,
    contract_address: str,
    timestamp: int = NOW_TS,
    tx_hash: str | None = None,
) -> TokenTransfer:
    """Creates a parsed token transfer for the contract's registry symbol."""
    if tx_hash is None:
        tx_hash = f"0x{block_number:08x}"
    symbol = "USDT" if contract_address == USDT_CONTRACT else "USDC"
    return TokenTransfer(
        tx_hash=tx_hash,
        from_address=from_addr,
        to_address=to_addr,
        value_raw="1000000",
        block_number=block_number,
        timestamp=timestamp,
        token_symbol=symbol,
    )


def batch(
    rows: list[TokenTransfer], max_block: int | None = None
) -> TokenTransferBatch:
    """Wrap transfers the way get_token_transactions now returns them."""
    seen = max((tx.block_number for tx in rows), default=0)
    if max_block is not None:
        seen = max_block
    return TokenTransferBatch(transfers=list(rows), max_block_seen=seen)


# --- Fixtures ---
@pytest.fixture
def mock_config():
    """Creates a mock config object with a token registry."""
    config = MagicMock()
    config.etherscan_request_delay = 0
    config.max_transaction_age_days = 7
    config.max_transactions_per_check = 10
    config.contract_creation_cache_size = 1_000

    token_registry = MagicMock()
    usdt_token = MagicMock(contract_address=USDT_CONTRACT, symbol="USDT")
    usdc_token = MagicMock(contract_address=USDC_CONTRACT, symbol="USDC")

    usdt_token.decimals = 6
    usdc_token.decimals = 6
    token_registry.get_all_tokens.return_value = {
        "USDT": usdt_token,
        "USDC": usdc_token,
    }
    token_registry.get_token.side_effect = lambda s: (
        usdt_token if s == "USDT" else (usdc_token if s == "USDC" else None)
    )
    token_map = {
        USDT_CONTRACT: usdt_token,
        USDC_CONTRACT: usdc_token,
    }
    token_registry.get_token_by_address.side_effect = lambda addr: token_map.get(
        addr.lower()
    )
    config.token_registry = token_registry
    return config


@pytest.fixture
def checker(mock_config, mock_db_manager, mock_etherscan_client, mock_notifier):
    """Creates a TransactionChecker with mocked dependencies."""
    return TransactionChecker(
        mock_config, mock_db_manager, mock_etherscan_client, mock_notifier
    )


# --- High-Level `check_all_addresses` Tests ---


async def test_check_no_addresses(checker: TransactionChecker, mock_db_manager: AsyncMock):
    """Test that the checker handles having no addresses to check."""
    mock_db_manager.get_distinct_addresses.return_value = []

    await checker.check_all_addresses()

    mock_db_manager.get_distinct_addresses.assert_awaited_once()
    mock_db_manager.get_last_checked_block.assert_not_awaited()


async def test_check_address_no_new_tx(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test checking an address with no new transactions."""
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_etherscan_client.get_token_transactions.return_value = batch([])
    # When no transactions found, we try to get latest block to advance progress
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    mock_db_manager.get_last_checked_block.assert_awaited_once_with(ADDR1.lower())
    # Etherscan client is called for each token (USDT, USDC)
    assert mock_etherscan_client.get_token_transactions.await_count == 2
    # When no transactions found, we try to get latest block number
    mock_etherscan_client.get_latest_block_number.assert_awaited()
    mock_notifier.send_token_notification.assert_not_awaited()
    # The block should be updated to latest block when no transactions found
    # This prevents the bot from getting stuck checking the same block repeatedly
    mock_db_manager.update_last_checked_block.assert_awaited_once_with(
        ADDR1.lower(), BLOCK_ADDR1_START + 100
    )


@pytest.mark.parametrize(
    "test_id, transactions, expected_notifications, final_block",
    [
        (
            "incoming_only",
            [create_mock_tx(BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT)],
            1,
            BLOCK_ADDR1_START + 1,
        ),
        (
            "outgoing_only",
            [
                create_mock_tx(
                    BLOCK_ADDR1_START + 1, ADDR1, "0xrecipient", USDT_CONTRACT
                )
            ],
            1,
            BLOCK_ADDR1_START + 1,
        ),
        (
            "mixed_incoming_outgoing",
            [
                create_mock_tx(BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT),
                create_mock_tx(
                    BLOCK_ADDR1_START + 2, ADDR1, "0xrecipient", USDT_CONTRACT
                ),
            ],
            2,
            BLOCK_ADDR1_START + 2,
        ),
    ],
)
async def test_check_single_address_with_tx(
    test_id: str,
    transactions: list[dict],
    expected_notifications: int,
    final_block: int,
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test processing new transactions (incoming, outgoing, mixed) for a single address."""
    checker._spam_detection_enabled = False
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    # Assume all test transactions are for USDT
    mock_etherscan_client.get_token_transactions.side_effect = [
        batch(transactions),
        batch([]),
    ]
    # Mock latest block to be >= final_block to avoid reset logic
    mock_etherscan_client.get_latest_block_number.return_value = final_block + 100

    await checker.check_all_addresses()

    assert mock_notifier.send_token_notification.await_count == expected_notifications
    mock_db_manager.update_last_checked_block.assert_awaited_once_with(
        ADDR1.lower(), final_block
    )
    # Verify the last sent notification is for the last transaction
    if expected_notifications > 0:
        last_tx = transactions[-1]
        mock_notifier.send_token_notification.assert_any_await(
            USER1, last_tx, "USDT", ADDR1.lower(), ANY
        )


async def test_check_multiple_addresses(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test that multiple addresses with different tokens are processed correctly."""
    checker._spam_detection_enabled = False
    tx1 = create_mock_tx(BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT)
    tx2 = create_mock_tx(BLOCK_ADDR1_START + 10, "0xsender", ADDR2, USDC_CONTRACT)

    mock_db_manager.get_distinct_addresses.return_value = [ADDR1, ADDR2]
    mock_db_manager.get_last_checked_block.side_effect = [
        BLOCK_ADDR1_START,
        BLOCK_ADDR1_START + 9,
    ]
    mock_db_manager.get_users_for_address.side_effect = [[USER1], [USER2]]
    mock_etherscan_client.get_token_transactions.side_effect = [
        batch([tx1]),
        batch([]),  # ADDR1: USDT tx, no USDC tx
        batch([]),
        batch([tx2]),  # ADDR2: no USDT tx, USDC tx
    ]
    # Mock latest block to be >= highest block to avoid reset logic
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    assert mock_notifier.send_token_notification.await_count == 2
    mock_notifier.send_token_notification.assert_any_await(
        USER1, tx1, "USDT", ADDR1.lower(), ANY
    )
    mock_notifier.send_token_notification.assert_any_await(
        USER2, tx2, "USDC", ADDR2.lower(), ANY
    )

    assert mock_db_manager.update_last_checked_block.await_count == 2
    mock_db_manager.update_last_checked_block.assert_any_await(
        ADDR1.lower(), tx1.block_number
    )
    mock_db_manager.update_last_checked_block.assert_any_await(
        ADDR2.lower(), tx2.block_number
    )


async def test_check_etherscan_rate_limit_skips_block_update(
    checker: TransactionChecker, mock_db_manager: AsyncMock, mock_etherscan_client: AsyncMock
):
    """Test that a rate-limited address is skipped and its block is not updated."""
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    # Simulate rate limit error for all token fetches for the address
    checker._fetch_transactions_for_address = AsyncMock(  # type: ignore[assignment]
        side_effect=EtherscanRateLimitError("Rate Limited")
    )

    await checker.check_all_addresses()

    # The block should not be updated for the rate-limited address.
    mock_db_manager.update_last_checked_block.assert_not_awaited()


async def test_transaction_age_filtering(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test that transactions older than `max_transaction_age_days` are ignored."""
    checker._spam_detection_enabled = False
    recent_ts = int(NOW_TS - timedelta(days=1).total_seconds())
    old_ts = int(NOW_TS - timedelta(days=8).total_seconds())

    recent_tx = create_mock_tx(
        BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT, timestamp=recent_ts
    )
    old_tx = create_mock_tx(
        BLOCK_ADDR1_START + 2, "0xsender", ADDR1, USDT_CONTRACT, timestamp=old_ts
    )

    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_etherscan_client.get_token_transactions.side_effect = [
        batch([recent_tx, old_tx]),
        batch([]),
    ]
    # Mock latest block to be >= highest block to avoid reset logic
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    # Only the recent transaction should be processed
    mock_notifier.send_token_notification.assert_awaited_once_with(
        USER1, recent_tx, "USDT", ADDR1.lower(), ANY
    )
    # The block number should be updated to the highest *seen*, even if filtered
    mock_db_manager.update_last_checked_block.assert_awaited_once_with(
        ADDR1.lower(), BLOCK_ADDR1_START + 2
    )


async def test_transaction_count_limiting(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
    mock_config: MagicMock,
):
    """Test that only `max_transactions_per_check` are processed."""
    checker._spam_detection_enabled = False
    # Create more transactions than the limit
    tx_count = mock_config.max_transactions_per_check + 5
    transactions = [
        create_mock_tx(BLOCK_ADDR1_START + i + 1, "0xsender", ADDR1, USDT_CONTRACT)
        for i in range(tx_count)
    ]

    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_etherscan_client.get_token_transactions.side_effect = [
        batch(transactions),
        batch([]),
    ]
    # Mock latest block to be >= highest block to avoid reset logic
    latest_block = BLOCK_ADDR1_START + tx_count
    mock_etherscan_client.get_latest_block_number.return_value = latest_block + 100

    await checker.check_all_addresses()

    # Verify that only the configured number of newest transactions were processed
    assert (
        mock_notifier.send_token_notification.await_count
        == mock_config.max_transactions_per_check
    )

    # The latest block processed should be the newest of all transactions
    mock_db_manager.update_last_checked_block.assert_awaited_once_with(
        ADDR1.lower(), latest_block
    )


async def test_invalid_timestamp_is_skipped(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test that a transaction with an invalid timestamp is skipped."""
    checker._spam_detection_enabled = False
    valid_tx = create_mock_tx(BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT)
    # The provider drops a malformed row but reports its block so the cursor
    # still moves past it.
    malformed_block = BLOCK_ADDR1_START + 2

    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_etherscan_client.get_token_transactions.side_effect = [
        batch([valid_tx], max_block=malformed_block),
        batch([]),
    ]
    # Mock latest block to be >= highest block to avoid reset logic
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    # Only the valid transaction should be processed
    mock_notifier.send_token_notification.assert_awaited_once_with(
        USER1, valid_tx, "USDT", ADDR1.lower(), ANY
    )
    # Block should be updated to the highest block seen, even if it has invalid data and wasn't processed.
    mock_db_manager.update_last_checked_block.assert_awaited_once_with(
        ADDR1.lower(), BLOCK_ADDR1_START + 2
    )


async def test_all_rows_dropped_still_advances_to_observed_block(
    checker: TransactionChecker,
):
    """A payload of only unparsable rows still moves the cursor to their block."""
    result = await checker._process_address_transactions(
        ADDR1.lower(),
        [],
        BLOCK_ADDR1_START,
        latest_block=BLOCK_ADDR1_START + 100,
        observed_max_block=BLOCK_ADDR1_START + 5,
    )
    assert result.new_last_block == BLOCK_ADDR1_START + 5


# --- Unit Tests for Internal Methods ---


async def test_fetch_transactions_success(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test `_fetch_transactions_for_address` success case."""
    tx_usdt = create_mock_tx(1, "s", "r", USDT_CONTRACT)
    tx_usdc = create_mock_tx(2, "s", "r", USDC_CONTRACT)
    mock_etherscan_client.get_token_transactions.side_effect = [
        batch([tx_usdt]),
        batch([tx_usdc]),
    ]

    result, all_ok, _max_block = await checker._fetch_transactions_for_address(
        ADDR1.lower(), 0
    )

    assert len(result) == 2
    assert result[0].token_symbol == "USDT"
    assert result[1].token_symbol == "USDC"
    assert all_ok is True
    assert mock_etherscan_client.get_token_transactions.await_count == 2


async def test_fetch_transactions_partial_failure(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test `_fetch_transactions_for_address` with one token failing.

    The successful token's transactions are still returned, but the
    all_ok flag is False so the caller knows not to advance the checkpoint.
    """
    tx_usdc = create_mock_tx(2, "s", "r", USDC_CONTRACT)
    mock_etherscan_client.get_token_transactions.side_effect = [
        EtherscanRateLimitError("Rate limit on USDT"),
        batch([tx_usdc]),
    ]

    result, all_ok, max_block = await checker._fetch_transactions_for_address(
        ADDR1.lower(), 0
    )

    assert len(result) == 1
    assert result[0].token_symbol == "USDC"
    assert all_ok is False
    assert max_block == tx_usdc.block_number


async def test_fetch_total_parse_failure_does_not_contribute_block(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """A payload that parses to nothing is a failed token, not an empty scan."""
    tx_usdc = create_mock_tx(40, "s", "r", USDC_CONTRACT)
    mock_etherscan_client.get_token_transactions.side_effect = [
        TokenTransferBatch(transfers=[], max_block_seen=900, dropped_count=3),
        batch([tx_usdc]),
    ]

    result, all_ok, max_block = await checker._fetch_transactions_for_address(
        ADDR1.lower(), 0
    )

    assert result == [tx_usdc]
    assert all_ok is False
    assert max_block == tx_usdc.block_number


async def test_partial_token_failure_does_not_advance_block(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """If any token fetch fails, the address block checkpoint must NOT advance.

    Otherwise the failing token's transactions in the queried block range
    would be permanently skipped on subsequent cycles (silent data loss).
    Regression test for review feedback on PR #187.
    """
    checker._spam_detection_enabled = False
    tx_usdc = create_mock_tx(
        BLOCK_ADDR1_START + 5, "0xsender", ADDR1, USDC_CONTRACT
    )
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    # USDT fetch raises (simulating transient API failure); USDC fetch succeeds.
    mock_etherscan_client.get_token_transactions.side_effect = [
        EtherscanRateLimitError("USDT blew up"),
        batch([tx_usdc]),
    ]
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    # The USDC transaction may still be processed and notified,
    # but the block checkpoint must NOT advance past the failed range.
    mock_db_manager.update_last_checked_block.assert_not_awaited()


async def test_total_parse_failure_does_not_advance_block(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Every row dropped for one token must leave the checkpoint where it is.

    The other token can still be parsed. Advancing would skip the failed
    token's range on the next cycle.
    """
    checker._spam_detection_enabled = False
    tx_usdc = create_mock_tx(
        BLOCK_ADDR1_START + 5, "0xsender", ADDR1, USDC_CONTRACT
    )
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_etherscan_client.get_token_transactions.side_effect = [
        TokenTransferBatch(
            transfers=[],
            max_block_seen=BLOCK_ADDR1_START + 9,
            dropped_count=4,
        ),
        batch([tx_usdc]),
    ]
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    mock_db_manager.update_last_checked_block.assert_not_awaited()


async def test_latest_block_fetched_once_per_cycle(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
):
    """get_latest_block_number is called once per cycle, not per address.

    Regression test for review feedback on PR #187: the call was previously
    made inside _process_single_address (N times per cycle). It is now
    hoisted to check_all_addresses and reused for all addresses.
    """
    checker._spam_detection_enabled = False
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1, ADDR2]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_etherscan_client.get_token_transactions.return_value = batch([])
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    assert mock_etherscan_client.get_latest_block_number.await_count == 1


# --- Unit Tests for `_determine_next_block` ---


async def test_determine_next_block_database_ahead_of_blockchain(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test that database block ahead of blockchain is reset to latest_block."""
    start_block = 1000
    new_last_block = 1005
    latest_block = 995  # Blockchain is behind database
    address_lower = ADDR1.lower()

    mock_etherscan_client.get_latest_block_number.return_value = latest_block

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, [], address_lower
    )

    assert result.final_block_number == latest_block
    assert result.resetting_to_latest is True
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


async def test_determine_next_block_transaction_ahead_of_blockchain(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test that transaction block ahead of blockchain is capped to latest_block."""
    start_block = 1000
    new_last_block = 1010  # From transaction, ahead of blockchain
    latest_block = 1005  # Actual blockchain is behind transaction
    address_lower = ADDR1.lower()
    transactions = [create_mock_tx(1010, "0xsender", ADDR1, USDT_CONTRACT)]

    mock_etherscan_client.get_latest_block_number.return_value = latest_block

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, transactions, address_lower
    )

    assert result.final_block_number == latest_block
    assert result.resetting_to_latest is True
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


async def test_determine_next_block_both_ahead_of_blockchain(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test when both start_block and new_last_block are ahead of blockchain.

    The start_block check should take precedence and reset to latest_block.
    """
    start_block = 1010  # Database ahead
    new_last_block = 1015  # Transaction also ahead
    latest_block = 1000  # Blockchain is behind both
    address_lower = ADDR1.lower()
    transactions = [create_mock_tx(1015, "0xsender", ADDR1, USDT_CONTRACT)]

    mock_etherscan_client.get_latest_block_number.return_value = latest_block

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, transactions, address_lower
    )

    # Should reset to latest_block due to start_block check (first condition)
    assert result.final_block_number == latest_block
    assert result.resetting_to_latest is True
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


async def test_determine_next_block_normal_case_no_reset(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test normal case where no reset is needed."""
    start_block = 1000
    new_last_block = 1005  # From transaction
    latest_block = 1010  # Blockchain is ahead, everything is normal
    address_lower = ADDR1.lower()
    transactions = [create_mock_tx(1005, "0xsender", ADDR1, USDT_CONTRACT)]

    mock_etherscan_client.get_latest_block_number.return_value = latest_block

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, transactions, address_lower
    )

    # Should keep new_last_block as it's valid
    assert result.final_block_number == new_last_block
    assert result.resetting_to_latest is False
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


async def test_determine_next_block_no_transactions_advances_to_latest(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test that when no transactions found, block advances to latest_block."""
    start_block = 1000
    new_last_block = 1000  # No transactions, stayed at start_block
    latest_block = 1005  # Blockchain has advanced
    address_lower = ADDR1.lower()

    mock_etherscan_client.get_latest_block_number.return_value = latest_block

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, [], address_lower
    )

    # Should advance to latest_block to prevent getting stuck
    assert result.final_block_number == latest_block
    assert result.resetting_to_latest is False
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


async def test_determine_next_block_latest_block_none_guard_clause(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test guard clause when latest_block cannot be fetched (returns None)."""
    start_block = 1000
    new_last_block = 1000  # No transactions
    address_lower = ADDR1.lower()

    mock_etherscan_client.get_latest_block_number.return_value = None

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, [], address_lower
    )

    # Should advance to query_start_block to prevent getting stuck
    assert result.final_block_number == start_block + 1
    assert result.resetting_to_latest is False
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


async def test_determine_next_block_latest_block_none_with_transactions(
    checker: TransactionChecker, mock_etherscan_client: AsyncMock
):
    """Test guard clause when latest_block is None but transactions were found."""
    start_block = 1000
    new_last_block = 1005  # From transaction
    address_lower = ADDR1.lower()
    transactions = [create_mock_tx(1005, "0xsender", ADDR1, USDT_CONTRACT)]

    mock_etherscan_client.get_latest_block_number.return_value = None

    result = await checker._block_tracker.determine_next_block(
        start_block, new_last_block, transactions, address_lower
    )

    # Should keep new_last_block since transactions were found
    assert result.final_block_number == new_last_block
    assert result.resetting_to_latest is False
    mock_etherscan_client.get_latest_block_number.assert_awaited_once()


# --- Tests for Spam Detection Disabled ---


async def test_spam_detection_disabled(
    mock_config: MagicMock,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test that spam detection can be disabled."""
    checker = TransactionChecker(mock_config, mock_db_manager, mock_etherscan_client, mock_notifier)
    checker._spam_detection_enabled = False

    tx = create_mock_tx(BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT)
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_etherscan_client.get_token_transactions.side_effect = [batch([tx]), batch([])]
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    await checker.check_all_addresses()

    # Notification should be sent without risk_analysis
    mock_notifier.send_token_notification.assert_awaited_once()
    # When spam detection is disabled, risk_analysis should be None
    call_args = mock_notifier.send_token_notification.call_args
    assert call_args[0][4] is None  # risk_analysis argument


async def test_spam_detection_with_custom_detector(
    mock_config: MagicMock,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Test that custom spam detector can be injected."""
    custom_detector = SpamDetector(config={"suspicious_score_threshold": 100})
    checker = TransactionChecker(
        mock_config, mock_db_manager, mock_etherscan_client, mock_notifier, spam_detector=custom_detector
    )

    assert checker._spam_detector is custom_detector


# --- Tests for Error Handling ---


async def test_handle_etherscan_error_no_transactions_found(
    checker: TransactionChecker, caplog
):
    """Test that 'No transactions found' errors are silently ignored."""
    error = EtherscanError("No transactions found")
    checker._handle_etherscan_error(error, "USDT", ADDR1)

    # Should not log anything for "No transactions found"
    assert "No transactions found" not in caplog.text


async def test_handle_etherscan_error_notok(checker: TransactionChecker, caplog):
    """Test that NOTOK errors are logged as warnings."""
    with caplog.at_level(logging.WARNING):
        error = EtherscanError("API error: NOTOK - query timeout")
        checker._handle_etherscan_error(error, "USDT", ADDR1)

    assert "NOTOK" in caplog.text or "query timeout" in caplog.text


async def test_handle_etherscan_error_unexpected(checker: TransactionChecker, caplog):
    """Test that unexpected errors are logged with full traceback."""
    with caplog.at_level(logging.ERROR):
        error = RuntimeError("Something unexpected happened")
        checker._handle_etherscan_error(error, "USDT", ADDR1)

    assert "Fetch error" in caplog.text


# --- Tests for Timestamp Parsing ---


async def test_parse_timestamp_iso_format():
    """Test parsing ISO format timestamps."""
    result = parse_timestamp("2025-01-27T12:00:00+00:00")
    assert result is not None
    assert result.year == 2025
    assert result.month == 1
    assert result.day == 27


async def test_parse_timestamp_unix_format():
    """Test parsing Unix timestamp strings."""
    result = parse_timestamp("1620000000")
    assert result is not None
    # May 3, 2021
    assert result.year == 2021


async def test_parse_timestamp_invalid_format(caplog):
    """Test that invalid timestamp formats return None."""
    with caplog.at_level(logging.DEBUG):
        result = parse_timestamp("invalid-timestamp")
        assert result is None
        assert "Invalid DB timestamp" in caplog.text


# --- Tests for Filter Transactions ---


async def test_filter_transactions_sorts_by_block_chronologically():
    """Test that filtered transactions are sorted chronologically (oldest first)."""
    transactions = [
        create_mock_tx(1003, "s", "r", USDT_CONTRACT),
        create_mock_tx(1001, "s", "r", USDT_CONTRACT),
        create_mock_tx(1002, "s", "r", USDT_CONTRACT),
    ]

    result = filter_transactions(transactions, 1000, 7, 10)

    assert len(result) == 3
    # Should be sorted chronologically (oldest first for processing)
    assert result[0].block_number == 1001
    assert result[1].block_number == 1002
    assert result[2].block_number == 1003


async def test_filter_transactions_excludes_at_or_below_start_block():
    """Test that transactions at or below start_block are excluded."""
    transactions = [
        create_mock_tx(999, "s", "r", USDT_CONTRACT),  # Below
        create_mock_tx(1000, "s", "r", USDT_CONTRACT),  # Equal
        create_mock_tx(1001, "s", "r", USDT_CONTRACT),  # Above
    ]

    result = filter_transactions(transactions, 1000, 7, 10)

    assert len(result) == 1
    assert result[0].block_number == 1001


# --- Tests for No Users Tracking Address ---


async def test_transactions_found_but_no_users_tracking(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
    caplog,
):
    """Test behavior when transactions are found but no users track the address."""
    tx = create_mock_tx(BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT)
    mock_db_manager.get_distinct_addresses.return_value = [ADDR1]
    mock_db_manager.get_last_checked_block.return_value = BLOCK_ADDR1_START
    mock_db_manager.get_users_for_address.return_value = []  # No users tracking
    mock_etherscan_client.get_token_transactions.side_effect = [batch([tx]), batch([])]
    mock_etherscan_client.get_latest_block_number.return_value = BLOCK_ADDR1_START + 100

    with caplog.at_level(logging.DEBUG):
        await checker.check_all_addresses()

    # No notifications should be sent
    mock_notifier.send_token_notification.assert_not_awaited()
    # Debug log indicates no users tracking
    assert "No users tracking" in caplog.text


# --- Tests for Process Single Transaction Errors ---


async def test_process_transaction_missing_hash_or_symbol(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_notifier: AsyncMock,
    caplog,
):
    """Test that transactions missing hash or symbol are skipped."""
    mock_db_manager.get_recent_transactions.return_value = []

    with caplog.at_level(logging.WARNING):
        tx_no_hash = TokenTransfer(
            tx_hash="",
            from_address="s",
            to_address="r",
            value_raw="1000000",
            block_number=1,
            timestamp=NOW_TS,
            token_symbol="USDT",
        )
        result = await checker._process_single_transaction(
            tx_no_hash, [USER1], ADDR1.lower(), []
        )
        assert result == 0

        tx_no_symbol = TokenTransfer(
            tx_hash="0x123",
            from_address="s",
            to_address="r",
            value_raw="1000000",
            block_number=1,
            timestamp=NOW_TS,
            token_symbol="",
        )
        result = await checker._process_single_transaction(
            tx_no_symbol, [USER1], ADDR1.lower(), []
        )
        assert result == 0


# --- Tests for Notification Deduplication ---


async def test_in_batch_dedup_same_tx_hash_one_notification_per_user(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Same tx_hash appearing twice in batch (e.g. USDT + USDC) yields one notification per user."""
    checker._spam_detection_enabled = False
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]

    same_hash = "0xabcd1234"
    tx_usdt = create_mock_tx(
        BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT, tx_hash=same_hash
    )
    tx_usdc = create_mock_tx(
        BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDC_CONTRACT, tx_hash=same_hash
    )
    batch_same_tx_twice = [tx_usdt, tx_usdc]

    await checker._process_address_transactions(
        ADDR1.lower(),
        batch_same_tx_twice,
        BLOCK_ADDR1_START,
        latest_block=BLOCK_ADDR1_START + 100,
    )

    # Deduped to one tx, so one notification per user
    mock_notifier.send_token_notification.assert_awaited_once()
    call_args = mock_notifier.send_token_notification.call_args[0]
    assert call_args[0] == USER1
    assert call_args[1].tx_hash == same_hash


async def test_notification_dedup_skips_duplicate_send(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Same (user_id, tx_hash) sent again is skipped when mark_notification_sent returns False."""
    checker._spam_detection_enabled = False
    mock_db_manager.get_recent_transactions.return_value = []
    # First call: newly inserted (True). Second call: already exists (False).
    mock_db_manager.mark_notification_sent.side_effect = [True, False]

    tx = create_mock_tx(
        BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT, tx_hash="0xunique99"
    )

    result1 = await checker._process_single_transaction(
        tx, [USER1], ADDR1.lower(), []
    )
    assert result1 == 1
    mock_notifier.send_token_notification.assert_awaited_once()

    result2 = await checker._process_single_transaction(
        tx, [USER1], ADDR1.lower(), []
    )
    assert result2 == 0
    # Still only one call total (second send suppressed by DB dedup)
    mock_notifier.send_token_notification.assert_awaited_once()


async def test_notification_dedup_allows_send_when_new(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_notifier: AsyncMock,
):
    """Notification is sent when mark_notification_sent returns True (first time)."""
    checker._spam_detection_enabled = False
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.mark_notification_sent.return_value = True

    tx = create_mock_tx(
        BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT, tx_hash="0xnew_tx"
    )

    result = await checker._process_single_transaction(
        tx, [USER1], ADDR1.lower(), []
    )
    assert result == 1
    mock_notifier.send_token_notification.assert_awaited_once()


async def test_notification_dedup_rollback_on_send_failure(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_notifier: AsyncMock,
):
    """When Telegram send fails, the dedup mark is deleted so next cycle retries.

    Without rollback, the DB entry would remain and the notification would be
    permanently suppressed even though it was never delivered.
    """
    checker._spam_detection_enabled = False
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.mark_notification_sent.return_value = True
    mock_notifier.send_token_notification.side_effect = Exception("Telegram timeout")

    tx = create_mock_tx(
        BLOCK_ADDR1_START + 1, "0xsender", ADDR1, USDT_CONTRACT, tx_hash="0xfailed_tx"
    )

    result = await checker._process_single_transaction(
        tx, [USER1], ADDR1.lower(), []
    )
    # No successful send — count must be 0
    assert result == 0
    # The mark must have been set…
    mock_db_manager.mark_notification_sent.assert_awaited_once_with(USER1, "0xfailed_tx")
    # …and then rolled back so the next cycle can retry
    mock_db_manager.delete_notification_sent.assert_awaited_once_with(USER1, "0xfailed_tx")


# --- Tests for Contract Age Caching ---


async def test_contract_age_blocks_caching(
    checker: TransactionChecker,
    mock_etherscan_client: AsyncMock,
):
    """Test that contract creation blocks are cached."""
    contract_address = "0xcontract123"
    current_block = 1000
    creation_block = 500

    mock_etherscan_client.get_contract_creation_block.return_value = creation_block

    # First call - should fetch from Etherscan
    age1 = await checker._get_contract_age_blocks(contract_address, current_block)
    assert age1 == 500  # 1000 - 500

    # Second call - should use cache
    age2 = await checker._get_contract_age_blocks(contract_address, current_block + 100)
    assert age2 == 600  # 1100 - 500

    # Etherscan should only be called once
    mock_etherscan_client.get_contract_creation_block.assert_awaited_once()


async def test_contract_age_blocks_error_cached_as_none(
    checker: TransactionChecker,
    mock_etherscan_client: AsyncMock,
):
    """Test that errors are cached to avoid repeated failed calls."""
    contract_address = "0xcontract456"

    mock_etherscan_client.get_contract_creation_block.side_effect = Exception("API Error")

    # First call - should attempt fetch and fail
    age1 = await checker._get_contract_age_blocks(contract_address, 1000)
    assert age1 == 0  # Default on error

    # Second call - should use cached None
    age2 = await checker._get_contract_age_blocks(contract_address, 1000)
    assert age2 == 0

    # Etherscan should only be called once
    mock_etherscan_client.get_contract_creation_block.assert_awaited_once()


async def test_contract_creation_cache_lru_eviction(
    checker: TransactionChecker,
):
    """Cache evicts least-recently-used entry once at capacity, not insertion order."""
    checker._contract_creation_cache_max_size = 3
    # Fill cache: order is [a, b, c] (a is oldest)
    checker._cache_contract_block("0xa", 100)
    checker._cache_contract_block("0xb", 200)
    checker._cache_contract_block("0xc", 300)
    assert list(checker._contract_creation_cache.keys()) == ["0xa", "0xb", "0xc"]

    # Touch 0xa via _get_contract_age_blocks so it becomes most-recently-used.
    # Order should now be [b, c, a].
    await checker._get_contract_age_blocks("0xa", 1000)
    assert list(checker._contract_creation_cache.keys()) == ["0xb", "0xc", "0xa"]

    # Insert a 4th entry. Under LRU the oldest (b) must be evicted, NOT a.
    checker._cache_contract_block("0xd", 400)
    keys = list(checker._contract_creation_cache.keys())
    assert keys == ["0xc", "0xa", "0xd"]
    assert "0xb" not in checker._contract_creation_cache
    assert "0xa" in checker._contract_creation_cache


def test_contract_creation_cache_update_existing_promotes(
    checker: TransactionChecker,
):
    """Updating an existing key promotes it to most-recently-used without growing size."""
    checker._contract_creation_cache_max_size = 3
    checker._cache_contract_block("0xa", 100)
    checker._cache_contract_block("0xb", 200)
    checker._cache_contract_block("0xc", 300)

    # Re-cache 0xa with a new value — should move to end, not duplicate.
    checker._cache_contract_block("0xa", 150)
    assert list(checker._contract_creation_cache.keys()) == ["0xb", "0xc", "0xa"]
    assert checker._contract_creation_cache["0xa"] == 150
    assert len(checker._contract_creation_cache) == 3


def test_contract_creation_cache_disabled_when_size_zero(
    checker: TransactionChecker,
):
    """Setting max size <= 0 disables the cache; inserts are a safe no-op.

    Without the guard, `popitem(last=False)` on an empty OrderedDict would
    raise KeyError and crash the bot on the first insert.
    """
    checker._contract_creation_cache_max_size = 0
    # Should not raise.
    checker._cache_contract_block("0xa", 100)
    checker._cache_contract_block("0xb", 200)
    assert len(checker._contract_creation_cache) == 0

    # Negative sizes behave the same.
    checker._contract_creation_cache_max_size = -1
    checker._cache_contract_block("0xc", 300)
    assert len(checker._contract_creation_cache) == 0


# --- DB notification deduplication ---


async def test_db_mark_notification_sent_first_insert(memory_db_manager):
    """mark_notification_sent returns True on first insert."""
    result = await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    assert result is True


async def test_db_mark_notification_sent_duplicate(memory_db_manager):
    """mark_notification_sent returns False for a duplicate (user_id, tx_hash)."""
    await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    result = await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    assert result is False


async def test_db_mark_notification_sent_different_users(memory_db_manager):
    """Different user_ids for the same tx_hash are independent records."""
    r1 = await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    r2 = await memory_db_manager.mark_notification_sent(2, "0xtxhash")
    assert r1 is True
    assert r2 is True


async def test_db_is_notification_sent(memory_db_manager):
    """is_notification_sent returns False before insert, True after."""
    assert await memory_db_manager.is_notification_sent(1, "0xtxhash") is False
    await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    assert await memory_db_manager.is_notification_sent(1, "0xtxhash") is True


async def test_db_delete_notification_sent(memory_db_manager):
    """delete_notification_sent removes the (user_id, tx_hash) entry so it can be re-inserted."""
    await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    assert await memory_db_manager.is_notification_sent(1, "0xtxhash") is True

    await memory_db_manager.delete_notification_sent(1, "0xtxhash")
    assert await memory_db_manager.is_notification_sent(1, "0xtxhash") is False

    # After deletion a fresh mark succeeds (returns True, not a duplicate)
    result = await memory_db_manager.mark_notification_sent(1, "0xtxhash")
    assert result is True


async def test_db_cleanup_old_notifications(memory_db_manager):
    """cleanup_old_notifications removes entries older than the cutoff."""
    import sqlite3

    # Insert a record with an old sent_at timestamp directly (ISO-8601 Z format)
    conn = sqlite3.connect(memory_db_manager.db_path)
    conn.execute(
        "INSERT INTO notification_sent (user_id, tx_hash, sent_at) VALUES (?, ?, ?)",
        (1, "0xold", "2000-01-01T00:00:00Z"),
    )
    conn.commit()
    conn.close()

    # Insert a fresh record via the normal path (uses schema default with Z suffix)
    await memory_db_manager.mark_notification_sent(2, "0xrecent")

    deleted = await memory_db_manager.cleanup_old_notifications(days=90)
    assert deleted == 1
    # Recent record must survive
    assert await memory_db_manager.is_notification_sent(2, "0xrecent") is True
    assert await memory_db_manager.is_notification_sent(1, "0xold") is False


async def test_db_notification_sent_at_format(memory_db_manager):
    """sent_at column uses ISO-8601 with Z suffix, not space-separated SQLite datetime."""
    import sqlite3

    await memory_db_manager.mark_notification_sent(1, "0xhash")

    conn = sqlite3.connect(memory_db_manager.db_path)
    row = conn.execute(
        "SELECT sent_at FROM notification_sent WHERE user_id = 1 AND tx_hash = '0xhash'"
    ).fetchone()
    conn.close()

    assert row is not None
    sent_at = row[0]
    # Must be 'YYYY-MM-DDTHH:MM:SSZ' (T separator, Z suffix) not space-separated
    assert "T" in sent_at, f"Expected T separator in sent_at, got: {sent_at!r}"
    assert sent_at.endswith("Z"), f"Expected Z suffix in sent_at, got: {sent_at!r}"
    assert " " not in sent_at, f"Unexpected space in sent_at, got: {sent_at!r}"


# --- Unknown token early return ---


async def test_process_unknown_token_returns_zero(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_notifier: AsyncMock,
):
    """_process_single_transaction returns 0 immediately for unknown token symbol."""
    tx = TokenTransfer(
        tx_hash="0xunknown_token_tx",
        from_address="0xsender",
        to_address=ADDR1,
        value_raw="1000000",
        block_number=1234,
        timestamp=NOW_TS,
        token_symbol="DAI",
    )

    result = await checker._process_single_transaction(
        tx, [USER1], ADDR1.lower(), []
    )

    assert result == 0
    mock_notifier.send_token_notification.assert_not_awaited()
    mock_db_manager.store_transaction.assert_not_awaited()


# --- Batch spam-enrichment pre-fetch tests ---


async def test_prefetch_eliminates_per_tx_sender_and_contract_calls(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """
    End-to-end check: for a batch of N txs from M unique senders,
    the checker makes exactly 1 bulk DB call and 1 bulk contract-creation call,
    and **zero** single-address fallback calls.
    """
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    # Batch mode is controlled by the presence of the bulk methods; make them
    # return deterministic data so we can assert over the per-tx path.
    mock_db_manager.get_known_senders.return_value = set()
    mock_etherscan_client.get_contract_creation_blocks.return_value = {
        "0xsender0000000000000000000000000000000001": 100,
        "0xsender0000000000000000000000000000000002": 200,
        "0xsender0000000000000000000000000000000003": 300,
    }

    senders = [
        "0xsender0000000000000000000000000000000001",
        "0xsender0000000000000000000000000000000002",
        "0xsender0000000000000000000000000000000003",
    ]
    batch = []
    for i, sender in enumerate(senders):
        tx = create_mock_tx(
            BLOCK_ADDR1_START + 1 + i,
            sender,
            ADDR1,
            USDT_CONTRACT,
            tx_hash=f"0xbatch{i:04d}",
        )
        batch.append(tx)

    await checker._send_notifications_for_batch(
        [USER1], batch, ADDR1.lower()
    )

    # Exactly one bulk DB call for known senders
    mock_db_manager.get_known_senders.assert_awaited_once()
    bulk_args = mock_db_manager.get_known_senders.await_args
    assert bulk_args.args[0] == ADDR1.lower()
    assert set(bulk_args.args[1]) == set(senders)

    # Exactly one bulk contract-creation call
    mock_etherscan_client.get_contract_creation_blocks.assert_awaited_once()
    creation_args = mock_etherscan_client.get_contract_creation_blocks.await_args
    assert set(creation_args.args[0]) == set(senders)

    # Per-tx fallback paths must NOT have been hit
    mock_db_manager.is_new_sender_address.assert_not_awaited()
    mock_etherscan_client.get_contract_creation_block.assert_not_awaited()

    # And a notification was sent for each tx
    assert mock_notifier.send_token_notification.await_count == 3


async def test_prefetch_marks_all_senders_known_as_not_new(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
):
    """When every sender is already known, none of the txs should be flagged as new."""
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    # Disable contract-age lookup noise by returning all None.
    mock_etherscan_client.get_contract_creation_blocks.return_value = {}

    sender = "0xsender0000000000000000000000000000000099"
    # Bulk DB reports the sender as known.
    mock_db_manager.get_known_senders.return_value = {sender}

    tx = create_mock_tx(
        BLOCK_ADDR1_START + 1, sender, ADDR1, USDT_CONTRACT, tx_hash="0xknown01"
    )

    # Spy on analyze_transaction to inspect the enriched metadata it receives.
    captured = {}
    real_analyze = checker._spam_detector.analyze_transaction

    def _capture(metadata, *args, **kwargs):
        captured["is_new_address"] = metadata.is_new_address
        return real_analyze(metadata, *args, **kwargs)

    checker._spam_detector.analyze_transaction = _capture  # type: ignore[method-assign]

    await checker._send_notifications_for_batch(
        [USER1], [tx], ADDR1.lower()
    )

    assert captured["is_new_address"] is False
    mock_db_manager.is_new_sender_address.assert_not_awaited()


async def test_prefetch_same_sender_twice_second_is_not_new(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
):
    """
    If the same sender appears twice in a batch, the first tx should see it as
    new and the second as known — matching pre-batching semantics, where
    store_transaction() mid-loop would flip the DB state between iterations.
    """
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_db_manager.get_known_senders.return_value = set()
    mock_etherscan_client.get_contract_creation_blocks.return_value = {}

    sender = "0xsender00000000000000000000000000000000ab"
    tx1 = create_mock_tx(
        BLOCK_ADDR1_START + 1, sender, ADDR1, USDT_CONTRACT, tx_hash="0xdup01"
    )
    tx2 = create_mock_tx(
        BLOCK_ADDR1_START + 2, sender, ADDR1, USDC_CONTRACT, tx_hash="0xdup02"
    )

    # Spy on analyze_transaction to capture is_new_address per call.
    observed: list[bool] = []
    real_analyze = checker._spam_detector.analyze_transaction

    def _capture(metadata, *args, **kwargs):
        observed.append(metadata.is_new_address)
        return real_analyze(metadata, *args, **kwargs)

    checker._spam_detector.analyze_transaction = _capture  # type: ignore[method-assign]

    await checker._send_notifications_for_batch(
        [USER1], [tx1, tx2], ADDR1.lower()
    )

    assert observed == [True, False]


async def test_prefetch_populates_contract_creation_cache(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
):
    """Bulk pre-fetch populates _contract_creation_cache with both hits and misses."""
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_db_manager.get_known_senders.return_value = set()

    hit_sender = "0xsender0000000000000000000000000000000501"
    miss_sender = "0xsender0000000000000000000000000000000502"
    mock_etherscan_client.get_contract_creation_blocks.return_value = {
        hit_sender: 12345,
        # miss_sender intentionally absent; checker should cache it as None.
    }

    tx1 = create_mock_tx(
        BLOCK_ADDR1_START + 1, hit_sender, ADDR1, USDT_CONTRACT, tx_hash="0xcache01"
    )
    tx2 = create_mock_tx(
        BLOCK_ADDR1_START + 2, miss_sender, ADDR1, USDT_CONTRACT, tx_hash="0xcache02"
    )

    await checker._send_notifications_for_batch(
        [USER1], [tx1, tx2], ADDR1.lower()
    )

    assert checker._contract_creation_cache[hit_sender] == 12345
    assert checker._contract_creation_cache[miss_sender] is None

    # Single-address fallback must not have been invoked at any point.
    mock_etherscan_client.get_contract_creation_block.assert_not_awaited()


async def test_prefetch_skips_already_cached_senders(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
):
    """Senders already in _contract_creation_cache are not re-queried in bulk."""
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_db_manager.get_known_senders.return_value = set()
    mock_etherscan_client.get_contract_creation_blocks.return_value = {}

    cached_sender = "0xsender00000000000000000000000000000006cc"
    fresh_sender = "0xsender00000000000000000000000000000006ff"
    # Pre-seed the cache for one of the two senders.
    checker._contract_creation_cache[cached_sender] = 999

    batch = []
    for i, s in enumerate([cached_sender, fresh_sender]):
        tx = create_mock_tx(
            BLOCK_ADDR1_START + 1 + i, s, ADDR1, USDT_CONTRACT,
            tx_hash=f"0xseeded{i}",
        )
        batch.append(tx)

    await checker._send_notifications_for_batch(
        [USER1], batch, ADDR1.lower()
    )

    mock_etherscan_client.get_contract_creation_blocks.assert_awaited_once()
    requested = mock_etherscan_client.get_contract_creation_blocks.await_args.args[0]
    assert cached_sender not in requested
    assert fresh_sender in requested


async def test_prefetch_skips_bulk_when_cache_smaller_than_batch(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    caplog,
):
    """
    If _contract_creation_cache_max_size < unique senders, pre-fetch is skipped
    and the per-tx fallback path is used instead, with a warning logged.
    """
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_db_manager.get_known_senders.return_value = set()
    mock_etherscan_client.get_contract_creation_block.return_value = None

    # Squeeze the cache so pre-fetch would overflow it.
    checker._contract_creation_cache_max_size = 1

    senders = [
        "0xsender0000000000000000000000000000000701",
        "0xsender0000000000000000000000000000000702",
        "0xsender0000000000000000000000000000000703",
    ]
    batch = []
    for i, s in enumerate(senders):
        tx = create_mock_tx(
            BLOCK_ADDR1_START + 1 + i, s, ADDR1, USDT_CONTRACT,
            tx_hash=f"0xsmall{i:02d}",
        )
        batch.append(tx)

    with caplog.at_level(logging.WARNING):
        await checker._send_notifications_for_batch(
            [USER1], batch, ADDR1.lower()
        )

    # Bulk path must be skipped...
    mock_etherscan_client.get_contract_creation_blocks.assert_not_awaited()
    # ...and a warning emitted.
    assert any("contract_creation_cache_size" in r.message for r in caplog.records)


async def test_prefetch_continues_when_bulk_db_call_fails(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
    caplog,
):
    """If get_known_senders raises, pre-fetch falls back to empty set and keeps running."""
    # Spam detection off so we don't couple this test to scoring details;
    # the point is the pipeline survives a bulk-DB failure without crashing.
    checker._spam_detection_enabled = False
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_db_manager.get_known_senders.side_effect = Exception("boom")
    mock_etherscan_client.get_contract_creation_blocks.return_value = {}

    tx = create_mock_tx(
        BLOCK_ADDR1_START + 1,
        "0xsender00000000000000000000000000000008ff",
        ADDR1,
        USDT_CONTRACT,
        tx_hash="0xfail01",
    )

    with caplog.at_level(logging.WARNING):
        await checker._send_notifications_for_batch(
            [USER1], [tx], ADDR1.lower()
        )

    # Notification still sent despite the bulk DB failure (spam off).
    mock_notifier.send_token_notification.assert_awaited_once()
    # Single-address DB fallback must NOT be used — the enrichment context
    # just treats every sender as "new" when the bulk call fails.
    mock_db_manager.is_new_sender_address.assert_not_awaited()
    assert any("Bulk known-senders" in r.message for r in caplog.records)


async def test_prefetch_continues_when_bulk_contract_call_fails(
    checker: TransactionChecker,
    mock_db_manager: AsyncMock,
    mock_etherscan_client: AsyncMock,
    mock_notifier: AsyncMock,
    caplog,
):
    """If get_contract_creation_blocks raises, pre-fetch logs and keeps running."""
    checker._spam_detection_enabled = False
    mock_db_manager.get_recent_transactions.return_value = []
    mock_db_manager.get_users_for_address.return_value = [USER1]
    mock_db_manager.get_known_senders.return_value = set()
    mock_etherscan_client.get_contract_creation_blocks.side_effect = Exception(
        "transport dead"
    )
    mock_etherscan_client.get_contract_creation_block.return_value = None

    sender = "0xsender0000000000000000000000000000000901"
    tx = create_mock_tx(
        BLOCK_ADDR1_START + 1, sender, ADDR1, USDT_CONTRACT, tx_hash="0xfail02"
    )

    with caplog.at_level(logging.WARNING):
        await checker._send_notifications_for_batch(
            [USER1], [tx], ADDR1.lower()
        )

    mock_notifier.send_token_notification.assert_awaited_once()
    assert any("Bulk contract-creation" in r.message for r in caplog.records)
