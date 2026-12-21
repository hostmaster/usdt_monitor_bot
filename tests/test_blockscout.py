# tests/test_blockscout.py
"""Unit tests for BlockscoutClient."""
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest

from tests.conftest import make_json_session_mock
from usdt_monitor_bot.blockscout import BlockscoutClient, BlockscoutError

CONTRACT = "0xdac17f958d2ee523a2206206994597c13d831ec7"
ADDRESS = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"


@pytest.fixture
def mock_config():
    config = MagicMock()
    config.blockscout_base_url = "https://api.blockscout.com/1/api"
    config.blockscout_api_key = None
    return config


# --- get_token_transactions ---


async def test_get_token_transactions_success(mock_config, monkeypatch):
    sample_tx = {
        "blockNumber": "19000000",
        "timeStamp": "1678886400",
        "hash": "0xtx1",
        "from": "0xsender",
        "to": ADDRESS,
        "value": "1000000",
        "contractAddress": CONTRACT,
        "tokenSymbol": "USDT",
        "tokenDecimal": "6",
    }
    mock_session = make_json_session_mock({"status": "1", "message": "OK", "result": [sample_tx]})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_token_transactions(CONTRACT, ADDRESS, start_block=0)

    assert len(result.transfers) == 1
    assert result.transfers[0].tx_hash == "0xtx1"
    assert result.transfers[0].block_number == 19000000
    assert result.transfers[0].value_raw == "1000000"


@pytest.mark.parametrize("message", ["No transactions found", "No token transfers found"])
async def test_get_token_transactions_empty(mock_config, message):
    mock_session = make_json_session_mock(
        {"status": "0", "message": message, "result": []}
    )
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    client._rate_limiter.on_success = AsyncMock()
    result = await client.get_token_transactions(CONTRACT, ADDRESS)
    assert result.transfers == []
    client._rate_limiter.on_success.assert_awaited_once()


async def test_get_token_transactions_missing_result_raises(mock_config):
    mock_session = make_json_session_mock({"status": "1", "message": "OK"})
    client = BlockscoutClient(mock_config)
    client._session = mock_session
    client._rate_limiter.on_success = AsyncMock()

    with pytest.raises(BlockscoutError, match="result was not a list"):
        await client.get_token_transactions(CONTRACT, ADDRESS)
    client._rate_limiter.on_success.assert_not_awaited()


async def test_get_token_transactions_api_error(mock_config):
    mock_session = make_json_session_mock({"status": "0", "message": "Invalid address"})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    with pytest.raises(BlockscoutError, match="API error"):
        await client.get_token_transactions(CONTRACT, ADDRESS)


async def test_get_token_transactions_http_429(mock_config):
    mock_session = make_json_session_mock({}, status=429)
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    client._rate_limiter.on_success = AsyncMock()
    with pytest.raises(BlockscoutError, match="Rate limit"):
        await client.get_token_transactions(CONTRACT, ADDRESS)
    client._rate_limiter.on_success.assert_not_awaited()


async def test_get_token_transactions_http_500(mock_config):
    mock_session = make_json_session_mock({}, status=500)
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    with pytest.raises(BlockscoutError, match="status 500"):
        await client.get_token_transactions(CONTRACT, ADDRESS)


async def test_get_token_transactions_network_error(mock_config):
    mock_response = AsyncMock(spec=aiohttp.ClientResponse)
    mock_response.status = 200
    mock_response.json = AsyncMock(side_effect=aiohttp.ClientConnectionError("network"))

    mock_cm = AsyncMock()
    mock_cm.__aenter__ = AsyncMock(return_value=mock_response)
    mock_cm.__aexit__ = AsyncMock(return_value=None)

    mock_session = MagicMock(spec=aiohttp.ClientSession)
    mock_session.get = MagicMock(return_value=mock_cm)
    mock_session.closed = False

    client = BlockscoutClient(mock_config)
    client._session = mock_session

    with pytest.raises(aiohttp.ClientConnectionError):
        await client.get_token_transactions(CONTRACT, ADDRESS)


# --- get_latest_block_number ---


async def test_get_latest_block_number_success(mock_config):
    mock_session = make_json_session_mock({"result": "0x1234567"})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_latest_block_number()
    assert result == 0x1234567
    assert mock_session.get.call_args.kwargs["params"] == {
        "module": "block", "action": "eth_block_number"
    }


async def test_get_latest_block_number_returns_none_on_error_status(mock_config):
    mock_session = make_json_session_mock({}, status=500)
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_latest_block_number()
    assert result is None


async def test_get_latest_block_number_returns_none_on_rpc_error(mock_config):
    mock_session = make_json_session_mock({"error": {"message": "rate limit"}})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_latest_block_number()
    assert result is None


# --- get_contract_creation_block ---


async def test_get_contract_creation_block_success(mock_config):
    mock_session = make_json_session_mock({
        "status": "1",
        "result": [{"contractAddress": CONTRACT, "blockNumber": "12345678"}],
    })
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_contract_creation_block(CONTRACT)
    assert result == 12345678
    assert mock_session.get.call_args.args[0] == mock_config.blockscout_base_url
    assert mock_session.get.call_args.kwargs["params"] == {
        "module": "contract", "action": "getcontractcreation", "contractaddresses": CONTRACT
    }


@pytest.mark.parametrize("rows", [
    [], [None], [{"contractAddress": ADDRESS, "blockNumber": "12"}],
    [{"contractAddress": CONTRACT, "blockNumber": "-1"}],
])
async def test_reject_invalid_contract_creation_results(mock_config, rows):
    client = BlockscoutClient(mock_config)
    client._session = make_json_session_mock({"status": "1", "result": rows})
    assert await client.get_contract_creation_block(CONTRACT) is None


async def test_get_contract_creation_block_missing_field(mock_config):
    mock_session = make_json_session_mock({"some_other_field": "value"})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_contract_creation_block(CONTRACT)
    assert result is None


async def test_get_contract_creation_block_non_200(mock_config):
    mock_session = make_json_session_mock({}, status=404)
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    result = await client.get_contract_creation_block(CONTRACT)
    assert result is None


# --- get_contract_creation_blocks (bulk loops single-address) ---


async def test_get_contract_creation_blocks_loops_single_address(mock_config):
    """The bulk method isolates individual address lookups.

    Verifies that ``get_contract_creation_blocks`` invokes the single-address
    method once per input and merges the results into a dict keyed by
    lowercased address.
    """
    addrs = [
        "0xAa" + "0" * 38,
        "0xBb" + "0" * 38,
        "0xCc" + "0" * 38,
    ]
    client = BlockscoutClient(mock_config)
    # Patch the single-address method so the test does not depend on HTTP.
    client.get_contract_creation_block = AsyncMock(
        side_effect=[100, None, 300]
    )

    result = await client.get_contract_creation_blocks(addrs)
    assert result == {
        addrs[0].lower(): 100,
        addrs[1].lower(): None,
        addrs[2].lower(): 300,
    }
    assert client.get_contract_creation_block.await_count == 3


async def test_get_contract_creation_blocks_deduplicates(mock_config):
    """Duplicate addresses in the input should only be fetched once."""
    addr = "0xabcabcabcabcabcabcabcabcabcabcabcabcabca"
    client = BlockscoutClient(mock_config)
    client.get_contract_creation_block = AsyncMock(return_value=42)

    result = await client.get_contract_creation_blocks(
        [addr, addr.upper(), addr]
    )
    assert result == {addr: 42}
    assert client.get_contract_creation_block.await_count == 1


async def test_get_contract_creation_blocks_swallows_per_address_errors(
    mock_config,
):
    """Errors from individual lookups are swallowed and recorded as None."""
    addrs = ["0x" + "a" * 40, "0x" + "b" * 40]
    client = BlockscoutClient(mock_config)
    client.get_contract_creation_block = AsyncMock(
        side_effect=[aiohttp.ClientError("down"), 7]
    )

    result = await client.get_contract_creation_blocks(addrs)
    assert result == {addrs[0]: None, addrs[1]: 7}


# --- API key handling ---


async def test_api_key_included_in_token_tx_params(mock_config):
    mock_config.blockscout_api_key = "mykey123"
    mock_session = make_json_session_mock({"status": "1", "message": "OK", "result": []})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    await client.get_token_transactions(CONTRACT, ADDRESS)

    call_kwargs = mock_session.get.call_args[1]
    assert call_kwargs["params"]["apikey"] == "mykey123"


async def test_api_key_excluded_when_not_set(mock_config):
    mock_config.blockscout_api_key = None
    mock_session = make_json_session_mock({"status": "1", "message": "OK", "result": []})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    await client.get_token_transactions(CONTRACT, ADDRESS)

    call_kwargs = mock_session.get.call_args[1]
    assert "apikey" not in call_kwargs["params"]


async def test_api_key_included_in_latest_block_params(mock_config):
    mock_config.blockscout_api_key = "mykey123"
    mock_session = make_json_session_mock({"result": "0x1234567"})
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    await client.get_latest_block_number()

    call_kwargs = mock_session.get.call_args[1]
    assert call_kwargs["params"]["apikey"] == "mykey123"


async def test_api_key_included_in_contract_creation_params(mock_config):
    mock_config.blockscout_api_key = "mykey123"
    mock_session = make_json_session_mock({
        "status": "1",
        "result": [{"contractAddress": CONTRACT, "blockNumber": "12345678"}],
    })
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    await client.get_contract_creation_block(CONTRACT)

    call_kwargs = mock_session.get.call_args[1]
    assert call_kwargs["params"]["apikey"] == "mykey123"


# --- close ---


async def test_close_clears_session(mock_config):
    mock_session = MagicMock(spec=aiohttp.ClientSession)
    mock_session.close = AsyncMock()
    client = BlockscoutClient(mock_config)
    client._session = mock_session

    await client.close()

    mock_session.close.assert_awaited_once()
    assert client._session is None
