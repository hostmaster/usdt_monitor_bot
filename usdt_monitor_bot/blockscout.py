"""Blockscout API client — Etherscan-compatible fallback provider."""

import asyncio
import logging

import aiohttp
from aiohttp import ClientTimeout, TCPConnector

from usdt_monitor_bot.blockchain_provider import (
    ProviderError,
    default_get_contract_creation_blocks,
)
from usdt_monitor_bot.config import BotConfig
from usdt_monitor_bot.constants import FAR_FUTURE_BLOCK, MAX_VALID_BLOCK_NUMBER
from usdt_monitor_bot.etherscan import AdaptiveRateLimiter
from usdt_monitor_bot.token_transfer import (
    TokenTransferBatch,
    parse_token_transfer_batch,
    result_list,
)


class BlockscoutError(ProviderError):
    """Raised when the Blockscout API returns an error."""

    pass


class BlockscoutClient:
    """Etherscan-compatible client for the Blockscout API.

    Uses Blockscout's Ethereum module/action API for all lookups.

    No tenacity retries — retries are handled by WithFallback.
    """

    MAX_TOTAL_CONNECTIONS = 3
    MAX_CONNECTIONS_PER_HOST = 2
    DNS_CACHE_TTL_SECONDS = 300

    def __init__(self, config: BotConfig) -> None:
        self._base_url = config.blockscout_base_url
        self._api_key: str | None = config.blockscout_api_key or None
        self._timeout = ClientTimeout(total=30)
        self._session: aiohttp.ClientSession | None = None
        self._connector: TCPConnector | None = None
        self._session_lock = asyncio.Lock()
        self._rate_limiter = AdaptiveRateLimiter(
            initial_delay=0.2,
            min_delay=0.1,
            max_delay=5.0,
        )

    def _create_session(self) -> aiohttp.ClientSession:
        self._connector = TCPConnector(
            limit=self.MAX_TOTAL_CONNECTIONS,
            limit_per_host=self.MAX_CONNECTIONS_PER_HOST,
            ttl_dns_cache=self.DNS_CACHE_TTL_SECONDS,
        )
        return aiohttp.ClientSession(timeout=self._timeout, connector=self._connector)

    async def _ensure_session(self) -> None:
        if self._session and not getattr(self._session, "closed", True):
            return
        async with self._session_lock:
            if not self._session or getattr(self._session, "closed", True):
                if self._connector:
                    try:
                        await self._connector.close()
                    except Exception as e:
                        logging.debug(f"BlockscoutClient old connector close error: {e}")
                    self._connector = None
                self._session = self._create_session()

    async def get_token_transactions(
        self,
        contract_address: str,
        address: str,
        start_block: int = 0,
        *,
        token_symbol: str = "",
    ) -> TokenTransferBatch:
        await self._ensure_session()
        await self._rate_limiter.wait()

        params = {
            "module": "account",
            "action": "tokentx",
            "address": address,
            "contractaddress": contract_address,
            "startblock": start_block,
            "endblock": FAR_FUTURE_BLOCK,
            "sort": "asc",
        }
        if self._api_key:
            params["apikey"] = self._api_key
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        try:
            async with session.get(self._base_url, params=params) as response:
                if response.status == 429:
                    raise BlockscoutError("Rate limit exceeded")
                if response.status != 200:
                    raise BlockscoutError(
                        f"API request failed with status {response.status}"
                    )
                data = await response.json(content_type=None)
                if not isinstance(data, dict):
                    raise BlockscoutError("Invalid token transfer response")
                if data.get("status") != "1":
                    message = data.get("message", "Unknown error")
                    if (
                        data.get("status") == "0"
                        and message in ("No transactions found", "No token transfers found")
                        and result_list(data) == []
                    ):
                        await self._rate_limiter.on_success()
                        return TokenTransferBatch(transfers=[], max_block_seen=0)
                    raise BlockscoutError(f"API error: {message}")
                rows = result_list(data)
                if rows is None:
                    raise BlockscoutError("Token transfer result was not a list")
                await self._rate_limiter.on_success()
                return parse_token_transfer_batch(rows, token_symbol)
        except ValueError as e:
            raise BlockscoutError(f"Invalid JSON response: {e}") from e

    async def get_latest_block_number(self) -> int | None:
        await self._ensure_session()
        await self._rate_limiter.wait()

        params: dict = {"module": "block", "action": "eth_block_number"}
        if self._api_key:
            params["apikey"] = self._api_key
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        try:
            async with session.get(self._base_url, params=params) as response:
                if response.status != 200:
                    return None
                data = await response.json(content_type=None)
                if not isinstance(data, dict) or "error" in data:
                    return None
                result = data.get("result", "")
                if not isinstance(result, str) or not result.startswith("0x"):
                    return None
                block_number = int(result, 16)
                if not (0 < block_number <= MAX_VALID_BLOCK_NUMBER):
                    return None
                await self._rate_limiter.on_success()
                return block_number
        except (ValueError, TypeError):
            return None

    async def get_contract_creation_blocks(
        self, contract_addresses: list[str]
    ) -> dict[str, int | None]:
        """Isolate failures to the individual contract being queried."""
        return await default_get_contract_creation_blocks(self, contract_addresses)

    async def get_contract_creation_block(
        self, contract_address: str
    ) -> int | None:
        await self._ensure_session()
        await self._rate_limiter.wait()

        params = {
            "module": "contract",
            "action": "getcontractcreation",
            "contractaddresses": contract_address,
        }
        if self._api_key:
            params["apikey"] = self._api_key
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        try:
            async with session.get(self._base_url, params=params) as response:
                if response.status != 200:
                    return None
                data = await response.json(content_type=None)
                rows = result_list(data)
                if not rows or data.get("status") != "1":
                    return None
                row = rows[0]
                if not isinstance(row, dict):
                    return None
                address = row.get("contractAddress")
                if not isinstance(address, str) or address.lower() != contract_address.lower():
                    return None
                parsed = int(row["blockNumber"])
                if not (0 < parsed <= MAX_VALID_BLOCK_NUMBER):
                    return None
                await self._rate_limiter.on_success()
                return parsed
        except (ValueError, TypeError, KeyError):
            return None

    async def close(self) -> None:
        if self._session:
            try:
                await self._session.close()
            except Exception as e:
                logging.debug(f"BlockscoutClient session close error: {e}")
            finally:
                self._session = None
        if self._connector:
            try:
                await self._connector.close()
            except Exception as e:
                logging.debug(f"BlockscoutClient connector close error: {e}")
            finally:
                self._connector = None
