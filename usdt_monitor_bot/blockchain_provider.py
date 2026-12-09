"""Blockchain provider protocol, circuit breaker, and fallback chain."""

import logging
import time
from typing import Protocol, runtime_checkable

import aiohttp

from usdt_monitor_bot.etherscan import EtherscanError
from usdt_monitor_bot.token_transfer import TokenTransferBatch


class ProviderError(Exception):
    """Base class for fallback provider errors."""

    pass


class ProviderParseError(ProviderError):
    """The provider returned rows, and none of them parsed as a transfer."""

    pass


@runtime_checkable
class BlockchainProvider(Protocol):
    """Protocol satisfied by EtherscanClient and all fallback clients."""

    async def get_token_transactions(
        self,
        contract_address: str,
        address: str,
        start_block: int = 0,
        *,
        token_symbol: str = "",
    ) -> TokenTransferBatch: ...

    async def get_latest_block_number(self) -> int | None: ...

    async def get_contract_creation_block(
        self, contract_address: str
    ) -> int | None: ...

    async def get_contract_creation_blocks(
        self, contract_addresses: list[str]
    ) -> dict[str, int | None]:
        """Bulk variant of ``get_contract_creation_block``.

        Returns a mapping from lowercased address to creation block number, or
        None if the address is not a contract / lookup failed for that entry.
        Providers that lack native batch support should inherit the default
        loop implementation via :func:`default_get_contract_creation_blocks`.
        """
        ...

    async def close(self) -> None: ...


async def default_get_contract_creation_blocks(
    provider: BlockchainProvider, contract_addresses: list[str]
) -> dict[str, int | None]:
    """Fallback implementation for providers without a native batch endpoint.

    Loops ``get_contract_creation_block`` per address. Used by Blockscout and
    Moralis clients, whose upstream APIs only accept a single address per call.
    Exceptions from individual lookups are swallowed and recorded as ``None``,
    mirroring the existing per-address error handling.
    """
    result: dict[str, int | None] = {}
    for raw in contract_addresses:
        if not raw:
            continue
        addr = raw.lower()
        if addr in result:
            continue
        try:
            result[addr] = await provider.get_contract_creation_block(addr)
        except (TimeoutError, EtherscanError, ProviderError, aiohttp.ClientError) as e:
            logging.debug(
                f"default bulk contract-creation: {addr[:10]}... failed: {e}"
            )
            result[addr] = None
    return result


class ProviderCircuitBreaker:
    """Tracks per-provider failure state with cooldown-based recovery."""

    def __init__(
        self, name: str, failure_threshold: int, cooldown_seconds: float
    ) -> None:
        self._name = name
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._consecutive_failures = 0
        self._opened_at: float | None = None

    def is_available(self) -> bool:
        """True if the provider should be attempted (healthy or cooldown expired)."""
        if self._opened_at is None:
            return True
        return (time.monotonic() - self._opened_at) >= self._cooldown

    def is_recovering(self) -> bool:
        """True if circuit was opened and cooldown has since elapsed."""
        if self._opened_at is None:
            return False
        return (time.monotonic() - self._opened_at) >= self._cooldown

    def record_success(self) -> None:
        if self._opened_at is not None:
            elapsed = time.monotonic() - self._opened_at
            logging.info(f"Provider {self._name} recovered after {elapsed:.0f}s")
        self._consecutive_failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._consecutive_failures += 1
        if self._consecutive_failures >= self._threshold:
            if self._opened_at is None:
                logging.warning(
                    f"Provider {self._name} circuit opened after "
                    f"{self._consecutive_failures} consecutive failures"
                )
            self._opened_at = time.monotonic()


class WithFallback:
    """Composes a primary provider with ordered fallbacks and per-provider circuit breakers.

    On each call:
    - Tries providers in order, skipping those whose circuit is open.
    - On EtherscanError / ProviderError / aiohttp.ClientError / asyncio.TimeoutError:
      logs a WARNING, records a failure, tries the next provider.
    - If all providers fail or are unavailable: raises the last exception seen.
    """

    def __init__(
        self,
        primary: BlockchainProvider,
        fallbacks: list[BlockchainProvider],
        failure_threshold: int = 3,
        cooldown_seconds: float = 300.0,
    ) -> None:
        self._providers = [primary] + list(fallbacks)
        self._breakers = [
            ProviderCircuitBreaker(
                name=type(p).__name__,
                failure_threshold=failure_threshold,
                cooldown_seconds=cooldown_seconds,
            )
            for p in self._providers
        ]

    async def _call_with_fallback(self, method_name: str, *args, **kwargs):
        last_exc: Exception | None = None
        # strict=True: breakers list is built 1:1 from providers in __init__,
        # so a length mismatch would be a real bug worth surfacing immediately.
        for provider, breaker in zip(self._providers, self._breakers, strict=True):
            if not breaker.is_available():
                continue
            if breaker.is_recovering():
                logging.info(
                    f"Provider {type(provider).__name__} attempting recovery..."
                )
            try:
                result = await getattr(provider, method_name)(*args, **kwargs)
                # HTTP success with nothing parsed is still a provider failure.
                # Record it as one so the next provider in the chain is tried.
                if (
                    isinstance(result, TokenTransferBatch)
                    and result.dropped_count
                    and not result.transfers
                ):
                    raise ProviderParseError(
                        f"All {result.dropped_count} token transfer rows dropped"
                    )
                breaker.record_success()
                return result
            except (TimeoutError, EtherscanError, ProviderError, aiohttp.ClientError) as e:
                logging.warning(
                    f"Provider {type(provider).__name__} failed [{method_name}]: {e}"
                )
                breaker.record_failure()
                last_exc = e
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("All providers unavailable (all circuit breakers open)")

    async def get_token_transactions(
        self,
        contract_address: str,
        address: str,
        start_block: int = 0,
        *,
        token_symbol: str = "",
    ) -> TokenTransferBatch:
        return await self._call_with_fallback(
            "get_token_transactions",
            contract_address,
            address,
            start_block,
            token_symbol=token_symbol,
        )

    async def get_latest_block_number(self) -> int | None:
        return await self._call_with_fallback("get_latest_block_number")

    async def get_contract_creation_block(
        self, contract_address: str
    ) -> int | None:
        return await self._call_with_fallback(
            "get_contract_creation_block", contract_address
        )

    async def get_contract_creation_blocks(
        self, contract_addresses: list[str]
    ) -> dict[str, int | None]:
        """Bulk variant that falls back across providers on *transport* failure.

        Semantics:
        - Calls the first available provider's batch method with the full list.
        - A raised transport-level error (EtherscanError / ProviderError /
          aiohttp.ClientError / TimeoutError) trips the circuit breaker and
          fails over to the next provider, same as the single-address variant.
        - ``None`` entries in the returned mapping are treated as *authoritative*
          ("not a contract" / "not found") and are NOT re-queried against
          fallbacks. Re-querying would amplify the N+1 we are eliminating,
          because fallback providers loop per-address internally.
        """
        if not contract_addresses:
            return {}
        last_exc: Exception | None = None
        for provider, breaker in zip(self._providers, self._breakers, strict=True):
            if not breaker.is_available():
                continue
            if breaker.is_recovering():
                logging.info(
                    f"Provider {type(provider).__name__} attempting recovery..."
                )
            try:
                result = await provider.get_contract_creation_blocks(
                    contract_addresses
                )
                breaker.record_success()
                return result
            except (TimeoutError, EtherscanError, ProviderError, aiohttp.ClientError) as e:
                logging.warning(
                    f"Provider {type(provider).__name__} failed "
                    f"[get_contract_creation_blocks]: {e}"
                )
                breaker.record_failure()
                last_exc = e
        if last_exc is not None:
            raise last_exc
        raise RuntimeError("All providers unavailable (all circuit breakers open)")

    async def close(self) -> None:
        for provider in self._providers:
            await provider.close()
