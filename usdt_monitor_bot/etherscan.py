"""
Etherscan API client module.

Provides async client for interacting with the Etherscan API,
including transaction fetching and contract information retrieval.
"""

# Standard library
import asyncio
import logging
import time

# Third-party
import aiohttp
from aiohttp import ClientTimeout, TCPConnector
from tenacity import (
    before_sleep_log,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential,
)

# Local
from usdt_monitor_bot.config import BotConfig
from usdt_monitor_bot.constants import FAR_FUTURE_BLOCK, MAX_VALID_BLOCK_NUMBER
from usdt_monitor_bot.token_transfer import (
    TokenTransferBatch,
    parse_token_transfer_batch,
    result_list,
)

# Backwards-compatible alias. The canonical constant lives in
# usdt_monitor_bot.constants; kept here so existing imports (and tests)
# that reference etherscan._MAX_VALID_BLOCK_NUMBER keep working.
_MAX_VALID_BLOCK_NUMBER = MAX_VALID_BLOCK_NUMBER


class EtherscanError(Exception):
    """Base class for Etherscan API errors."""

    pass


class EtherscanRateLimitError(EtherscanError):
    """Raised when the Etherscan API rate limit is exceeded."""

    pass


def _check_rate_limit(data: dict) -> None:
    """Etherscan may return HTTP 200 with NOTOK and the limit in result."""
    for field in ("message", "result"):
        value = data.get(field)
        if isinstance(value, str):
            text = value.lower()
            if "rate" in text and "limit" in text:
                raise EtherscanRateLimitError(value)


class AdaptiveRateLimiter:
    """Adaptive rate limiter that adjusts delay based on rate limit responses.

    Increases delay when rate limits are hit and gradually decreases it
    when requests succeed, helping to maintain optimal request rate.
    """

    def __init__(
        self,
        initial_delay: float = 0.2,
        min_delay: float = 0.1,
        max_delay: float = 5.0,
        backoff_factor: float = 2.0,
        recovery_factor: float = 0.9,
        success_threshold: int = 10,
        recovery_cooldown: float = 30.0,
    ):
        """
        Args:
            initial_delay: Starting delay in seconds
            min_delay: Minimum delay in seconds
            max_delay: Maximum delay in seconds
            backoff_factor: Multiplier when rate limit is hit (e.g., 2.0 = double the delay)
            recovery_factor: Multiplier when request succeeds (e.g., 0.9 = reduce by 10%)
            success_threshold: Number of consecutive successes before reducing delay
            recovery_cooldown: Seconds to wait after rate limit before reducing delay
        """
        self._current_delay = initial_delay
        self._min_delay = min_delay
        self._max_delay = max_delay
        self._backoff_factor = backoff_factor
        self._recovery_factor = recovery_factor
        self._success_threshold = success_threshold
        self._recovery_cooldown = recovery_cooldown
        self._consecutive_successes = 0
        self._last_rate_limit_time = float("-inf")
        self._lock = asyncio.Lock()
        self._admission_lock = asyncio.Lock()
        self._last_start = float("-inf")

    async def wait(self) -> None:
        """Space request starts across all callers without locking network I/O."""
        async with self._admission_lock:
            while True:
                now = time.monotonic()
                # A response can increase the delay while this caller sleeps.
                since = max(self._last_start, self._last_rate_limit_time)
                remaining = self._current_delay - (now - since)
                if remaining <= 0:
                    self._last_start = now
                    return
                await asyncio.sleep(remaining)

    async def on_rate_limit(self) -> None:
        """Called when a rate limit error is encountered. Increases delay."""
        async with self._lock:
            self._current_delay = min(
                self._current_delay * self._backoff_factor, self._max_delay
            )
            self._consecutive_successes = 0
            self._last_rate_limit_time = time.monotonic()
            logging.info(f"Rate limit hit, delay={self._current_delay:.2f}s")

    async def on_success(self) -> None:
        """Called when a request succeeds. Gradually reduces delay if stable."""
        async with self._lock:
            self._consecutive_successes += 1

            # Only reduce delay after a threshold of consecutive successes
            # and if enough time has passed since last rate limit
            time_since_rate_limit = time.monotonic() - self._last_rate_limit_time
            if (
                self._consecutive_successes >= self._success_threshold
                and time_since_rate_limit > self._recovery_cooldown
            ):
                new_delay = max(
                    self._current_delay * self._recovery_factor, self._min_delay
                )
                if new_delay < self._current_delay:
                    logging.debug(
                        f"Delay reduced: {self._current_delay:.2f}s->{new_delay:.2f}s"
                    )
                    self._current_delay = new_delay
                    self._consecutive_successes = 0

    @property
    def current_delay(self) -> float:
        """Get the current delay in seconds."""
        return self._current_delay


class EtherscanClient:
    """Client for interacting with the Etherscan API."""

    # TCPConnector configuration constants
    MAX_TOTAL_CONNECTIONS = (
        3  # Maximum total connections (reduced from 10 to prevent FD exhaustion)
    )
    MAX_CONNECTIONS_PER_HOST = (
        2  # Maximum connections per host (reduced from 5 to prevent FD exhaustion)
    )
    DNS_CACHE_TTL_SECONDS = 300  # DNS cache TTL in seconds (5 minutes)

    def __init__(self, config: BotConfig):
        self._config = config
        self._base_url = config.etherscan_base_url
        self._api_key = config.etherscan_api_key
        self._timeout = ClientTimeout(total=30)  # 30 seconds timeout
        self._session = None
        self._connector = None  # Store connector reference for explicit cleanup
        self._session_lock = (
            asyncio.Lock()
        )  # Protect session creation from race conditions
        # Initialize adaptive rate limiter
        # Etherscan free tier: 3 requests/sec = minimum 0.34s between requests
        # Use 0.5s initial delay to stay safely under the limit
        initial_delay = max(config.etherscan_request_delay, 0.5)
        self._rate_limiter = AdaptiveRateLimiter(
            initial_delay=initial_delay,
            min_delay=config.rate_limiter_min_delay,
            max_delay=config.rate_limiter_max_delay,
            backoff_factor=config.rate_limiter_backoff_factor,
            recovery_factor=config.rate_limiter_recovery_factor,
            success_threshold=config.rate_limiter_success_threshold,
            recovery_cooldown=config.rate_limiter_recovery_cooldown,
        )
        logging.debug(f"EtherscanClient: delay={initial_delay}s")

    def _create_connector(self) -> TCPConnector:
        """Create a TCPConnector with configured limits to prevent file descriptor exhaustion.

        Returns:
            A configured TCPConnector instance.
        """
        # Create connector with strict limits to prevent file descriptor exhaustion.
        return TCPConnector(
            limit=self.MAX_TOTAL_CONNECTIONS,
            limit_per_host=self.MAX_CONNECTIONS_PER_HOST,
            ttl_dns_cache=self.DNS_CACHE_TTL_SECONDS,
        )

    def _create_session(self) -> aiohttp.ClientSession:
        """Create a ClientSession with configured timeout and connector.

        Returns:
            A configured ClientSession instance.
        """
        connector = self._create_connector()
        self._connector = connector  # Store reference for explicit cleanup
        return aiohttp.ClientSession(timeout=self._timeout, connector=connector)

    async def _close_session_and_connector(
        self,
        clear_session: bool = True,
        clear_connector: bool = True,
        session_sleep: float = 0.0,
        connector_sleep: float = 0.0,
    ) -> BaseException | None:
        """Close session and connector with robust exception handling.

        Ensures both session and connector are closed even if one raises
        BaseException (like asyncio.CancelledError). This prevents file
        descriptor leaks by ensuring connector cleanup always runs.

        Args:
            clear_session: If True, set self._session = None after closing
            clear_connector: If True, set self._connector = None after closing
            session_sleep: Seconds to wait after session.close() (default: 0.0)
            connector_sleep: Seconds to wait after connector.close() (default: 0.0)

        Returns:
            BaseException if one was raised during cleanup, None otherwise.
            Caller should re-raise this after all cleanup operations complete.
        """
        base_exception_to_reraise = None

        # Close session with robust exception handling
        if self._session:
            try:
                await self._session.close()
                if session_sleep > 0:
                    await asyncio.sleep(session_sleep)
            except (aiohttp.ClientError, RuntimeError) as e:
                logging.debug(f"Session close error: {e}")
            except Exception as e:
                logging.warning(f"Unexpected session close error: {e}", exc_info=True)
            except BaseException as e:
                # Store to re-raise after connector cleanup
                base_exception_to_reraise = e
            finally:
                if clear_session:
                    self._session = None

        # Explicitly close connector to ensure file descriptors are released
        # This must run even if session.close() raised BaseException
        if self._connector:
            try:
                await self._connector.close()
                if connector_sleep > 0:
                    await asyncio.sleep(connector_sleep)
            except (aiohttp.ClientError, RuntimeError) as e:
                logging.debug(f"Connector close error: {e}")
            except Exception as e:
                logging.warning(f"Unexpected connector close error: {e}", exc_info=True)
            except BaseException as e:
                # If connector also raises BaseException, prefer it
                # (connector cleanup is critical for FD release)
                base_exception_to_reraise = e
            finally:
                if clear_connector:
                    self._connector = None

        return base_exception_to_reraise

    async def _ensure_session(self):
        """Ensure a session exists, creating one if necessary.

        Thread-safe: Uses a lock to prevent race conditions when multiple
        coroutines try to create a session concurrently.
        """
        # Check if session exists outside the lock for better performance
        if self._session and not getattr(self._session, "closed", True):
            return

        # Acquire lock to prevent concurrent session creation
        async with self._session_lock:
            # Double-check pattern: another coroutine may have created the session
            # while we were waiting for the lock
            if not self._session or getattr(self._session, "closed", True):
                # Close old session and connector before creating new one
                # Don't clear session here (we'll replace it), but clear connector
                base_exception = await self._close_session_and_connector(
                    clear_session=False,
                    clear_connector=True,
                )

                # Re-raise BaseException after cleanup is complete
                if base_exception:
                    raise base_exception

                self._session = self._create_session()

    async def __aenter__(self):
        """Ensure a session exists when entering the context.

        Uses _ensure_session() to reuse existing valid sessions or create
        a new one if needed. This prevents resource leaks and ensures proper
        cleanup of old sessions/connectors when an instance is reused.
        """
        await self._ensure_session()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Close the session and connector when exiting the context.

        Delegates to close() to ensure consistent cleanup behavior with
        graceful shutdown delays and proper exception handling.
        """
        await self.close()

    async def _make_request_with_rate_limiting(self, request_func):
        """Make an API request with adaptive rate limiting.

        Args:
            request_func: Async function that makes the actual request

        Returns:
            The result from request_func

        Raises:
            EtherscanRateLimitError: If rate limit is hit (rate limiter is adapted)
            EtherscanError: For other API errors
        """
        # Wait for rate limiter before making request
        await self._rate_limiter.wait()

        try:
            result = await request_func()
            # Mark success - rate limiter will gradually reduce delay
            await self._rate_limiter.on_success()
            return result
        except EtherscanRateLimitError:
            # Adapt rate limiter when rate limit error is encountered
            await self._rate_limiter.on_rate_limit()
            raise

    # Etherscan free tier caps at 1,000 records per request (effective July 1, 2026,
    # reduced from 10,000). We use this as our page size and paginate automatically.
    _TOKEN_TX_PAGE_SIZE = 1000

    async def get_token_transactions(
        self,
        contract_address: str,
        address: str,
        start_block: int = 0,
        *,
        token_symbol: str = "",
    ) -> TokenTransferBatch:
        """
        Get token transactions for an address from a specific block number.

        Paginates automatically through all pages using a page size of
        _TOKEN_TX_PAGE_SIZE (1,000) to stay within Etherscan's free-tier limit.
        Page size is the raw API row count. Rows that fail parsing are dropped
        after pagination and do not shorten a page.

        The API may return duplicate transaction hashes: the same tx can appear
        in multiple token responses, or multiple transfer events for one token in
        a single tx. Callers should dedupe by hash if they need one record per tx.

        Args:
            contract_address: The token contract address
            address: The address to check transactions for
            start_block: The block number to start checking from
            token_symbol: Registry symbol for this contract. Not read from the payload.

        Returns:
            Parsed transfers and the highest in-range block seen in the payload.

        Raises:
            EtherscanRateLimitError: If the API rate limit is exceeded
            EtherscanError: For other API errors
        """
        await self._ensure_session()
        all_results: list[dict] = []
        page = 1
        while True:
            page_results = await self._get_token_transactions_page(
                contract_address, address, start_block, page
            )
            all_results.extend(page_results)
            if len(page_results) < self._TOKEN_TX_PAGE_SIZE:
                break
            page += 1
        return parse_token_transfer_batch(all_results, token_symbol)

    @retry(
        stop=stop_after_attempt(5),  # Attempt 5 times in total (1 initial + 4 retries)
        wait=wait_exponential(
            multiplier=1, min=1, max=10
        ),  # Waits 1s, 2s, 4s, 8s (max is 10 but won't be reached with 4 retries after first failure)
        retry=retry_if_exception_type(
            (EtherscanRateLimitError, aiohttp.ClientError, asyncio.TimeoutError)
        ),
        before_sleep=before_sleep_log(logging.getLogger(__name__), logging.INFO),
        reraise=True,  # Reraise the last exception if all retries fail
    )
    async def _get_token_transactions_page(
        self, contract_address: str, address: str, start_block: int, page: int
    ) -> list[dict]:
        """
        Fetch a single page of token transactions.

        Args:
            contract_address: The token contract address
            address: The address to check transactions for
            start_block: The block number to start checking from
            page: Page number (1-based)

        Returns:
            List of transaction dictionaries for this page

        Raises:
            EtherscanRateLimitError: If the API rate limit is exceeded
            EtherscanError: For other API errors
        """
        await self._ensure_session()

        params = {
            "chainid": "1",  # Ethereum mainnet - required for V2 API
            "module": "account",
            "action": "tokentx",
            "address": address,
            "contractaddress": contract_address,
            "startblock": start_block,
            "endblock": FAR_FUTURE_BLOCK,
            "page": page,
            "offset": self._TOKEN_TX_PAGE_SIZE,
            "sort": "asc",
            "apikey": self._api_key,
        }
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        async def _make_request():
            """Inner function to make the actual request."""
            async with session.get(self._base_url, params=params) as response:
                if response.status == 429:  # Too Many Requests
                    raise EtherscanRateLimitError("Rate limit exceeded")

                if response.status != 200:
                    # Don't retry on other client/server errors, raise immediately.
                    raise EtherscanError(
                        f"API request failed with status {response.status}"
                    )

                data = await response.json()

                # Etherscan API returns status '0' for errors, '1' for success.
                if data.get("status") != "1":
                    _check_rate_limit(data)
                    message = data.get("message", "Unknown error")
                    result = data.get("result", "")

                    # "No transactions found" is a normal terminal condition when
                    # paginating: the previous page was exactly full but there are
                    # no more records. Treat it as an empty page so the loop stops.
                    if message == "No transactions found":
                        return []

                    # Handle common "NOTOK" cases with more context
                    error_details = f"API error: {message}"
                    if message == "NOTOK":
                        # NOTOK can mean query timeout, invalid params, or other issues
                        # Include result string if available; omit internal addresses/blocks
                        if result and isinstance(result, str):
                            error_details = f"API error: {message} - {result}"
                        else:
                            error_details = (
                                f"API error: {message} (possible query timeout or invalid parameters)"
                            )

                    # For other API-level errors (e.g., "Invalid API Key"), raise a generic EtherscanError.
                    raise EtherscanError(error_details)

                rows = result_list(data)
                if rows is None:
                    raise EtherscanError("Token transfer result was not a list")
                return rows

        # The @retry decorator will handle ClientError and TimeoutError.
        # We only need to catch other exceptions like JSON decoding errors.
        try:
            return await self._make_request_with_rate_limiting(_make_request)
        except ValueError as e:  # Catches JSON decoding errors
            raise EtherscanError(f"Invalid JSON response: {e}") from e

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=5),
        retry=retry_if_exception_type(
            (EtherscanRateLimitError, aiohttp.ClientError, asyncio.TimeoutError)
        ),
        before_sleep=before_sleep_log(logging.getLogger(__name__), logging.INFO),
        reraise=True,
    )
    async def get_contract_creation_block(self, contract_address: str) -> int | None:
        """
        Get the block number where a contract was created.

        Args:
            contract_address: The contract address to check

        Returns:
            The block number where the contract was created, or None if not found/error

        Note:
            This uses Etherscan's "getcontractcreation" API which returns the creation
            transaction hash and block number directly.
        """
        await self._ensure_session()

        params = {
            "chainid": "1",
            "module": "contract",
            "action": "getcontractcreation",
            "contractaddresses": contract_address,
            "apikey": self._api_key,
        }
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        async def _make_request():
            """Inner function to make the actual request."""
            async with session.get(self._base_url, params=params) as response:
                if response.status == 429:
                    raise EtherscanRateLimitError("Rate limit exceeded")

                if response.status != 200:
                    logging.debug(f"Contract creation API status={response.status}")
                    return None

                data = await response.json()

                if data.get("status") != "1":
                    _check_rate_limit(data)
                    # Contract might not exist or API error
                    return None

                result = data.get("result", [])
                if not result or not isinstance(result, list) or len(result) == 0:
                    return None

                # Get the creation block number directly from the result
                creation_info = result[0]
                block_number = creation_info.get("blockNumber")

                if block_number:
                    try:
                        parsed = int(block_number)
                        if not (0 < parsed <= MAX_VALID_BLOCK_NUMBER):
                            logging.warning(f"Contract creation block out of range: {parsed}")
                            return None
                        return parsed
                    except (ValueError, TypeError):
                        logging.debug(f"Invalid block number: {block_number}")
                        return None

                return None

        try:
            return await self._make_request_with_rate_limiting(_make_request)
        except EtherscanRateLimitError:
            logging.debug(f"Rate limited: contract creation {contract_address[:10]}...")
            return None
        except (TimeoutError, ValueError, aiohttp.ClientError) as e:
            logging.debug(f"Contract creation error {contract_address[:10]}...: {e}")
            return None

    # Etherscan's getcontractcreation endpoint accepts a comma-separated
    # `contractaddresses` list of up to 5 addresses per call. We chunk at this
    # cap and issue one HTTP request per chunk.
    _CONTRACT_CREATION_BATCH_SIZE = 5

    async def get_contract_creation_blocks(
        self, contract_addresses: list[str]
    ) -> dict[str, int | None]:
        """Batch variant of :meth:`get_contract_creation_block`.

        Chunks the input list into groups of up to ``_CONTRACT_CREATION_BATCH_SIZE``
        addresses, issues one ``getcontractcreation`` request per chunk, and
        merges the results into a dict keyed by lowercased address.

        Addresses absent from the API response are mapped to ``None``
        (treated as "not a contract" or not found).

        On per-chunk *transport* failure, the chunk degrades gracefully to
        single-address calls so one bad address cannot black-hole the other
        four. Rate-limit errors inside the chunk are propagated upward, so
        the @retry layer around the outer call can handle them uniformly.

        Args:
            contract_addresses: Candidate contract addresses. Duplicates and
                falsy entries are ignored.

        Returns:
            Dict mapping lowercased address -> creation block number or None.
        """
        if not contract_addresses:
            return {}

        # Deduplicate + lowercase, preserving order for deterministic chunking.
        unique: list[str] = []
        seen: set[str] = set()
        for raw in contract_addresses:
            if not raw:
                continue
            lower = raw.lower()
            if lower in seen:
                continue
            seen.add(lower)
            unique.append(lower)
        if not unique:
            return {}

        await self._ensure_session()
        result: dict[str, int | None] = {}
        chunk_size = self._CONTRACT_CREATION_BATCH_SIZE
        for i in range(0, len(unique), chunk_size):
            chunk = unique[i : i + chunk_size]
            try:
                chunk_result = await self._fetch_contract_creation_chunk(chunk)
            except (TimeoutError, aiohttp.ClientError, EtherscanError) as e:
                # Per-chunk failure: fall back to single-address calls so one
                # bad address in the chunk cannot poison the other four. The
                # single-address method already swallows its own errors and
                # returns None.
                logging.debug(
                    f"Batch contract-creation chunk failed ({len(chunk)} addrs): "
                    f"{e}; falling back to per-address"
                )
                chunk_result = {}
                for addr in chunk:
                    chunk_result[addr] = await self.get_contract_creation_block(addr)
            # Ensure every requested address in this chunk has an entry, even
            # if the API omitted it. Absent == None.
            for addr in chunk:
                result.setdefault(addr, chunk_result.get(addr))
        return result

    async def _fetch_contract_creation_chunk(
        self, chunk: list[str]
    ) -> dict[str, int | None]:
        """Fetch a single chunk of up to 5 contract creation records.

        Returns a dict mapping lowercased address -> creation block number.
        Missing addresses are not added to the dict (caller fills in None).
        """
        params = {
            "chainid": "1",
            "module": "contract",
            "action": "getcontractcreation",
            "contractaddresses": ",".join(chunk),
            "apikey": self._api_key,
        }
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        async def _make_request() -> dict[str, int | None]:
            async with session.get(self._base_url, params=params) as response:
                if response.status == 429:
                    raise EtherscanRateLimitError("Rate limit exceeded")
                if response.status != 200:
                    logging.debug(
                        f"Batch contract creation API status={response.status}"
                    )
                    return {}
                data = await response.json()
                if data.get("status") != "1":
                    _check_rate_limit(data)
                    return {}
                result_list = data.get("result", [])
                if not isinstance(result_list, list):
                    return {}
                parsed: dict[str, int | None] = {}
                for entry in result_list:
                    if not isinstance(entry, dict):
                        continue
                    addr = (entry.get("contractAddress") or "").lower()
                    if not addr:
                        continue
                    block_number = entry.get("blockNumber")
                    if block_number is None:
                        parsed[addr] = None
                        continue
                    try:
                        parsed_block = int(block_number)
                        if not (0 < parsed_block <= _MAX_VALID_BLOCK_NUMBER):
                            logging.warning(
                                f"Contract creation block out of range: {parsed_block}"
                            )
                            parsed[addr] = None
                        else:
                            parsed[addr] = parsed_block
                    except (ValueError, TypeError):
                        logging.debug(f"Invalid block number: {block_number}")
                        parsed[addr] = None
                return parsed

        try:
            return await self._make_request_with_rate_limiting(_make_request)
        except EtherscanRateLimitError:
            logging.debug(
                f"Rate limited: batch contract creation ({len(chunk)} addrs)"
            )
            return {}
        except ValueError as e:  # JSON decoding error
            raise EtherscanError(f"Invalid JSON response: {e}") from e

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=5),
        retry=retry_if_exception_type(
            (EtherscanRateLimitError, aiohttp.ClientError, asyncio.TimeoutError)
        ),
        before_sleep=before_sleep_log(logging.getLogger(__name__), logging.INFO),
        reraise=True,
    )
    async def get_latest_block_number(self) -> int | None:
        """
        Get the latest block number from Ethereum mainnet.

        Returns:
            The latest block number, or None if unable to fetch
        """
        await self._ensure_session()

        params = {
            "chainid": "1",
            "module": "proxy",
            "action": "eth_blockNumber",
            "apikey": self._api_key,
        }
        session = self._session
        if session is None:
            raise RuntimeError("HTTP session not initialized")

        async def _make_request():
            """Inner function to make the actual request."""
            async with session.get(self._base_url, params=params) as response:
                if response.status == 429:
                    raise EtherscanRateLimitError("Rate limit exceeded")

                if response.status != 200:
                    logging.debug(f"Latest block API status={response.status}")
                    return None

                data = await response.json()

                _check_rate_limit(data)
                # Proxy endpoints use JSON-RPC format, not standard Etherscan API format
                # Check for JSON-RPC error first
                if "error" in data:
                    error = data.get("error", {})
                    logging.debug(
                        f"Latest block RPC error: {error.get('message', 'unknown')}"
                    )
                    return None

                # Check for result in JSON-RPC format
                result = data.get("result", "")
                if result:
                    # Validate that result is a hex string
                    if not isinstance(result, str) or not result.startswith("0x"):
                        logging.debug(f"Invalid block format: {result}")
                        return None

                    # Validate hex string contains only valid hex characters
                    hex_part = result[2:]
                    if not hex_part or not all(
                        c in "0123456789abcdefABCDEF" for c in hex_part
                    ):
                        logging.debug(f"Invalid hex in block: {result}")
                        return None

                    try:
                        block_number = int(result, 16)
                        if not (0 < block_number <= MAX_VALID_BLOCK_NUMBER):
                            logging.warning(f"Latest block out of range: {block_number}")
                            return None
                        logging.debug(f"Latest block: {block_number}")
                        return block_number
                    except (ValueError, TypeError) as e:
                        logging.debug(f"Block parse error: {e}")
                        return None

                logging.debug("Empty latest block response")
                return None

        try:
            return await self._make_request_with_rate_limiting(_make_request)
        except (TimeoutError, ValueError, aiohttp.ClientError) as e:
            logging.debug(f"Latest block fetch error: {e}")
            return None
        # EtherscanRateLimitError is handled by @retry decorator
        # If all retries fail, it will be reraised (reraise=True)
        # We don't catch it here to allow retry mechanism to work

    async def close(self):
        """Close the session and connector if they exist.

        Explicitly closes both session and connector to ensure file descriptors
        are released. Uses try/finally to ensure cleanup happens even if
        exceptions are raised during close operations.
        """
        base_exception = await self._close_session_and_connector(
            clear_session=True,
            clear_connector=True,
            session_sleep=0.1,  # Brief wait for graceful connection cleanup
            connector_sleep=0.1,  # Additional wait for connector cleanup
        )

        # Re-raise BaseException after cleanup is complete
        if base_exception:
            raise base_exception
