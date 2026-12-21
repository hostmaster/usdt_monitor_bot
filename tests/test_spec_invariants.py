"""Locks behavior that used to live only in agent-facing markdown.

These checks are the executable form of command defaults, spam env
overrides, fallback retry ownership, and notification dedup identity.
"""

from pathlib import Path

from usdt_monitor_bot.config import (
    REQUIRED_ENV_VARS,
    SPAM_FLOAT_ENV_KEYS,
    SPAM_INT_ENV_KEYS,
    BotConfig,
    load_config,
)
from usdt_monitor_bot.etherscan import EtherscanClient
from usdt_monitor_bot.spam_detector import SpamDetector

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "usdt_monitor_bot"


def _source(name: str) -> str:
    return (PACKAGE / name).read_text()


def test_required_env_and_botconfig_defaults():
    assert REQUIRED_ENV_VARS == ("TELEGRAM_BOT_TOKEN", "ETHERSCAN_API_KEY")
    cfg = BotConfig(telegram_bot_token="t", etherscan_api_key="k")
    assert cfg.check_interval_seconds == 60
    assert cfg.max_transaction_age_days == 7
    assert cfg.max_transactions_per_check == 10
    assert cfg.verbose_logging is False
    assert cfg.spam_detection_debug is False
    assert cfg.blockscout_enabled is False
    assert cfg.blockscout_base_url == "https://api.blockscout.com/1/api"
    assert cfg.blockscout_api_key is None
    assert cfg.moralis_api_key is None
    assert cfg.fallback_failure_threshold == 3
    assert cfg.fallback_cooldown_seconds == 300.0
    assert cfg.rate_limiter_backoff_factor == 2.5
    assert cfg.rate_limiter_recovery_factor == 0.95
    assert cfg.rate_limiter_success_threshold == 20
    assert cfg.rate_limiter_recovery_cooldown == 30.0
    assert cfg.contract_creation_cache_size == 1_000
    usdt = cfg.get_token_config("USDT")
    usdc = cfg.get_token_config("USDC")
    assert usdt is not None and usdt.decimals == 6
    assert usdt.contract_address == "0xdAC17F958D2ee523a2206206994597C13D831ec7"
    assert usdc is not None and usdc.decimals == 6
    assert usdc.contract_address == "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"


def test_blockscout_auth_and_custom_endpoint(monkeypatch):
    monkeypatch.setattr("usdt_monitor_bot.config.load_dotenv", lambda: None)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("ETHERSCAN_API_KEY", "k")
    for key in ("BLOCKSCOUT_API_KEY", "BLOCKSCOUT_BASE_URL", "BLOCKSCOUT_ENABLED"):
        monkeypatch.delenv(key, raising=False)

    assert not load_config().blockscout_enabled
    monkeypatch.setenv("BLOCKSCOUT_BASE_URL", "https://example.org/api")
    assert load_config().blockscout_enabled
    monkeypatch.delenv("BLOCKSCOUT_BASE_URL")
    monkeypatch.setenv("BLOCKSCOUT_API_KEY", "token")
    assert load_config().blockscout_enabled
    assert load_config().blockscout_base_url == "https://api.blockscout.com/1/api"
    monkeypatch.setenv("BLOCKSCOUT_ENABLED", "false")
    assert not load_config().blockscout_enabled


def test_legacy_moralis_key_does_not_enable_provider(monkeypatch):
    monkeypatch.setattr("usdt_monitor_bot.config.load_dotenv", lambda: None)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("ETHERSCAN_API_KEY", "k")
    monkeypatch.setenv("MORALIS_API_KEY", "legacy-key")
    assert load_config().moralis_api_key is None


def test_spam_env_keys_cover_numeric_detector_defaults():
    defaults = SpamDetector._default_config()
    mapped = {key for _, key in (*SPAM_FLOAT_ENV_KEYS, *SPAM_INT_ENV_KEYS)}
    numeric = {
        key
        for key, value in defaults.items()
        if isinstance(value, (int, float)) and not isinstance(value, bool)
    }
    assert mapped == numeric
    assert defaults["suspicious_score_threshold"] == 50
    assert defaults["dust_threshold_usd"] == 0.1


def test_token_env_override_replaces_registered_defaults(monkeypatch):
    monkeypatch.setattr("usdt_monitor_bot.config.load_dotenv", lambda: None)
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "t")
    monkeypatch.setenv("ETHERSCAN_API_KEY", "k")
    monkeypatch.setenv("USDT_DECIMALS", "8")
    monkeypatch.setenv(
        "USDT_CONTRACT_ADDRESS", "0x1111111111111111111111111111111111111111"
    )
    monkeypatch.delenv("USDC_CONTRACT_ADDRESS", raising=False)
    monkeypatch.delenv("USDC_DECIMALS", raising=False)
    for env_var, _key in (*SPAM_FLOAT_ENV_KEYS, *SPAM_INT_ENV_KEYS):
        monkeypatch.delenv(env_var, raising=False)

    cfg = load_config()
    usdt = cfg.get_token_config("USDT")
    assert usdt is not None
    assert usdt.decimals == 8
    assert usdt.contract_address == "0x1111111111111111111111111111111111111111"
    assert cfg.get_token_config("USDC") is not None


def test_fallback_clients_have_no_tenacity_retries():
    for name in ("blockscout.py", "moralis.py", "blockchain_provider.py"):
        text = _source(name)
        assert "import tenacity" not in text
        assert "from tenacity" not in text
        assert "@retry" not in text
    etherscan = _source("etherscan.py")
    assert "from tenacity import" in etherscan
    assert "stop_after_attempt(5)" in etherscan


def test_contract_creation_batch_size_is_five():
    assert EtherscanClient._CONTRACT_CREATION_BATCH_SIZE == 5


def test_notification_dedup_is_sqlite_primary_key_not_memory_cache():
    database = _source("database.py")
    assert "PRIMARY KEY (user_id, tx_hash)" in database
    assert "INSERT OR IGNORE INTO notification_sent" in database
    assert 'conn.execute("PRAGMA foreign_keys = ON;")' in database
    assert "asyncio.to_thread" in database
    for path in PACKAGE.rglob("*.py"):
        text = path.read_text()
        assert "notification_dedup_cache_size" not in text
        assert "NOTIFICATION_DEDUP_CACHE_SIZE" not in text


def test_handler_command_surface():
    handlers = _source("handlers.py")
    assert "CommandStart()" in handlers
    for command in ("help", "add", "list", "remove", "spam"):
        assert f'Command("{command}")' in handlers


def test_pytest_runs_async_tests_in_parallel():
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert 'asyncio_mode = "auto"' in pyproject
    assert "-n auto" in pyproject


def test_idempotent_user_wallet_and_address_inserts():
    database = _source("database.py")
    for statement in (
        "INSERT OR IGNORE INTO users",
        "INSERT OR IGNORE INTO wallets",
        "INSERT OR IGNORE INTO tracked_addresses",
    ):
        assert statement in database
