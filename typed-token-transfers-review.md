# Code Review: `typed-token-transfers` vs `main`

Date: 2026-12-09
Scope: `git diff main...typed-token-transfers`, full source inspection of touched modules.
Verification at review time: `pytest` (384 passed), `ruff check usdt_monitor_bot/ tests/` (clean).

## Summary

No P0/P1 issues. Two P2 findings were accepted and fixed, along with the P3s that belong to this change. The protocol-changelog note and the Dockerfile `ARG` default were left out: the first has no out-of-tree caller, and the second belongs to the Python-pin commits this branch was cut from.

---

## Findings

### P2 — Dropped rows are silently skipped forever — fixed

**File:** `usdt_monitor_bot/token_transfer.py`, `usdt_monitor_bot/checker.py`

`parse_token_transfer` drops unusable rows at debug, and `max_block_seen` still advances the cursor past a single malformed tip. If a provider changes shape and every row fails, that same rule skips transfers indefinitely. When `blockNumber` still parses, the cursor walks forward each cycle. When it does not, the empty fetch is treated as "nothing new" and `BlockTracker` jumps the cursor to the chain head.

A warning alone would not stop the loss. The fix does both:

- `TokenTransferBatch.dropped_count` counts rejected rows, including non-dicts. A non-empty payload that parses to nothing logs `All N token transfer rows dropped for SYMBOL` at warning. A partial drop stays at debug.
- `_fetch_transactions_for_address` treats that total failure like a raised token fetch: `all_tokens_ok` is false, that batch's block is not merged, and the checkpoint does not advance. One junk row beside valid transfers still contributes `max_block_seen`.

Tests: `test_batch_warns_when_every_row_is_dropped`, `test_batch_records_block_of_rejected_row` (partial, no warning), `test_fetch_total_parse_failure_does_not_contribute_block`, `test_total_parse_failure_does_not_advance_block`, and the partial-failure fetch test now asserts `max_block_seen` from the token that succeeded.

### P2 — `AdaptiveRateLimiter.on_success()` was never awaited in Blockscout — fixed

**File:** `usdt_monitor_bot/blockscout.py`

`on_success` is async. All three Blockscout call sites now `await` it, matching Etherscan. This predates the branch; the branch had rewritten the token-transfer call without fixing it. Without the await the delay never recovered after backoff, and tests emitted `RuntimeWarning`.

### P3 — Dead symbol rewrite — fixed

**File:** `usdt_monitor_bot/checker.py`

The fetch loop now does `all_transactions.extend(batch.transfers)`. Every in-repo provider stamps `token_symbol` from the argument the checker passed. Rewriting a mismatch only hid a broken provider.

### P3 — Fractional `value` strings — fixed

**File:** `usdt_monitor_bot/token_transfer.py`

`_value_raw` rejects a non-integral `Decimal` (`"1.5"`). Integral scientific notation (`"1E6"`) is still accepted; it scales to the same base-unit amount. Covered by `test_parse_drops_missing_hash_invalid_timestamp_and_value` and `test_parse_accepts_integral_scientific_notation`.

### P3 — `convert_to_transaction_metadata` raises — documented

**File:** `usdt_monitor_bot/transaction_parser.py`

The return type is non-optional on purpose. The docstring now names `InvalidOperation`, `OverflowError`, and `ValueError`. The only caller passes parser output, and the per-transaction loop already catches.

### P3 — Protocol signature is not enforced by `@runtime_checkable` — left

**File:** `usdt_monitor_bot/blockchain_provider.py`

`get_token_transactions` gained keyword-only `token_symbol` and now returns `TokenTransferBatch`. A runtime protocol check does not compare signatures, so an old implementor would raise `TypeError` on the first call. Nothing outside this repo implements the protocol. No changelog note.

### P3 — `Dockerfile` `ARG PYTHON_VERSION` has no default — left

**File:** `Dockerfile`, `docker-compose.yml`

`FROM python:${PYTHON_VERSION}-alpine3.24` becomes `python:-alpine3.24` when the build-arg is missing. That came in with the Python-pin commits this branch was cut from, not with the transfer typing. Fix it there (`ARG PYTHON_VERSION=3.14.10`), not in the transfer commit.

---

## What looks good

- **Security-positive design:** `token_symbol` comes from the caller, not the payload. `bool`/`None` rejection in `_as_int`/`_value_raw` and the `MAX_VALID_BLOCK_NUMBER` bound are solid.
- **Cursor semantics:** a partial fetch or a total parse failure still refuses to advance the checkpoint. A single malformed row beside valid transfers still moves `max_block_seen`. `BlockTracker` only uses the transaction sequence for truthiness.
- **Type safety:** the scan path no longer reads Etherscan-shaped dicts. `float(tx.value_raw)` is display-only and pre-existing.
- **Tests:** `test_token_transfer.py` covers symbol override, Moralis/Blockscout shapes, drop counts, the total-drop warning, and `max_block_seen` of a rejected row.
