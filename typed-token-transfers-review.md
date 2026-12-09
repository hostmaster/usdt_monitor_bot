# Code Review: `typed-token-transfers` vs `main`

Date: 2026-12-09 (fourth pass, resolved)
Scope: `git diff main...typed-token-transfers`, full source inspection of touched modules (`token_transfer.py`, `checker.py`, `blockchain_provider.py`, `blockscout.py`, `moralis.py`, `etherscan.py`, `notifier.py`, `transaction_parser.py`, `block_tracker.py`) plus the Python-pin commits (`Dockerfile`, `docker-compose.yml`, `Taskfile.yml`, workflows).
Verification at review time: `ruff check usdt_monitor_bot/ tests/` clean, `pytest` 393 passed. No P0/P1 issues. The partial-drop warning is covered by `test_batch_records_block_of_rejected_row`.

## Summary

The fourth-pass P2 is fixed. A partial parse drop still advances the checkpoint, and it now warns with kept and dropped counts. The Python pin defaults stay so a bare image build works. A total parse failure still opens the provider-wide breaker. `BlockTracker` keeps the name `raw_transactions` until the next edit of that function. Confirmed against `main`: the notifier value flow is unchanged (base units in, divided by registry decimals in `format_token_amount`), so there is no amount-scaling regression.

## Findings

### P2 — Partial parse drops were permanently skipped with no signal — fixed

**Files:** `usdt_monitor_bot/token_transfer.py`, `usdt_monitor_bot/checker.py`

A partial drop stays `all_tokens_ok` and `max_block_seen` includes the dropped rows' blocks, so the checkpoint moves past them. Those transfers are not stored, notified, or retried. The per-row debug line was the only signal. A total failure already warns and fails over.

`parse_token_transfer_batch` now warns `Dropped {n}/{total} token transfer rows for {label}` when some rows parse and some do not. The cursor policy is unchanged. The count is not added to the `Cycle done` summary. `test_batch_records_block_of_rejected_row` expects `Dropped 1/2 token transfer rows for USDT`.

### P3 — Python patch pin lives in three places — left

**Files:** `Dockerfile`, `docker-compose.yml`, `.python-version`

The `3.14.10` defaults stay. Removing them makes `docker build` and `docker compose build` name `python:-alpine3.24` when `PYTHON_VERSION` is unset, which is the failure the third pass fixed. Taskfile and CI still read `.python-version`. A later pin bump has to update the two defaults as well.

### P3 — Total parse failure trips the provider-wide circuit breaker — accepted

**File:** `usdt_monitor_bot/blockchain_provider.py`

`ProviderParseError` is recorded on the per-provider breaker, shared across methods. Three parse failures open that provider for 300 seconds, including latest-block and contract-creation calls. On this bot a token-payload shape break is provider-wide, and shifting the other calls to the fallback is the intended degradation. No separate parse-failure counter.

### P3 — `BlockTracker` still names the parsed sequence `raw_transactions` — left

**File:** `usdt_monitor_bot/block_tracker.py`

The parameter is only tested for emptiness. Rename it the next time that function is edited.

## Still deferred (fourth pass)

- `@runtime_checkable` does not check the new `get_token_transactions` signature. No out-of-tree implementor.
- `float(tx.value_raw)` in the notifier is display-only and pre-existing; `main` had the same `float(...)` on base units. Precision loss only affects the 2-dp display of very large base-unit values.
- This file lives at the repo root and is committed on the branch. It will land on `main` as-is; drop it before merging (`git rm typed-token-transfers-review.md`) unless review records stay in the tree.

---

# Third pass (2026-12-09, earlier commit) — resolved

## Summary

The third-pass P2 and both P3s are fixed. An out-of-range timestamp is dropped at parse time instead of raising inside `filter_transactions`. The image build defaults to Python 3.14.10 in both the Dockerfile and Compose. The checker names the parsed list `transfers`.

## Findings

### P2 — Unbounded timestamp poisoned an address's whole cycle — fixed

**Files:** `usdt_monitor_bot/token_transfer.py`, `usdt_monitor_bot/transaction_parser.py`

`_as_unix_timestamp` accepted any integer. `filter_transactions` then called `datetime.fromtimestamp` with no per-row catch, which raises `OSError` or `OverflowError`. That exception sat in `_process_address_transactions`, inside the address-level handler, so one row blocked both tokens on that address every cycle. The checkpoint stayed put.

The integer path and the ISO path now both go through `_bounded_unix`: `0 <= ts <= 253402300799` (`9999-12-31 23:59:59` UTC). A value outside that range, or a `timestamp()` call that itself raises, returns `None` and the row is a normal drop. One bad timestamp beside valid transfers still advances `max_block_seen`. A payload of only bad timestamps is a total parse failure and fails over. `test_parse_rejects_timestamp_fromtimestamp_cannot_store`.

### P3 — `Dockerfile` `ARG PYTHON_VERSION` had no default — fixed

**Files:** `Dockerfile`, `docker-compose.yml`

`ARG PYTHON_VERSION=3.14.10`, matching `.python-version`. Compose was still passing `${PYTHON_VERSION:-}`, and an explicit empty build-arg overrides the Dockerfile default, so Compose now uses `${PYTHON_VERSION:-3.14.10}`. Taskfile and CI still pass the pin from `.python-version`.

### P3 — Stale names after the dict migration — fixed

**File:** `usdt_monitor_bot/checker.py`

The fetch result in `_process_single_address` is `transfers`. `_send_notifications_for_batch` documents a list of parsed token transfers. `BlockTracker` still takes the sequence positionally and only checks whether it is empty.

## Still deferred

- `float(tx.value_raw)` in the notifier is display-only and receives a parser-validated decimal string. Precision loss only affects the 2-dp display of very large base-unit values.
- `@runtime_checkable` does not check the new `get_token_transactions` signature. No out-of-tree implementor.
- This file lives at the repo root. It will go stale after merge; drop it before merging unless review records stay in the tree.

---

# Second pass (2026-12-09, earlier commit) — resolved

## Summary

No P0/P1 issues. The second-pass P2 and the five P3s below are fixed. Stall-with-warning was not the intended mode: a total parse failure is a provider failure, and the fallback chain runs. The checker's checkpoint guard stays as the backstop when every provider fails. The protocol caveat and the Dockerfile `ARG` default stay deferred.

## Findings

### P2 — Total parse failure never reached the fallback chain — fixed

**Files:** `usdt_monitor_bot/blockchain_provider.py`, `usdt_monitor_bot/checker.py`

A non-empty payload that parses to zero transfers used to return normally, so `WithFallback` recorded success and never tried Blockscout or Moralis. The checker then held the checkpoint, and that token stayed dark.

`_call_with_fallback` now raises `ProviderParseError` when a `TokenTransferBatch` has `dropped_count > 0` and no transfers, records a breaker failure, and tries the next provider. If every provider fails, the exception reaches the checker and the checkpoint stays. The checker's `dropped_count` branch remains for a batch that arrives without that exception. `parse_token_transfer_batch` still returns the batch and warns. Blockscout is Etherscan-shaped, so a shared field rename still fails there. Moralis can recover when it is configured.

Tests: `test_total_parse_failure_uses_fallback`, `test_total_parse_failure_on_every_provider_raises`. The parser warning test and the two checker backstop tests are unchanged.

### P3 — Empty-transaction branch used a block it cannot see — fixed

**File:** `usdt_monitor_bot/checker.py`

The empty path now caps `start_block` and does not read `observed_max_block`. That value is only merged when the batch produced transfers, including a partial drop. `test_empty_transfer_list_stays_at_start_block` pins it.

### P3 — `token_symbol` forwarding was untested — fixed

**File:** `tests/test_with_fallback.py`

`test_primary_success_no_fallback_called` now passes `token_symbol="USDT"` and asserts `assert_awaited_once_with(CONTRACT, ADDRESS, 0, token_symbol="USDT")`. Routing tests that only check which provider ran still use a list payload. The failover tests use a real `TokenTransferBatch`.

### P3 — Idle Blockscout responses skipped `on_success()` — fixed

**File:** `usdt_monitor_bot/blockscout.py`

"No transactions found" now awaits `on_success()` before returning, so an idle address can recover the adaptive delay. 429 and other errors still do not. Covered by `test_get_token_transactions_empty` and `test_get_token_transactions_http_429`.

### P3 — Naive ISO timestamps used the host timezone — fixed

**File:** `usdt_monitor_bot/token_transfer.py`

A timestamp with no offset is treated as UTC before `timestamp()`. `Z` and Unix strings are unchanged. `test_parse_naive_iso_timestamp_is_utc`.

### P3 — A non-list payload looked like dropped rows — fixed

**File:** `usdt_monitor_bot/token_transfer.py`

`parse_token_transfer_batch` rejects a non-list with `Token transfer payload for SYMBOL was not a list` and returns `dropped_count=1` and no transfers, so the fallback loop treats it as `ProviderParseError`. `test_batch_non_list_payload_is_one_drop`.

## Still deferred (second pass)

- `@runtime_checkable` does not check the new `get_token_transactions` signature. No out-of-tree implementor.
- `Dockerfile` `ARG PYTHON_VERSION` had no default. Fixed in the third pass: the pin commits are on this branch, and both the Dockerfile and Compose now default to 3.14.10.
- `float(tx.value_raw)` in the notifier is display-only and now receives a parser-validated decimal string.

---

# First pass (2026-12-09, earlier commit) — resolved

## Summary

No P0/P1 issues. Two P2 findings were accepted and fixed, along with the P3s that belong to this change. The protocol-changelog note and the Dockerfile `ARG` default were left out: the first has no out-of-tree caller, and the second belongs to the Python-pin commits this branch was cut from.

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

## What looks good

- **Security-positive design:** `token_symbol` comes from the caller, not the payload. `bool`/`None` rejection in `_as_int`/`_value_raw` and the `MAX_VALID_BLOCK_NUMBER` bound are solid.
- **Cursor semantics:** a partial fetch or a total parse failure still refuses to advance the checkpoint. A single malformed row beside valid transfers still moves `max_block_seen`. `BlockTracker` only uses the transaction sequence for truthiness.
- **Type safety:** the scan path no longer reads Etherscan-shaped dicts. `float(tx.value_raw)` is display-only and pre-existing.
- **Tests:** `test_token_transfer.py` covers symbol override, Moralis/Blockscout shapes, drop counts, the total-drop warning, and `max_block_seen` of a rejected row.
