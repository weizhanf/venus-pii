# Changelog

## 0.1.1 — 2026-12-07 (security fix)

### Security
- **Removed the public built-in HMAC fallback key** (`"venus-pii-default-key"`).
  With a public key, low-entropy masked values (e.g. phone numbers) could be
  recovered by enumeration. Key resolution is now: `key=` argument →
  `VENUS_PII_KEY` → random per-process key (with a warning).
- The key is now read at call time, not frozen at import time.
- Tokens are now 64-bit (16 hex chars) instead of 32-bit, and a token collision
  raises `ValueError` instead of silently corrupting `restore()`.

### Added
- `sanitize(df, key=...)` keyword argument.
- First PyPI release of the `venus_pii.trace` data-flow tracer (`TraceRecorder`,
  `traced_sanitize`, `traced_restore`) and the EU AI Act test suites, which were
  merged on GitHub in June 2026 but never published.

### Docs
- README: security notice, honest "Known limitations" section; removed the
  incorrect claim that masking operations are logged in a hash chain (this
  library has no ledger).

### Upgrade note
If you used 0.1.0 **without** setting `VENUS_PII_KEY`, treat any tokens sent to
an external LLM as reversible. Tokens produced by 0.1.1 differ from 0.1.0.

## 0.1.0 — 2026-05-19
- Initial release.
