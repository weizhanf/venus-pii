# venus-pii

**Give AI a blindfold before it sees your data.**

Every developer calling an LLM API is sending user data to someone else's server. This library lets you blindfold the AI with one line of code — before the data ever leaves your machine.

> [!WARNING]
> **Security notice — upgrade from 0.1.0.** venus-pii 0.1.0 fell back to a *public* built-in HMAC key when `VENUS_PII_KEY` was not set, and used 32-bit tokens. With a public key, low-entropy values (e.g. phone numbers) can be recovered by enumeration, and large columns could collide. **0.1.1 removes the default key** (random per-process key unless you set one) and uses 64-bit tokens. If you used 0.1.0 without setting `VENUS_PII_KEY`, treat the tokens you sent to any LLM as reversible.

```python
from venus_pii import sanitize

safe_df = sanitize(df, key="your-secret").sanitized_df
# "张三" → "PERSON_a3f8c21e9b04d7f2"  (HMAC-SHA256 with your secret key)
# "110101200001011234" → [REMOVED]  (ID card, blocked entirely)
# "85" → "85"                      (score, passed through)
```

Your data. Your key. Your rules.

---

## Why

| What happens today | What venus-pii does |
|---|---|
| You send raw names, phone numbers, IDs to ChatGPT/Claude/Gemini | HMAC-SHA256 tokenization — AI sees `PERSON_a3f8c21e`, never "张三" |
| You trust the provider's privacy policy | You trust **your own code** — data is masked before it leaves your machine |
| No way to know what AI will see | `detect()` reports every column's category and level before anything is sent |

## Install

```bash
pip install venus-pii
```

## Three Protection Levels

| Level | What happens | Example |
|-------|-------------|---------|
| **BLOCK** | Column removed entirely. AI never sees it. | ID cards, bank accounts |
| **MASK** | Values replaced with HMAC tokens. Restorable only with the local `token_maps`. Salary columns are *banded* instead (not restorable). | Names, phones, emails, salary bands |
| **PASS** | No change. Non-sensitive data passes through. | Scores, dates, categories |

## Usage

### Basic — One line

```python
import polars as pl
from venus_pii import sanitize

df = pl.DataFrame({
    "name": ["Alice", "Bob"],
    "ssn": ["123-45-6789", "987-65-4321"],
    "score": [95, 88],
})

result = sanitize(df)
print(result.sanitized_df)
# name: PERSON_7a3f..., PERSON_b2e9...
# ssn: [column removed]
# score: 95, 88

print(result.blocked_columns)   # ["ssn"]
print(result.token_maps.keys()) # ["name"]
```

### Restore after processing

```python
from venus_pii import sanitize, restore

result = sanitize(df)
safe_df = result.sanitized_df

# ... send safe_df to LLM, get results back ...

original_df = restore(safe_df, result.token_maps)
# "PERSON_7a3f..." → "Alice"
```

### HMAC key (important)

```bash
export VENUS_PII_KEY="a-long-random-secret"   # or: sanitize(df, key=...)
```

Same value + same key = same token (deterministic across sessions).
Different key = different token (multi-tenant isolation).
If no key is given, a random per-process key is used and a warning is emitted: safe, but tokens will differ between runs.
**Keep the key secret** — for low-entropy values (phone numbers, short names) the key is the only thing preventing enumeration.

### Detect without masking

```python
from venus_pii import detect

reports = detect(df)
for r in reports:
    print(f"{r.column_name}: {r.category} ({r.level})")
# name: name (mask)
# ssn: id_card (block)
# score: none (pass)
```

## Supported PII Categories

| Category | Detection | Level | Contribute? |
|----------|-----------|-------|-------------|
| Names (Chinese/English) | Column name pattern only | MASK | [#1](../../issues) |
| Phone numbers | Regex `1[3-9]\d{9}` | MASK | [#2](../../issues) |
| ID cards (China) | Regex 18-digit | BLOCK | [#3](../../issues) |
| Email | Regex `*@*.*` | MASK | |
| Addresses | Column name pattern | MASK | |
| Salary/Income | Column name + band mapping | MASK | |
| Bank accounts | Column name pattern | BLOCK | |
| **Japanese names** | — | — | **Wanted!** [#10](../../issues) |
| **Korean names** | — | — | **Wanted!** [#11](../../issues) |
| **Medical records** | — | — | **Wanted!** [#12](../../issues) |
| **GDPR categories** | — | — | **Wanted!** [#13](../../issues) |
| **US SSN** | — | — | **Wanted!** [#14](../../issues) |

**Every new PII detector is one function + one PR.** See [CONTRIBUTING.md](CONTRIBUTING.md).

## How HMAC tokenization works

```
"张三" + secret_key
    → HMAC-SHA256 → a3f8c21e78b4...
    → "PERSON_a3f8c21e"
```

- **Deterministic**: same input + same key = same token (join tables still work)
- **Not reversible without the secret key or the reverse map** — but only as strong as your key: low-entropy values can be enumerated if the key leaks
- **Isolated**: different key = completely different tokens (multi-tenant safe)

The reverse map (`token_maps`) stays on your machine. The LLM never sees it.

## Known limitations (honest boundaries)

- Detection is mostly by **column name**; value-based detection covers only China ID cards, China mobile numbers and emails, sampling the first 20 values. A column called `客户名称` or `开户行` is **not** detected — review `detect()` output or pass your own `reports`.
- BLOCK columns are dropped and salary columns are banded; `restore()` does not bring them back.
- Masked numeric columns become strings — you cannot compute medians/regressions on them. Keep numeric computation in a local, controlled view and only show the model what it needs.
- Column names and free text you send alongside the table may themselves contain sensitive information.

## Part of the Venus Protocol

venus-pii is the privacy layer of [Venus](https://github.com/weizhanf/venus-agent-site) — a white-box AI data processing engine.

The Venus philosophy: **AI is a beautiful goddess, but she must have severed arms.** Humans control what AI can touch, what it can see, and what it can do — through auditable, white-box constraints.

## License

MIT
