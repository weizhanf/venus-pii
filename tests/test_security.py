"""Security regression tests for 0.1.1 (no public default key, longer tokens)."""

import warnings

import polars as pl
import pytest

import venus_pii.guard as guard
from venus_pii import sanitize, restore


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("VENUS_PII_KEY", raising=False)
    monkeypatch.setattr(guard, "_EPHEMERAL_KEY", None)


def _token(df, **kw):
    return sanitize(df, **kw).sanitized_df["姓名"][0]


def test_no_public_default_key():
    """Tokens must not be reproducible with the 0.1.0 public fallback key."""
    df = pl.DataFrame({"姓名": ["张三"]})
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tok = _token(df)
    old_public = guard._hmac_token("张三", "PERSON", b"venus-pii-default-key")
    assert tok != old_public
    assert not hasattr(guard, "_DEFAULT_HMAC_KEY")


def test_missing_key_warns_once():
    df = pl.DataFrame({"姓名": ["张三"]})
    with pytest.warns(UserWarning, match="VENUS_PII_KEY"):
        sanitize(df)


def test_explicit_key_is_deterministic_across_processes_simulated():
    df = pl.DataFrame({"姓名": ["张三"]})
    t1 = _token(df, key="k1")
    guard._EPHEMERAL_KEY = None  # simulate a new process
    t2 = _token(df, key="k1")
    assert t1 == t2
    assert _token(df, key="k2") != t1


def test_env_key_used(monkeypatch):
    df = pl.DataFrame({"姓名": ["张三"]})
    monkeypatch.setenv("VENUS_PII_KEY", "env-secret")
    assert _token(df) == _token(df, key="env-secret")


def test_token_length_64_bit():
    df = pl.DataFrame({"姓名": ["张三"]})
    tok = _token(df, key="k")
    assert len(tok.split("_", 1)[1]) == 16


def test_roundtrip_many_values_no_collision():
    names = [f"user{i}" for i in range(50_000)]
    df = pl.DataFrame({"name": names})
    result = sanitize(df, key="k")
    assert restore(result.sanitized_df, result.token_maps)["name"].to_list() == names


def test_collision_fails_loudly(monkeypatch):
    monkeypatch.setattr(guard, "_hmac_token", lambda v, p, k: f"{p}_same")
    df = pl.DataFrame({"姓名": ["张三", "李四"]})
    with pytest.raises(ValueError, match="collision"):
        sanitize(df, key="k")
