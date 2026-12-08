"""The store's atomic operations under concurrency, standalone mode, and config validation."""

from __future__ import annotations

import threading
import time

import pytest
from conftest import BASE, SECRET, approve, exchange, pkce, query, register
from starlette.testclient import TestClient

from mcp_oauth import OAuthConfig
from mcp_oauth.store import hash_secret, new_family_id


def _pair(family: str, n: int) -> list[dict]:
    now = int(time.time())
    common = {
        "family_id": family,
        "client_id": "c",
        "subject": "s",
        "scopes": "x",
        "resource": None,
        "created_at": now,
        "rotated_at": None,
        "revoked_at": None,
    }
    return [
        {**common, "token_hash": hash_secret(f"a{n}"), "kind": "access", "expires_at": now + 60},
        {**common, "token_hash": hash_secret(f"r{n}"), "kind": "refresh", "expires_at": now + 60},
    ]


def _race(n: int, fn) -> list:
    results: list = [None] * n
    barrier = threading.Barrier(n)

    def run(i: int) -> None:
        barrier.wait()
        results[i] = fn(i)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


def test_concurrent_refresh_rotation_has_one_winner(store):
    family = new_family_id()
    store.add_code(
        code_hash="seed",
        client_id="c",
        subject="s",
        redirect_uri="r",
        redirect_uri_explicit=True,
        code_challenge="x",
        scopes="x",
        resource=None,
        expires_at=int(time.time()) + 60,
    )
    assert store.redeem_code("seed", _pair(family, 0))
    results = _race(6, lambda i: store.rotate_refresh(hash_secret("r0"), _pair("ignored", i + 1)))
    assert results.count(True) == 1 and results.count(False) == 5
    # The losers count as reuse: the whole family, winner included, is revoked.
    for i in range(7):
        for kind in "ar":
            row = store.get_token(hash_secret(f"{kind}{i}"))
            assert row is None or row["revoked_at"] is not None


def test_concurrent_code_redemption_has_one_winner(store):
    store.add_code(
        code_hash="c1",
        client_id="c",
        subject="s",
        redirect_uri="r",
        redirect_uri_explicit=True,
        code_challenge="x",
        scopes="x",
        resource=None,
        expires_at=int(time.time()) + 60,
    )
    results = _race(6, lambda i: store.redeem_code("c1", _pair(new_family_id(), i)))
    assert results.count(True) == 1


def test_concurrent_nonce_consumption_has_one_winner(store):
    store.add_nonce("n1", "b1", int(time.time()) + 60)
    assert _race(6, lambda i: store.consume_nonce("n1", "b1")).count(True) == 1


def test_nonce_needs_the_same_browser_and_expires(store):
    store.add_nonce("n2", "b1", int(time.time()) + 60)
    assert not store.consume_nonce("n2", "b2")
    store.add_nonce("n3", "b1", int(time.time()) - 1)
    assert not store.consume_nonce("n3", "b1")


def test_create_all_is_idempotent_and_prefixed(store):
    store.create_all()
    names = {t.name for t in store.metadata.sorted_tables}
    assert names == {f"{store.prefix}{n}" for n in ("clients", "nonces", "codes", "tokens")}


def test_purge_expired_keeps_live_rows(store):
    store.add_nonce("live", "b", int(time.time()) + 60)
    store.add_nonce("old", "b", int(time.time()) - 7200)
    store.purge_expired()
    assert store.consume_nonce("live", "b")


# ---------------------------------------------------------------------------
# Standalone mode
# ---------------------------------------------------------------------------


def test_standalone_mode_serves_its_own_callback(make_app):
    app, config = make_app(standalone=True, google_redirect_uri=None)
    assert config.google_redirect_uri == f"{BASE}/auth/callback"
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        reg = register(c)
        verifier, challenge = pkce()
        state = approve(c, reg, challenge)
        r = c.get("/auth/callback", params={"state": state, "code": "g-mark"})
        assert r.status_code == 302, r.text
        r = exchange(c, reg, query(r.headers["location"])["code"], verifier)
        assert r.status_code == 200
        assert c.get("/auth/callback", params={"state": "junk", "code": "x"}).status_code == 400


def test_non_standalone_has_no_callback_route(client):
    assert client.get("/auth/callback", params={"state": "junk"}).text == "spa"


# ---------------------------------------------------------------------------
# Config validation
# ---------------------------------------------------------------------------


def _config(**kw):
    base = dict(
        app_name="x",
        public_base_url="https://app.example.com",
        google_client_id="id",
        google_client_secret="s",
        google_redirect_uri="https://app.example.com/cb",
        state_secret=SECRET,
        is_allowed=lambda e: True,
    )
    return OAuthConfig(**{**base, **kw})


def test_config_defaults():
    cfg = _config(public_base_url="https://app.example.com/")
    assert cfg.issuer_url == "https://app.example.com"
    assert cfg.resource_url == "https://app.example.com/mcp"
    assert cfg.allowed_redirect_uris == (
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
    )
    assert cfg.secure_cookies


@pytest.mark.parametrize(
    "kw",
    [
        {"public_base_url": "http://app.example.com"},
        {"public_base_url": "https://app.example.com/sub"},
        {"public_base_url": "app.example.com"},
        {"state_secret": "short"},
        {"google_redirect_uri": None},
        {"mcp_path": "mcp"},
    ],
)
def test_config_rejects(kw):
    with pytest.raises(ValueError):
        _config(**kw)


def test_redirect_uri_allowed():
    cfg = _config()
    assert cfg.redirect_uri_allowed("https://claude.ai/api/mcp/auth_callback")
    assert not cfg.redirect_uri_allowed("https://claude.ai/api/mcp/auth_callback?x=1")
    assert not cfg.redirect_uri_allowed("http://localhost:3000/cb")
    loop = _config(allow_loopback_redirects=True)
    assert loop.redirect_uri_allowed("http://localhost:3000/cb")
    assert loop.redirect_uri_allowed("http://[::1]:3000/cb")
    assert not loop.redirect_uri_allowed("http://localhost.evil.example/cb")
