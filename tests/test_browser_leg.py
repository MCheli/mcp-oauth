"""/authorize, the consent page (CSRF, browser binding) and Google's return (nonce, allowlist)."""

from __future__ import annotations

import re

from conftest import (
    BASE,
    CLAUDE_CALLBACK,
    approve,
    authorize,
    consent_form,
    google_return,
    pkce,
    query,
    register,
    sign_in,
)
from starlette.testclient import TestClient


def test_authorize_goes_to_the_consent_page(client):
    reg = register(client)
    _, challenge = pkce()
    r = authorize(client, reg, challenge)
    assert r.status_code == 302
    assert r.headers["location"].startswith(f"{BASE}/consent?request=")


def test_authorize_refuses_unregistered_redirect_uri(client):
    reg = register(client)
    _, challenge = pkce()
    r = authorize(client, reg, challenge, redirect_uri="https://claude.com/api/mcp/auth_callback")
    # Not one of this client's redirect URIs: an error page, never a redirect there.
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_request"


def test_authorize_refuses_plain_pkce(client):
    reg = register(client)
    r = authorize(client, reg, "x" * 43, code_challenge_method="plain")
    assert r.status_code in (302, 400)
    if r.status_code == 302:
        assert query(r.headers["location"])["error"] == "invalid_request"
    else:
        assert r.json()["error"] == "invalid_request"


def test_authorize_refuses_another_resource(client):
    reg = register(client)
    _, challenge = pkce()
    r = authorize(client, reg, challenge, resource="https://other.example/mcp")
    assert r.status_code == 302
    assert query(r.headers["location"])["error"] == "invalid_target"


def test_authorize_without_pkce_is_refused(client):
    reg = register(client)
    r = client.get(
        "/authorize",
        params={"client_id": reg["client_id"], "redirect_uri": CLAUDE_CALLBACK, "response_type": "code"},
    )
    assert r.status_code == 302
    assert query(r.headers["location"])["error"] == "invalid_request"


def test_consent_page_names_client_and_app_escaped(client):
    reg = register(client, client_name="<script>alert(1)</script>Claude")
    _, challenge = pkce()
    location = authorize(client, reg, challenge).headers["location"]
    r = client.get(location)
    assert r.status_code == 200
    assert "&lt;script&gt;alert(1)&lt;/script&gt;Claude" in r.text
    assert "<script>" not in r.text
    assert "Test &lt;App&gt;" in r.text
    assert "claude.ai" in r.text
    assert r.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert "mcp_oauth_browser=" in r.headers["set-cookie"]
    assert "httponly" in r.headers["set-cookie"].lower()


def test_consent_with_tampered_request_is_refused(client):
    r = client.get("/consent", params={"request": "a.b.c"})
    assert r.status_code == 400


def _consent(client):
    reg = register(client)
    _, challenge = pkce()
    location = authorize(client, reg, challenge).headers["location"]
    return consent_form(client, location)


def test_consent_post_without_csrf_is_refused(client):
    form = _consent(client)
    r = client.post("/consent", data={"request": form["request"], "action": "approve"})
    assert r.status_code == 403


def test_consent_post_with_wrong_csrf_is_refused(client):
    form = _consent(client)
    r = client.post("/consent", data={**form, "csrf": "0" * 64, "action": "approve"})
    assert r.status_code == 403


def test_consent_post_from_another_browser_is_refused(client, app_config):
    form = _consent(client)
    app, _ = app_config
    with TestClient(app, base_url=BASE, follow_redirects=False) as other:
        # No cookie at all.
        r = other.post("/consent", data={**form, "action": "approve"})
        assert r.status_code == 403
        # Its own cookie, but the CSRF token was minted for the first browser.
        other.get("/consent", params={"request": form["request"]})
        r = other.post("/consent", data={**form, "action": "approve"})
        assert r.status_code == 403


def test_consent_post_from_a_foreign_origin_is_refused(client):
    form = _consent(client)
    r = client.post("/consent", data={**form, "action": "approve"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403


def test_consent_deny_returns_access_denied(client):
    form = _consent(client)
    r = client.post("/consent", data={**form, "action": "deny"})
    assert r.status_code == 303
    back = query(r.headers["location"])
    assert r.headers["location"].startswith(CLAUDE_CALLBACK)
    assert back == {"error": "access_denied", "state": "claude-state"}


def test_approve_sends_to_google_with_the_apps_redirect_uri(client):
    reg = register(client)
    _, challenge = pkce()
    location = authorize(client, reg, challenge).headers["location"]
    form = consent_form(client, location)
    r = client.post("/consent", data={**form, "action": "approve"})
    q = query(r.headers["location"])
    assert q["redirect_uri"] == f"{BASE}/auth/google/callback"
    assert q["client_id"] == "google-client"
    assert q["scope"] == "openid email"


def test_google_return_issues_a_code(client, store):
    _, _, back = sign_in(client)
    assert back["state"] == "claude-state"
    assert len(back["code"]) >= 40


def test_state_replay_is_refused(client):
    reg = register(client)
    _, challenge = pkce()
    state = approve(client, reg, challenge)
    assert google_return(client, state).status_code == 302
    again = google_return(client, state)
    assert again.status_code == 400
    assert "already been used" in again.text


def test_state_from_another_browser_is_refused(client, app_config):
    reg = register(client)
    _, challenge = pkce()
    state = approve(client, reg, challenge)
    app, _ = app_config
    with TestClient(app, base_url=BASE, follow_redirects=False) as other:
        r = google_return(other, state)
        assert r.status_code == 400
        other.cookies.set("mcp_oauth_browser", "x" * 43)
        r = google_return(other, state)
        assert r.status_code == 400
    # The rightful browser can still finish: the failed attempts didn't burn the nonce.
    assert google_return(client, state).status_code == 302


def test_forged_state_falls_through_to_the_apps_login(client):
    r = client.get("/auth/google/callback", params={"state": "a.b.c", "code": "x"})
    assert r.text == "app's own login"
    r = client.get("/auth/google/callback", params={"state": "authlib-random-state", "code": "x"})
    assert r.text == "app's own login"


def _google_result(client, code="g-mark", **extra):
    reg = register(client)
    _, challenge = pkce()
    state = approve(client, reg, challenge)
    r = google_return(client, state, code, **extra)
    assert r.status_code == 302
    assert r.headers["location"].startswith(CLAUDE_CALLBACK)
    return query(r.headers["location"])


def test_disallowed_email_is_denied(client):
    assert _google_result(client, "g-stranger") == {"error": "access_denied", "state": "claude-state"}


def test_unverified_email_is_denied(client):
    assert _google_result(client, "g-unverified")["error"] == "access_denied"


def test_missing_email_is_denied(client):
    assert _google_result(client, "g-noemail")["error"] == "access_denied"


def test_google_exchange_failure_is_denied(client):
    assert _google_result(client, "g-unknown-code")["error"] == "access_denied"


def test_google_error_is_denied(client):
    reg = register(client)
    _, challenge = pkce()
    state = approve(client, reg, challenge)
    r = client.get("/auth/google/callback", params={"state": state, "error": "access_denied"})
    assert query(r.headers["location"])["error"] == "access_denied"


def test_is_allowed_that_raises_fails_closed(make_app):
    def boom(_email):
        raise RuntimeError("db down")

    app, _ = make_app(is_allowed=boom)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        assert _google_result(c)["error"] == "access_denied"


def test_async_is_allowed(make_app):
    async def allowed(email):
        return email == "mark@example.com"

    app, _ = make_app(is_allowed=allowed)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        assert "code" in _google_result(c)


def test_consent_cookie_is_secure_on_https(make_app):
    app, _ = make_app(public_base_url="https://app.example.com", google_redirect_uri="https://app.example.com/cb")
    with TestClient(app, base_url="https://app.example.com", follow_redirects=False) as c:
        reg = register(c)
        _, challenge = pkce()
        location = authorize(c, reg, challenge).headers["location"]
        r = c.get(location)
        cookie = r.headers["set-cookie"].lower()
        assert "secure" in cookie and "samesite=lax" in cookie
        assert re.search(r"max-age=\d+", cookie)
