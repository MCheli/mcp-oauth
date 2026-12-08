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


# -- consent page CSP -------------------------------------------------------------------


def _form_action(csp: str) -> list[str]:
    directives = dict(d.strip().split(" ", 1) for d in csp.split(";") if d.strip())
    return directives["form-action"].split()


def test_consent_csp_allows_the_redirect_origin_and_google(client):
    reg = register(client)
    _, challenge = pkce()
    r = client.get(authorize(client, reg, challenge).headers["location"])
    csp = r.headers["content-security-policy"]
    # Chrome checks form-action against the redirect after POST /consent: to the client on
    # deny, to Google on approve.
    assert _form_action(csp) == ["'self'", "https://claude.ai", "https://accounts.google.com"]
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp and "base-uri 'none'" in csp


def test_consent_csp_includes_the_google_callback_origin_when_it_differs(make_app):
    app, _ = make_app(public_base_url="https://app.example.com", google_redirect_uri="https://login.example.com/cb")
    with TestClient(app, base_url="https://app.example.com", follow_redirects=False) as c:
        reg = register(c)
        _, challenge = pkce()
        r = c.get(authorize(c, reg, challenge).headers["location"])
        assert _form_action(r.headers["content-security-policy"]) == [
            "'self'",
            "https://claude.ai",
            "https://accounts.google.com",
            "https://login.example.com",
        ]


def test_consent_csp_uses_only_the_origin_of_a_crafted_redirect_uri(make_app):
    # Loopback redirect URIs are the only ones a client picks itself; the rest are an exact allowlist.
    app, _ = make_app(allow_loopback_redirects=True)
    with TestClient(app, base_url=BASE, follow_redirects=False) as c:
        for crafted, origin in [
            ("http://localhost:8765/cb;x?q=';script-src%20*;'", "http://localhost:8765"),
            ("http://127.0.0.1:9/a'b\"c;d/'none'", "http://127.0.0.1:9"),
            ("http://[::1]:8765/cb;script-src", "http://[::1]:8765"),
        ]:
            reg = register(c, redirect_uris=[crafted])
            _, challenge = pkce()
            location = authorize(c, reg, challenge, redirect_uri=reg["redirect_uris"][0]).headers["location"]
            csp = c.get(location).headers["content-security-policy"]
            assert _form_action(csp) == ["'self'", origin, "https://accounts.google.com"], crafted
            assert "script-src" not in csp and "*" not in csp
            assert csp.count(";") == 4


def test_consent_csp_never_lists_an_unregistered_redirect_uri(client):
    reg = register(client)
    _, challenge = pkce()
    r = authorize(client, reg, challenge, redirect_uri="https://evil.example/cb")
    assert r.status_code == 400
    assert "evil.example" not in r.headers.get("content-security-policy", "")


def test_origin_rejects_values_unsafe_in_a_csp_source():
    from mcp_oauth.flow import _origin

    assert _origin("https://claude.ai/api/mcp/auth_callback") == "https://claude.ai"
    assert _origin("https://Claude.AI:8443/x") == "https://claude.ai:8443"
    assert _origin("http://127.0.0.1:33418/callback") == "http://127.0.0.1:33418"
    assert _origin("http://[0:0::1]:5/cb") == "http://[::1]:5"
    for bad in [
        "javascript:alert(1)",
        "data:text/html,x",
        "cursor://anysphere.cursor-retrieval/oauth",
        "https://exa mple.com/",
        "https://a.com;script-src/",
        "https://*.example.com/",
        "https://[::1]:99999/",
        "https:///nohost",
        "",
    ]:
        assert _origin(bad) is None, bad


def test_error_pages_keep_the_strict_csp(client):
    r = client.get("/consent", params={"request": "a.b.c"})
    assert _form_action(r.headers["content-security-policy"]) == ["'self'"]
