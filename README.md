# mcp-oauth

One OAuth 2.1 authorization server for all of Mark's MCP connectors, so every app signs in the
same way while keeping **its own allowlist and its own token store**. It is a self-contained
package directory, `mcp_oauth/`, that each app **vendors** (copies into its source tree), so an
app's build needs nothing outside its own repo. MIT licensed (`LICENSE`).

Built on the official `mcp` Python SDK (2.3+): the SDK's `/authorize`, `/token`, `/register`,
`/revoke` and metadata handlers run over this package's provider. Generalized from the
[Tasks](https://github.com/MCheli/tasks) app's connector (`backend/app/mcp/oauth.py` there).

## How sign-in works

```
claude.ai ── POST /register ─────────────▶ DCR (only allowed redirect URIs; secret stored hashed)
claude.ai ── GET /authorize (PKCE S256) ─▶ 302 /consent?request=<signed request>
browser   ── GET /consent ───────────────▶ page naming the client and the app + browser cookie
browser   ── POST /consent (CSRF) ───────▶ one-time nonce stored → 303 Google (signed state)
Google    ── the app's callback ─────────▶ handle_google_callback_if_mcp(): same browser? nonce unused?
                                           verified email? is_allowed(email)? → 302 claude.ai?code=
claude.ai ── POST /token ────────────────▶ PKCE checked, code used once → opaque access + refresh
claude.ai ── POST /mcp  Bearer … ────────▶ tools; current_email() says who
```

- **Codes**: one-time, 120 s by default; a replayed code revokes the tokens it issued.
- **Tokens**: opaque (`mcpa_…` access, 1 h; `mcpr_…` refresh, 30 days), stored as SHA-256 only.
- **Refresh rotation**: every refresh issues a new pair and kills the old access token, in one
  conditional `UPDATE` (atomic on SQLite and Postgres). Presenting a rotated refresh token again
  (**reuse**) revokes the whole token family.
- **Allowlist**: `is_allowed(email)` runs at sign-in, on every refresh and on every token check,
  so removing an address cuts off connectors already signed in. Google must say the email is
  verified.
- **Consent + CSRF**: the consent page names the registered client and the redirect host; its
  POST needs a CSRF token that is an HMAC of a short-lived `HttpOnly` browser cookie and the
  request id, and a cross-site `Origin` is refused.
- **State bound to the browser**: the Google `state` JWT carries a one-time nonce stored with a
  hash of that cookie. Google's return in another browser, or a second time, gets an error page.
- **Rate limits** (in memory, per process, per client IP): `/register` 10/hour, `/token` 60/min.
- **API keys** (optional): `api_key_verifier(token) -> email | None` lets scripts call `/mcp` with
  the app's own API keys. The email still has to pass `is_allowed`.

## Public API

```python
from app.vendor.mcp_oauth import (
    OAuthConfig, OAuthStore, mount_mcp, handle_google_callback_if_mcp, current_email, current_token,
)
```

### `OAuthConfig` fields

| field | default | meaning |
|---|---|---|
| `app_name` | required | shown on the consent page |
| `public_base_url` | required | public origin, e.g. `https://knowledge.markcheli.com` (issuer; resource = `+/mcp`) |
| `google_client_id`, `google_client_secret` | required | the app's Google OAuth client |
| `state_secret` | required | ≥ 32 bytes; signs request/state JWTs and CSRF tokens (the app's JWT secret is fine) |
| `is_allowed` | required | `is_allowed(email) -> bool`, sync or async; gets the lower-cased verified email |
| `google_redirect_uri` | required unless standalone | the redirect URI the Google client **already has** (the app's existing callback) |
| `standalone` | `False` | serve `/auth/callback` here; `google_redirect_uri` defaults to `<base>/auth/callback` |
| `allowed_redirect_uris` | claude.ai + claude.com `/api/mcp/auth_callback` | exact client redirect URIs allowed at DCR and /authorize |
| `allow_loopback_redirects` | `False` | also allow `http(s)://localhost|127.0.0.1|[::1]:*` (Claude Code, MCP Inspector) |
| `api_key_verifier` | `None` | `verifier(token) -> email | None`, sync or async |
| `scope` | `"mcp"` | the one scope issued and required on `/mcp` |
| `resource_name` | `app_name` | name in the protected-resource metadata |
| `code_ttl_seconds` / `request_ttl_seconds` | 120 / 600 | code lifetime / consent + Google round trip |
| `access_token_ttl_seconds` / `refresh_token_ttl_seconds` | 3600 / 30 days | |
| `register_rate` / `token_rate` | `(10, 3600)` / `(60, 60)` | (requests, window s) per IP |
| `token_prefix` | `"mcp"` | tokens look like `<prefix>a_…` / `<prefix>r_…`; pick one per app if you like |
| `mcp_path` | `"/mcp"` | where the MCP endpoint lives |
| `identity_fetcher` | Google | `async (code, config) -> userinfo`; tests replace Google with it |

### `OAuthStore(engine, table_prefix="mcp_oauth_")`

A **sync** SQLAlchemy `Engine` (the store runs its queries in a worker thread). Tables:
`<prefix>clients`, `<prefix>nonces`, `<prefix>codes`, `<prefix>tokens`, plain SQLAlchemy Core
(they don't touch the app's declarative `Base`). `store.create_all()` is idempotent and
`mount_mcp` calls it by default; `store.purge_expired()` runs on each consent approval.

- SQLite: `create_engine("sqlite:////data/app.db")`. In-memory needs `poolclass=StaticPool,
  connect_args={"check_same_thread": False}`.
- Postgres (incl. apps that are async elsewhere, like tasks): a separate sync engine,
  `create_engine("postgresql+psycopg://…")` (add `psycopg[binary]`).
- Alembic users: exclude the prefix in `include_object`, or add a migration that calls
  `store.create_all()`, so autogenerate doesn't try to drop the tables.

### `mount_mcp(app, server, config, store, *, create_tables=True) -> MCPMount`

Adds the routes **in front of** the app's own (an SPA catch-all can't swallow them) and wraps the
app's lifespan so the MCP session manager runs with it. `server` is an
`mcp.server.mcpserver.MCPServer` (or a low-level `Server`). The transport is stateless with JSON
responses, so several uvicorn workers are fine.

Routes: `/mcp`, `/.well-known/oauth-authorization-server`,
`/.well-known/oauth-protected-resource` and `/.well-known/oauth-protected-resource/mcp`,
`/register`, `/authorize`, `/token`, `/revoke`, `/consent`, and in standalone mode
`/auth/callback`.

### `await handle_google_callback_if_mcp(request) -> Response | None`

Call it first in the app's existing Google callback. It returns the response that finishes an
MCP sign-in (a redirect to the connector, or an error page) or `None` if the request is the app's
own login, which then carries on unchanged.

### In a tool: `current_email()` / `current_token()`

```python
@server.tool()
def list_notes() -> list[str]:
    email = current_email()            # "mark@example.com"; raises PermissionError outside /mcp
    tok = current_token()              # MCPAccessToken: .email, .via ("oauth"|"api_key"),
    ...                                #   .client_id, .client_name, .scopes
```

## Adopting it in an app

1. **Vendor** from a release tag:
   ```sh
   git -C ~/repos/mcp-oauth fetch --tags && git -C ~/repos/mcp-oauth checkout v0.1.1
   ~/repos/mcp-oauth/vendor.sh ~/repos/knowledge/backend/app/vendor   # → .../vendor/mcp_oauth/
   ```
   It writes `app/vendor/mcp_oauth/VENDORED` (version, tag, commit). Make sure
   `app/vendor/__init__.py` exists. Never edit the copy; change this repo and re-vendor.
2. **Dependencies**: the app needs `mcp>=2.3,<3`, `starlette`, `sqlalchemy>=2`, `pyjwt`, `httpx`
   (plus a sync Postgres driver if on Postgres).
3. **CI check**: add a step
   `python app/vendor/mcp_oauth/check_vendored.py --version 0.1.1`
   (stdlib only; fails on any edited, missing or extra file).
4. **Wire it up**:
   ```python
   from sqlalchemy import create_engine
   from app.vendor.mcp_oauth import OAuthConfig, OAuthStore, mount_mcp, handle_google_callback_if_mcp

   config = OAuthConfig(
       app_name="Knowledge",
       public_base_url=settings.PUBLIC_URL,                 # https://knowledge.markcheli.com
       google_client_id=settings.GOOGLE_CLIENT_ID,
       google_client_secret=settings.GOOGLE_CLIENT_SECRET,
       google_redirect_uri=settings.GOOGLE_REDIRECT_URI,    # the one Google already has
       state_secret=settings.JWT_SECRET,
       is_allowed=lambda email: email in settings.mcp_allowed_emails,
       api_key_verifier=verify_app_api_key,                 # optional
       scope="knowledge",
   )
   store = OAuthStore(create_engine(settings.SYNC_DATABASE_URL), table_prefix="mcp_oauth_")
   mount_mcp(app, mcp_server, config, store)

   @router.get("/auth/google/callback")
   async def google_callback(request: Request, ...):
       if (resp := await handle_google_callback_if_mcp(request)) is not None:
           return resp
       ...  # the app's own login, unchanged
   ```
   **Standalone** (no Google sign-in of its own, e.g. the iMessage or session-dispatch apps):
   `OAuthConfig(..., standalone=True)` and no callback code; the module serves `/auth/callback`.
5. **Run uvicorn with** `--proxy-headers --forwarded-allow-ips=<nginx address>` so the rate limit
   keys on the real client IP (without it, all requests share nginx's address and the limit is
   effectively global, which still caps abuse).
6. **nginx**: expose the paths (the app's own Google callback is already exposed):
   ```nginx
   location ~ ^/((mcp|authorize|token|register|revoke|consent|auth/callback)(/|$)|\.well-known/oauth-) {
       limit_req zone=api burst=20 nodelay;
       proxy_pass http://<app_upstream>;
       proxy_http_version 1.1;
       proxy_set_header Host $host;
       proxy_set_header X-Real-IP $remote_addr;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
       proxy_set_header X-Forwarded-Proto $scheme;
       proxy_buffering off;
       proxy_read_timeout 300s;
       proxy_send_timeout 300s;
   }
   ```
7. In claude.ai: Settings → Connectors → Add custom connector → `https://<app>/mcp`.

### Do I need a new Google redirect URI?

- **No**, if the app already has Google sign-in and its existing callback calls
  `handle_google_callback_if_mcp`: the MCP flow reuses that registered redirect URI (pass it as
  `google_redirect_uri`). This is how tasks works today.
- **Yes**, in standalone mode: add `https://<app>/auth/callback` to the Authorized redirect URIs
  of the Google OAuth client the app uses (a shared client can hold one URI per app).
- **Yes**, if you point `google_redirect_uri` at any URI the Google client doesn't list yet.
- The claude.ai/claude.com callbacks are *client* redirect URIs (checked by this module), never
  Google ones.

## Working on this repo

```sh
uv sync && uv run pytest -q                        # SQLite; Postgres tests skip
env MCP_OAUTH_TEST_POSTGRES_URL=postgresql+psycopg://user:pw@localhost:5432/db uv run pytest -q
uv run ruff check . && uv run ruff format --check .
```

Needs [uv](https://docs.astral.sh/uv/getting-started/installation/); it installs Python 3.13 (`.python-version`)
and the locked dev dependencies (`pyproject.toml` + `uv.lock`) into `.venv`. CI runs the same steps on 3.11–3.13.

After changing anything in `mcp_oauth/`, run `uv run scripts/build_manifest.py` and commit
`MANIFEST.json` (CI checks it). **Release**: bump `mcp_oauth/VERSION`, rebuild the manifest,
merge, tag `v<version>` on main, then re-vendor into each app and bump its `--version` check.

The manifest catches accidental edits in a vendored copy; it isn't tamper-proof (someone editing
the copy could edit the manifest too). Compare `VENDORED`'s commit with this repo for that.

## Related

Vendored by these public apps (both on v0.1.1), and in standalone mode by two private
connectors (iMessage and Mac mini session dispatch):

- [knowledge](https://github.com/MCheli/knowledge): the Notes connector at
  `knowledge.markcheli.com/mcp`.
- [83rr-control](https://github.com/MCheli/83rr-control): the homelab control connector at
  `control.markcheli.com/mcp`.

Built by [Mark Cheli](https://markcheli.com).
