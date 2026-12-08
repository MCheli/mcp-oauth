"""SQLAlchemy (Core, sync) storage for clients, nonces, codes and tokens.

The module owns its tables, named <prefix>clients, <prefix>nonces, <prefix>codes and
<prefix>tokens, on whatever Engine the app hands over (SQLite or Postgres). Secrets are never
stored: client secrets, codes, tokens and nonces are kept as SHA-256 hex digests. Times are
integer Unix seconds so SQLite and Postgres behave the same.

Every check-and-use is one conditional UPDATE inside a transaction (`... WHERE used_at IS NULL`,
then rowcount == 1), which is atomic on both backends: two racing requests cannot both win a
code, a nonce or a refresh rotation.

All methods are blocking; the provider calls them through anyio.to_thread.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from typing import Any

import sqlalchemy as sa
from sqlalchemy.engine import Connection, Engine

# Expired rows linger this long before purge_expired() deletes them, so a late replay of a
# rotated refresh token still finds its row and trips reuse detection.
PURGE_GRACE_SECONDS = 7 * 24 * 3600


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def now() -> int:
    return int(time.time())


class OAuthStore:
    """Tables and atomic operations for one app's authorization server.

    Args:
        engine: a sync SQLAlchemy Engine (e.g. "sqlite:///data/app.db",
            "postgresql+psycopg://..."). For an in-memory SQLite database use
            poolclass=StaticPool and connect_args={"check_same_thread": False}.
        table_prefix: prefix for the module's four tables.
    """

    def __init__(self, engine: Engine, table_prefix: str = "mcp_oauth_") -> None:
        self.engine = engine
        self.prefix = table_prefix
        self.metadata = sa.MetaData()
        p = table_prefix
        self.clients = sa.Table(
            f"{p}clients",
            self.metadata,
            sa.Column("client_id", sa.String(64), primary_key=True),
            sa.Column("client_name", sa.String(200), nullable=True),
            sa.Column("secret_hash", sa.String(64), nullable=True),
            sa.Column("info", sa.JSON, nullable=False),
            sa.Column("created_at", sa.BigInteger, nullable=False),
        )
        self.nonces = sa.Table(
            f"{p}nonces",
            self.metadata,
            sa.Column("nonce_hash", sa.String(64), primary_key=True),
            sa.Column("browser_hash", sa.String(64), nullable=False),
            sa.Column("expires_at", sa.BigInteger, nullable=False, index=True),
            sa.Column("used_at", sa.BigInteger, nullable=True),
        )
        self.codes = sa.Table(
            f"{p}codes",
            self.metadata,
            sa.Column("code_hash", sa.String(64), primary_key=True),
            sa.Column("client_id", sa.String(64), nullable=False),
            sa.Column("subject", sa.String(320), nullable=False),
            sa.Column("redirect_uri", sa.Text, nullable=False),
            sa.Column("redirect_uri_explicit", sa.Boolean, nullable=False),
            sa.Column("code_challenge", sa.String(128), nullable=False),
            sa.Column("scopes", sa.Text, nullable=False),
            sa.Column("resource", sa.Text, nullable=True),
            sa.Column("expires_at", sa.BigInteger, nullable=False, index=True),
            sa.Column("used_at", sa.BigInteger, nullable=True),
            # The token family issued from this code, so a replayed code can revoke it.
            sa.Column("family_id", sa.String(36), nullable=True),
        )
        self.tokens = sa.Table(
            f"{p}tokens",
            self.metadata,
            sa.Column("token_hash", sa.String(64), primary_key=True),
            sa.Column("kind", sa.String(8), nullable=False),  # "access" | "refresh"
            sa.Column("family_id", sa.String(36), nullable=False, index=True),
            sa.Column("client_id", sa.String(64), nullable=False),
            sa.Column("subject", sa.String(320), nullable=False),
            sa.Column("scopes", sa.Text, nullable=False),
            sa.Column("resource", sa.Text, nullable=True),
            sa.Column("created_at", sa.BigInteger, nullable=False),
            sa.Column("expires_at", sa.BigInteger, nullable=False, index=True),
            sa.Column("rotated_at", sa.BigInteger, nullable=True),
            sa.Column("revoked_at", sa.BigInteger, nullable=True),
        )

    # -- schema ------------------------------------------------------------------------

    def create_all(self) -> None:
        """Create the module's tables if they don't exist (idempotent)."""
        self.metadata.create_all(self.engine)

    def drop_all(self) -> None:
        self.metadata.drop_all(self.engine)

    # -- clients -----------------------------------------------------------------------

    def add_client(
        self, client_id: str, client_name: str | None, secret_hash: str | None, info: dict[str, Any]
    ) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                self.clients.insert().values(
                    client_id=client_id,
                    client_name=client_name,
                    secret_hash=secret_hash,
                    info=info,
                    created_at=now(),
                )
            )

    def get_client(self, client_id: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(sa.select(self.clients).where(self.clients.c.client_id == client_id)).first()
        return dict(row._mapping) if row else None

    def count_clients(self) -> int:
        with self.engine.connect() as conn:
            return int(conn.execute(sa.select(sa.func.count()).select_from(self.clients)).scalar_one())

    # -- nonces (one per approved consent, bound to the browser) -----------------------

    def add_nonce(self, nonce_hash: str, browser_hash: str, expires_at: int) -> None:
        with self.engine.begin() as conn:
            conn.execute(
                self.nonces.insert().values(nonce_hash=nonce_hash, browser_hash=browser_hash, expires_at=expires_at)
            )

    def consume_nonce(self, nonce_hash: str, browser_hash: str) -> bool:
        """Mark the nonce used if it exists, is unused, unexpired and belongs to this browser."""
        n = self.nonces.c
        with self.engine.begin() as conn:
            result = conn.execute(
                self.nonces.update()
                .where(
                    n.nonce_hash == nonce_hash,
                    n.browser_hash == browser_hash,
                    n.used_at.is_(None),
                    n.expires_at > now(),
                )
                .values(used_at=now())
            )
            return result.rowcount == 1

    # -- authorization codes -----------------------------------------------------------

    def add_code(self, **values: Any) -> None:
        with self.engine.begin() as conn:
            conn.execute(self.codes.insert().values(**values))

    def get_code(self, code_hash: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(sa.select(self.codes).where(self.codes.c.code_hash == code_hash)).first()
        return dict(row._mapping) if row else None

    def redeem_code(self, code_hash: str, new_tokens: list[dict[str, Any]]) -> bool:
        """Use the code once and store the token pair issued for it.

        Returns False if the code was already used (or expired); a replayed code also revokes
        the family issued from it (RFC 6749 §4.1.2).
        """
        c = self.codes.c
        family_id = new_tokens[0]["family_id"]
        with self.engine.begin() as conn:
            result = conn.execute(
                self.codes.update()
                .where(c.code_hash == code_hash, c.used_at.is_(None), c.expires_at > now())
                .values(used_at=now(), family_id=family_id)
            )
            if result.rowcount != 1:
                prior = conn.execute(sa.select(c.family_id).where(c.code_hash == code_hash)).scalar()
                if prior:
                    self._revoke_family(conn, prior)
                return False
            conn.execute(self.tokens.insert(), new_tokens)
            return True

    # -- tokens ------------------------------------------------------------------------

    def get_token(self, token_hash: str) -> dict[str, Any] | None:
        with self.engine.connect() as conn:
            row = conn.execute(sa.select(self.tokens).where(self.tokens.c.token_hash == token_hash)).first()
        return dict(row._mapping) if row else None

    def rotate_refresh(self, old_hash: str, new_tokens: list[dict[str, Any]]) -> bool:
        """Swap a refresh token for a new pair in the same family, atomically.

        Exactly one caller can rotate a given refresh token. A loser (a replay of a token that
        was already rotated, or a concurrent duplicate) revokes the whole family and gets False.
        """
        t = self.tokens.c
        with self.engine.begin() as conn:
            result = conn.execute(
                self.tokens.update()
                .where(
                    t.token_hash == old_hash,
                    t.kind == "refresh",
                    t.rotated_at.is_(None),
                    t.revoked_at.is_(None),
                    t.expires_at > now(),
                )
                .values(rotated_at=now())
            )
            family = conn.execute(sa.select(t.family_id).where(t.token_hash == old_hash)).scalar()
            if result.rowcount != 1:
                if family:
                    self._revoke_family(conn, family)
                return False
            # The previous access token dies with the rotation.
            conn.execute(
                self.tokens.update()
                .where(t.family_id == family, t.kind == "access", t.revoked_at.is_(None))
                .values(revoked_at=now())
            )
            conn.execute(self.tokens.insert(), [{**row, "family_id": family} for row in new_tokens])
            return True

    def revoke_family(self, family_id: str) -> None:
        with self.engine.begin() as conn:
            self._revoke_family(conn, family_id)

    def _revoke_family(self, conn: Connection, family_id: str) -> None:
        t = self.tokens.c
        conn.execute(
            self.tokens.update().where(t.family_id == family_id, t.revoked_at.is_(None)).values(revoked_at=now())
        )

    # -- housekeeping ------------------------------------------------------------------

    def purge_expired(self) -> None:
        """Delete nonces, codes and tokens that expired more than a grace period ago."""
        cutoff = now() - PURGE_GRACE_SECONDS
        with self.engine.begin() as conn:
            conn.execute(self.nonces.delete().where(self.nonces.c.expires_at < now() - 3600))
            conn.execute(self.codes.delete().where(self.codes.c.expires_at < cutoff))
            conn.execute(self.tokens.delete().where(self.tokens.c.expires_at < cutoff))


def new_family_id() -> str:
    return str(uuid.uuid4())
