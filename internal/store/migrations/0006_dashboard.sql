-- M7: the dashboard (SPEC section 13). Times are Unix milliseconds, UTC.

-- Dashboard users. hash is an argon2id PHC string. There is no default
-- user: lfa admin set-password makes one.
CREATE TABLE users (
    name    TEXT    PRIMARY KEY,
    hash    TEXT    NOT NULL,
    created INTEGER NOT NULL,
    updated INTEGER NOT NULL
) STRICT;

-- Server-side sessions. The cookie holds a random token; only its SHA-256
-- is stored, so a copy of the database logs no one in.
CREATE TABLE sessions (
    token_hash TEXT    PRIMARY KEY,                -- hex SHA-256 of the cookie's token
    user       TEXT    NOT NULL REFERENCES users (name) ON DELETE CASCADE,
    csrf       TEXT    NOT NULL,                   -- the session's CSRF token
    created    INTEGER NOT NULL,
    last_seen  INTEGER NOT NULL,
    client     TEXT    NOT NULL DEFAULT ''         -- the client's address at login
) STRICT;
CREATE INDEX sessions_user ON sessions (user);

-- The owner's choice to turn a connector off (or back on) from the
-- dashboard. No row: the config decides.
CREATE TABLE connector_settings (
    id      TEXT    PRIMARY KEY,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    updated INTEGER NOT NULL
) STRICT;

-- The owner's feedback on an alert: '' or false_positive.
ALTER TABLE alerts ADD COLUMN feedback TEXT NOT NULL DEFAULT '' CHECK (feedback IN ('', 'false_positive'));
