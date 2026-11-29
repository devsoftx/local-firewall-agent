-- M3: rules with version history, the audit log, and Tier 1's stored events
-- and verdicts (SPEC sections 8 and 12). Times are Unix milliseconds, UTC.

-- The rule set's source of truth. body is the rule as YAML, without
-- seed_version, which is kept here.
CREATE TABLE rules (
    id           TEXT    PRIMARY KEY,
    version      INTEGER NOT NULL,                  -- the current rule_versions row
    body         TEXT    NOT NULL,
    origin       TEXT    NOT NULL CHECK (origin IN ('seed', 'owner')),
    seed_version INTEGER NOT NULL DEFAULT 0,        -- seed rules: the shipped seed_version this one follows or was edited from
    edited       INTEGER NOT NULL DEFAULT 0 CHECK (edited IN (0, 1)), -- the owner changed a seed rule
    newer_seed   INTEGER NOT NULL DEFAULT 0,        -- a newer shipped seed_version the owner's edit holds back; 0 if none
    updated_at   INTEGER NOT NULL
) STRICT;

-- Every version of every rule. Never updated or deleted.
CREATE TABLE rule_versions (
    id           TEXT    NOT NULL REFERENCES rules (id),
    version      INTEGER NOT NULL,
    body         TEXT    NOT NULL,
    author       TEXT    NOT NULL,                  -- "seed", or the owner's user name
    seed_version INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    PRIMARY KEY (id, version)
) STRICT, WITHOUT ROWID;

-- Every rule, connector, device-label, baseline and user change (SPEC
-- section 12). Kept forever.
CREATE TABLE audit_log (
    id     INTEGER PRIMARY KEY,                     -- increasing
    ts     INTEGER NOT NULL,
    actor  TEXT    NOT NULL,                        -- "system", or a dashboard user
    action TEXT    NOT NULL,                        -- rule.seed_added, rule.updated, ...
    target TEXT    NOT NULL,                        -- what changed, such as a rule ID
    detail TEXT    NOT NULL DEFAULT '{}'            -- JSON object
) STRICT;

-- Non-allow events (SPEC section 12). data is the event as JSON (SPEC
-- section 6), enrichment included.
CREATE TABLE events (
    id         TEXT    PRIMARY KEY,                 -- ULID
    ts         INTEGER NOT NULL,
    type       TEXT    NOT NULL,
    direction  TEXT    NOT NULL,
    device_mac TEXT    NOT NULL DEFAULT '',
    data       TEXT    NOT NULL
) STRICT;
CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_device ON events (device_mac, ts);

-- Verdicts per event: Tier 1 now, Tier 2 from M5.
CREATE TABLE verdicts (
    event_id     TEXT    NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    tier         INTEGER NOT NULL,
    verdict      TEXT    NOT NULL,
    severity     TEXT    NOT NULL DEFAULT '',
    rule_id      TEXT    NOT NULL DEFAULT '',
    rule_version INTEGER NOT NULL DEFAULT 0,
    ts           INTEGER NOT NULL,
    PRIMARY KEY (event_id, tier)
) STRICT, WITHOUT ROWID;
