-- M6: alerts and their states (SPEC section 11). Times are Unix
-- milliseconds, UTC. created, updated and state_changed are the
-- dispatcher's clock; first_ts and last_ts are event time.

-- One row per alert. A repeat of its (device, rule, destination) key within
-- the dedupe window adds to count instead of making a new row (invariant
-- I1: that is not suppression). Only the dispatcher writes alerts; the
-- owner changes their state through it (M7's dashboard).
CREATE TABLE alerts (
    id             TEXT    PRIMARY KEY,                -- ULID
    created        INTEGER NOT NULL,
    updated        INTEGER NOT NULL,
    first_ts       INTEGER NOT NULL,
    last_ts        INTEGER NOT NULL,
    device_mac     TEXT    NOT NULL DEFAULT '',
    rule_id        TEXT    NOT NULL,
    rule_version   INTEGER NOT NULL DEFAULT 0,
    destination    TEXT    NOT NULL DEFAULT '',
    severity       TEXT    NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    state          TEXT    NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'acknowledged', 'muted', 'closed')),
    state_changed  INTEGER NOT NULL DEFAULT 0,         -- 0 until the owner changes the state
    source         TEXT    NOT NULL CHECK (source IN ('tier1', 'agent', 'fallback', 'overflow')),
    count          INTEGER NOT NULL DEFAULT 1 CHECK (count >= 1),
    first_event_id TEXT    NOT NULL DEFAULT '',
    last_event_id  TEXT    NOT NULL DEFAULT '',
    -- The first event as JSON (SPEC section 6), so an alert keeps its
    -- evidence after events' retention prunes the event. '' for overflow.
    event          TEXT    NOT NULL DEFAULT '',
    tags           TEXT    NOT NULL DEFAULT '[]',      -- JSON array of strings
    reason         TEXT    NOT NULL DEFAULT '',        -- why the fallback; what the overflow lost
    agent          TEXT    NOT NULL DEFAULT ''         -- Tier 2's verdict as JSON; '' when none
) STRICT;
CREATE INDEX alerts_last ON alerts (last_ts);
CREATE INDEX alerts_state ON alerts (state, last_ts);
