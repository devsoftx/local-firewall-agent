-- M2: device inventory and per-minute metrics (SPEC sections 7 and 12).
-- Times are Unix milliseconds, UTC. Later milestones add their tables in
-- new files; a file is never edited once released.

CREATE TABLE devices (
    mac               TEXT    PRIMARY KEY,           -- aa:bb:cc:dd:ee:ff
    vendor            TEXT    NOT NULL DEFAULT '',
    hostname          TEXT    NOT NULL DEFAULT '',
    dhcp_fingerprint  TEXT    NOT NULL DEFAULT '',
    dhcp_vendor_class TEXT    NOT NULL DEFAULT '',
    services          TEXT    NOT NULL DEFAULT '[]', -- JSON array of strings
    class             TEXT    NOT NULL DEFAULT 'unknown'
                      CHECK (class IN ('iot', 'computer', 'phone', 'network', 'unknown')),
    class_source      TEXT    NOT NULL DEFAULT 'auto' CHECK (class_source IN ('auto', 'user')),
    label             TEXT    NOT NULL DEFAULT '',
    model             TEXT    NOT NULL DEFAULT '',
    first_seen        INTEGER NOT NULL,
    last_seen         INTEGER NOT NULL,
    learning_until    INTEGER NOT NULL,
    ips               TEXT    NOT NULL DEFAULT '[]'  -- JSON array of {ip, last_seen}
) STRICT;

CREATE TABLE device_baseline (
    mac         TEXT    NOT NULL REFERENCES devices (mac) ON DELETE CASCADE,
    destination TEXT    NOT NULL,                    -- registrable domain or IP
    port        INTEGER NOT NULL,
    proto       TEXT    NOT NULL,
    first_seen  INTEGER NOT NULL,
    source      TEXT    NOT NULL DEFAULT 'learned' CHECK (source IN ('learned', 'owner')),
    PRIMARY KEY (mac, destination, port, proto)
) STRICT, WITHOUT ROWID;

CREATE TABLE metrics_rollup (
    minute INTEGER NOT NULL,                         -- start of the minute
    metric TEXT    NOT NULL,                         -- events, bytes, drops
    key    TEXT    NOT NULL DEFAULT '',              -- event type, stage, ...
    value  INTEGER NOT NULL,
    PRIMARY KEY (minute, metric, key)
) STRICT, WITHOUT ROWID;
