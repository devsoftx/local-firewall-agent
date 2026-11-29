-- M4: synced intelligence, sync status, and the lookup cache and quotas
-- (SPEC sections 9 and 12). Times are Unix milliseconds, UTC.

-- Indicators from feeds, by the connector that produced them. value is
-- canonical: an address, a prefix, or a lower-case domain name.
CREATE TABLE indicators (
    source     TEXT    NOT NULL,                    -- connector id
    set_name   TEXT    NOT NULL,                    -- threatfox_ip, urlhaus_domain, ...
    value      TEXT    NOT NULL,
    first_seen INTEGER NOT NULL,                    -- the first sync that listed it
    last_seen  INTEGER NOT NULL,                    -- the last sync that listed it
    expires    INTEGER NOT NULL,                    -- removed after this, even if syncs keep failing
    PRIMARY KEY (source, set_name, value)
) STRICT, WITHOUT ROWID;
CREATE INDEX indicators_expires ON indicators (expires);

-- The CISA Known Exploited Vulnerabilities catalog, replaced whole by
-- each sync (SPEC section 7).
CREATE TABLE kev (
    cve_id         TEXT PRIMARY KEY,
    vendor_project TEXT NOT NULL,
    product        TEXT NOT NULL,
    name           TEXT NOT NULL,
    date_added     TEXT NOT NULL,                   -- YYYY-MM-DD, as CISA publishes it
    ransomware     TEXT NOT NULL DEFAULT ''         -- knownRansomwareCampaignUse: Known or Unknown
) STRICT;

-- Per connector: the last sync or lookup outcome, and today's quota use.
CREATE TABLE connector_state (
    id           TEXT    PRIMARY KEY,
    last_attempt INTEGER NOT NULL DEFAULT 0,
    last_success INTEGER NOT NULL DEFAULT 0,
    last_error   TEXT    NOT NULL DEFAULT '',       -- empty after a success
    entries      INTEGER NOT NULL DEFAULT 0,        -- what the last successful sync produced
    quota_day    TEXT    NOT NULL DEFAULT '',       -- YYYY-MM-DD, UTC
    quota_used   INTEGER NOT NULL DEFAULT 0
) STRICT;

-- Cached lookup results (SPEC section 9). result is the typed result as
-- JSON.
CREATE TABLE lookup_cache (
    connector TEXT    NOT NULL,
    key       TEXT    NOT NULL,                     -- the canonical argument
    result    TEXT    NOT NULL,
    fetched   INTEGER NOT NULL,
    expires   INTEGER NOT NULL,
    PRIMARY KEY (connector, key)
) STRICT, WITHOUT ROWID;
CREATE INDEX lookup_cache_expires ON lookup_cache (expires);
