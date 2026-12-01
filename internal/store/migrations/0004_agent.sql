-- M5: Tier 2's results, every LLM call, and the rules the agent proposes
-- (SPEC sections 10 and 12). Times are Unix milliseconds, UTC. Tier 2's
-- verdicts themselves go in verdicts, with tier 2.

-- What Tier 2 did with each escalated event: alerted on the agent's
-- verdict, dismissed it (a benign verdict; the event stays, invariant I2),
-- or took the fallback (invariant I3). The events of one group share a job.
CREATE TABLE agent_results (
    event_id           TEXT    PRIMARY KEY REFERENCES events (id) ON DELETE CASCADE,
    job_id             TEXT    NOT NULL,
    ts                 INTEGER NOT NULL,
    disposition        TEXT    NOT NULL CHECK (disposition IN ('alerted', 'dismissed_by_agent', 'fallback')),
    verdict            TEXT    NOT NULL DEFAULT '',     -- benign | suspicious | malicious; empty for the fallback
    severity           TEXT    NOT NULL DEFAULT '',     -- after the validator; the rule's for the fallback
    confidence         REAL    NOT NULL DEFAULT 0,
    summary            TEXT    NOT NULL DEFAULT '',
    evidence           TEXT    NOT NULL DEFAULT '[]',   -- JSON array of strings
    recommended_action TEXT    NOT NULL DEFAULT '',
    reason             TEXT    NOT NULL DEFAULT '',     -- why the fallback, or what the validator changed
    model              TEXT    NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX agent_results_job ON agent_results (job_id);

-- One row per LLM call (SPEC section 10): tokens, latency, tool calls and
-- outcome. The daily budget is counted from it.
CREATE TABLE llm_usage (
    id            INTEGER PRIMARY KEY,
    ts            INTEGER NOT NULL,
    job_id        TEXT    NOT NULL,
    provider      TEXT    NOT NULL,
    model         TEXT    NOT NULL,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    latency_ms    INTEGER NOT NULL DEFAULT 0,
    tool_calls    INTEGER NOT NULL DEFAULT 0,
    outcome       TEXT    NOT NULL                     -- answer | tool_use | refusal | max_tokens | error | timeout
) STRICT;
CREATE INDEX llm_usage_ts ON llm_usage (ts);

-- Rules the agent suggested. They stay proposals until the owner approves
-- one in the dashboard (M7); the agent cannot change rules (invariant I7).
-- Proposals whose verdict is allow never get here (SPEC section 10).
CREATE TABLE rule_proposals (
    id       INTEGER PRIMARY KEY,
    ts       INTEGER NOT NULL,
    job_id   TEXT    NOT NULL,
    event_id TEXT    NOT NULL,                          -- not a foreign key: a proposal outlives its event
    rule_id  TEXT    NOT NULL,
    body     TEXT    NOT NULL,                          -- the rule as YAML
    status   TEXT    NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected'))
) STRICT;
