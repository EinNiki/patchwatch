-- Patch management. Only hosts whose owner installed the write agent (patchwatch-agent-write) take jobs.
ALTER TABLE hosts
    -- What /etc/patchwatch/write.toml on the host allows, as reported by the write agent; NULL = read-only.
    ADD COLUMN patch_actions TEXT[],
    ADD COLUMN patch_seen_at TIMESTAMPTZ;

CREATE TABLE patch_jobs (
    id           BIGSERIAL PRIMARY KEY,
    host_id      BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    action       TEXT NOT NULL CHECK (action IN ('refresh', 'upgrade_security', 'upgrade_all', 'install', 'remove')),
    packages     TEXT[] NOT NULL DEFAULT '{}',
    -- lost: handed over to the agent, but never a result.
    status       TEXT NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'running', 'done', 'failed', 'lost', 'canceled')),
    requested_by TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,
    exit_code    INTEGER,
    -- Fixed key, translated by the web interface; detail holds the names it refers to.
    reason       TEXT,
    detail       TEXT,
    output       TEXT
);
-- One job per host at a time.
CREATE UNIQUE INDEX patch_jobs_active ON patch_jobs (host_id) WHERE status IN ('queued', 'running');
CREATE INDEX patch_jobs_host ON patch_jobs (host_id, id DESC);
