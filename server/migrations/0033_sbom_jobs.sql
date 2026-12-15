-- SBOM-Erzeugung für Docker-Images (Knopf in der Oberfläche, nie automatisch). Ein getrennter SBOM-Worker holt die Aufträge ab.
CREATE TABLE sbom_jobs (
    id             BIGSERIAL PRIMARY KEY,
    host_id        BIGINT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    container_name TEXT NOT NULL,
    -- Image-Angabe, mit der der Container läuft (für die Anzeige).
    image_ref      TEXT NOT NULL,
    -- registry/repository@sha256:… : genau der Stand, der läuft (nicht das bewegliche Tag).
    target         TEXT NOT NULL,
    platform       TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    step           TEXT NOT NULL DEFAULT 'Wartet auf den SBOM-Worker',
    error          TEXT,
    requested_by   TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at     TIMESTAMPTZ,
    finished_at    TIMESTAMPTZ,
    inventory_id   BIGINT REFERENCES software_inventories(id) ON DELETE SET NULL,
    components     INTEGER,
    vulnerable     INTEGER
);
CREATE INDEX sbom_jobs_active ON sbom_jobs (status) WHERE status IN ('queued', 'running');
CREATE INDEX sbom_jobs_host ON sbom_jobs (host_id, container_name, id DESC);

-- Wann der Worker zuletzt nachgefragt hat (für „SBOM-Worker läuft nicht“); genau eine Zeile.
CREATE TABLE sbom_worker_seen (
    id      SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    seen_at TIMESTAMPTZ NOT NULL
);
