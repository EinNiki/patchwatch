-- Monitoring im Nagios-Plugin-Format (rein additiv: keine bestehende Spalte und keine Zeile wird entfernt oder verändert).
--
-- Ein Service ist ein Check: vom Agent ausgeführt ('agent', Definition liegt lokal auf dem Host), von einem Skript ohne
-- Agent gemeldet ('passive', eigener Token) oder vom Server geprüft ('external', Ping/TCP/HTTP). Der Server speichert nur,
-- wie er Ergebnisse bewertet, nie, was ein Host ausführt.
CREATE TABLE monitor_services (
    id                  BIGSERIAL PRIMARY KEY,
    kind                TEXT NOT NULL CHECK (kind IN ('agent', 'passive', 'external')),
    host_id             BIGINT REFERENCES hosts(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    category            TEXT NOT NULL DEFAULT 'system' CHECK (category IN ('system', 'backup', 'reachability', 'other')),
    -- Bewertung: Fehlversuche bis zum harten Zustand (NULL = Einstellung `monitoring.max_attempts`).
    max_attempts        SMALLINT CHECK (max_attempts BETWEEN 1 AND 10),
    -- Erwarteter Abstand der Ergebnisse; bleibt eines länger als `freshness_secs` aus (NULL = aus dem Intervall
    -- abgeleitet), wird der Service `stale_state` (2 = CRITICAL, 3 = UNKNOWN).
    interval_secs       INTEGER NOT NULL DEFAULT 300 CHECK (interval_secs BETWEEN 30 AND 86400),
    freshness_secs      INTEGER CHECK (freshness_secs BETWEEN 60 AND 31536000),
    stale_state         SMALLINT NOT NULL DEFAULT 3 CHECK (stale_state IN (2, 3)),
    notify              BOOLEAN NOT NULL DEFAULT true,
    -- Passive Checks: SHA-256 des eigenen Tokens (der Token selbst wird nie gespeichert).
    token_hash          BYTEA UNIQUE,
    -- Externe Checks.
    ext_type            TEXT CHECK (ext_type IN ('ping', 'tcp', 'http')),
    ext_target          TEXT,
    ext_port            INTEGER CHECK (ext_port BETWEEN 1 AND 65535),
    ext_timeout_secs    SMALLINT CHECK (ext_timeout_secs BETWEEN 1 AND 10),
    next_check_at       TIMESTAMPTZ,
    -- Zustand (NULL = noch kein Ergebnis).
    state               SMALLINT CHECK (state BETWEEN 0 AND 3),
    state_type          TEXT NOT NULL DEFAULT 'hard' CHECK (state_type IN ('soft', 'hard')),
    attempt             SMALLINT NOT NULL DEFAULT 1,
    hard_state          SMALLINT CHECK (hard_state BETWEEN 0 AND 3),
    last_check_at       TIMESTAMPTZ,
    last_result_at      TIMESTAMPTZ,
    last_change_at      TIMESTAMPTZ,
    last_hard_change_at TIMESTAMPTZ,
    last_ok_at          TIMESTAMPTZ,
    output              TEXT,
    long_output         TEXT,
    duration_ms         INTEGER,
    -- Letzte Zustände (höchstens 21) für die Flapping-Erkennung.
    history             SMALLINT[] NOT NULL DEFAULT '{}',
    flapping            BOOLEAN NOT NULL DEFAULT false,
    flap_percent        REAL NOT NULL DEFAULT 0,
    ack_at              TIMESTAMPTZ,
    ack_by              TEXT,
    ack_comment         TEXT,
    -- Zuletzt gemeldeter Problemzustand (NULL = nichts offen gemeldet) und Zeitpunkt (für Wiederholungen).
    notified_state      SMALLINT,
    notified_at         TIMESTAMPTZ,
    -- Der Agent meldet die Definition nicht mehr: ausgeblendet, Daten bleiben.
    retired_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (kind <> 'agent' OR host_id IS NOT NULL),
    CHECK (kind <> 'passive' OR token_hash IS NOT NULL),
    CHECK (kind <> 'external' OR (ext_type IS NOT NULL AND ext_target IS NOT NULL AND ext_timeout_secs IS NOT NULL))
);
CREATE UNIQUE INDEX monitor_services_agent_name ON monitor_services (host_id, name) WHERE kind = 'agent';
CREATE UNIQUE INDEX monitor_services_other_name ON monitor_services (name) WHERE kind <> 'agent';
CREATE INDEX monitor_services_host ON monitor_services (host_id);
CREATE INDEX monitor_services_problems ON monitor_services (state) WHERE state > 0 AND retired_at IS NULL;
CREATE INDEX monitor_services_external_due ON monitor_services (next_check_at) WHERE kind = 'external';

-- Ergebnisverlauf (Aufbewahrung: `monitoring.results_days`).
CREATE TABLE monitor_results (
    id          BIGSERIAL PRIMARY KEY,
    service_id  BIGINT NOT NULL REFERENCES monitor_services(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL,
    state       SMALLINT NOT NULL CHECK (state BETWEEN 0 AND 3),
    state_type  TEXT NOT NULL CHECK (state_type IN ('soft', 'hard')),
    output      TEXT NOT NULL,
    duration_ms INTEGER,
    source      TEXT NOT NULL CHECK (source IN ('agent', 'passive', 'external', 'freshness'))
);
CREATE INDEX monitor_results_service_at ON monitor_results (service_id, at DESC);
CREATE INDEX monitor_results_at ON monitor_results USING brin (at);

-- Messwerte aus den Performance-Daten: eine Reihe je Service und Label, Werte in der kanonischen Einheit (s, B, %, c).
CREATE TABLE monitor_metrics (
    id          BIGSERIAL PRIMARY KEY,
    service_id  BIGINT NOT NULL REFERENCES monitor_services(id) ON DELETE CASCADE,
    label       TEXT NOT NULL,
    unit        TEXT NOT NULL DEFAULT '',
    warn        JSONB,
    crit        JSONB,
    min_value   DOUBLE PRECISION,
    max_value   DOUBLE PRECISION,
    last_value  DOUBLE PRECISION,
    last_at     TIMESTAMPTZ,
    UNIQUE (service_id, label)
);

-- Rohwerte (kurz, `monitoring.raw_hours`), Stundenwerte (`monitoring.hourly_days`), Tageswerte (`monitoring.daily_days`).
-- Verdichtete Werte speichern Summe und Anzahl (Mittelwert = sum / cnt), damit eine Neuberechnung idempotent bleibt.
CREATE TABLE monitor_samples (
    metric_id   BIGINT NOT NULL REFERENCES monitor_metrics(id) ON DELETE CASCADE,
    at          TIMESTAMPTZ NOT NULL,
    value       DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (metric_id, at)
);
CREATE INDEX monitor_samples_at ON monitor_samples USING brin (at);
CREATE TABLE monitor_samples_hourly (
    metric_id   BIGINT NOT NULL REFERENCES monitor_metrics(id) ON DELETE CASCADE,
    bucket      TIMESTAMPTZ NOT NULL,
    cnt         INTEGER NOT NULL,
    sum         DOUBLE PRECISION NOT NULL,
    min         DOUBLE PRECISION NOT NULL,
    max         DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (metric_id, bucket)
);
CREATE TABLE monitor_samples_daily (
    metric_id   BIGINT NOT NULL REFERENCES monitor_metrics(id) ON DELETE CASCADE,
    bucket      TIMESTAMPTZ NOT NULL,
    cnt         INTEGER NOT NULL,
    sum         DOUBLE PRECISION NOT NULL,
    min         DOUBLE PRECISION NOT NULL,
    max         DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (metric_id, bucket)
);

-- Wartungsfenster: für einen Service, einen Host (alle seine Services) oder, ohne beides, für alle Services.
-- Während eines Fensters werden Zustände weiter erfasst, aber keine Benachrichtigungen versendet.
CREATE TABLE monitor_maintenance (
    id          BIGSERIAL PRIMARY KEY,
    host_id     BIGINT REFERENCES hosts(id) ON DELETE CASCADE,
    service_id  BIGINT REFERENCES monitor_services(id) ON DELETE CASCADE,
    starts_at   TIMESTAMPTZ NOT NULL,
    ends_at     TIMESTAMPTZ NOT NULL,
    comment     TEXT NOT NULL DEFAULT '',
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    CHECK (host_id IS NULL OR service_id IS NULL)
);
CREATE INDEX monitor_maintenance_ends ON monitor_maintenance (ends_at);
