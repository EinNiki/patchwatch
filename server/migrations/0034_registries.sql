-- Zugangsdaten für private Container-Registries (nur für die SBOM-Erzeugung). Das Passwort liegt verschlüsselt
-- (PATCHWATCH_SECRET_KEY) in `secret` und wird von keiner Abfrage der Oberfläche geliefert.
CREATE TABLE registries (
    id         bigserial PRIMARY KEY,
    host       text        NOT NULL UNIQUE CHECK (host = lower(host) AND length(host) BETWEEN 3 AND 128),
    username   text        NOT NULL CHECK (length(username) BETWEEN 1 AND 128),
    secret     bytea       NOT NULL,
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
