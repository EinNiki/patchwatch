-- Adresse, von der der letzte Bericht des Agents kam (wie der Server sie sieht; hinter einem vertrauenswürdigen Proxy
-- aus X-Forwarded-For). Nur Anzeige in den Host-Details, keine Bewertung.
ALTER TABLE hosts ADD COLUMN IF NOT EXISTS last_report_ip TEXT;
