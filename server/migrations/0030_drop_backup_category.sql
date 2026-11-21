-- Die Kategorie „backup“ entfällt (Backups sind gewöhnliche Checks). Bestehende Zeilen wandern nach „other“.
UPDATE monitor_services SET category = 'other' WHERE category = 'backup';
ALTER TABLE monitor_services DROP CONSTRAINT IF EXISTS monitor_services_category_check;
ALTER TABLE monitor_services ADD CONSTRAINT monitor_services_category_check CHECK (category IN ('system', 'reachability', 'other'));
