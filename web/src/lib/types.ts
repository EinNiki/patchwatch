// Spiegel der JSON-Antworten der Rust-API (server/src/routes/*).

export type HostStatus =
  | "pending"
  | "stale"
  | "cve_unknown"
  | "cve_vulnerable"
  | "security_updates"
  | "reboot_required"
  | "updates_pending"
  | "ok";

export type CveStatus =
  | "fixed"
  | "fixed_installed_reboot_required"
  | "vulnerable"
  | "fix_pending"
  | "not_affected"
  | "unknown";

export interface Host {
  /** Begründung für „CVE-Lage unbekannt“ wegen unvollständiger/veralteter/fehlerhafter Quelle. */
  cve_source_issue?: string | null;
  id: number;
  name: string;
  hostname: string | null;
  os_id: string | null;
  os_version: string | null;
  os_codename: string | null;
  pretty_name: string | null;
  running_kernel: string | null;
  kernel_package: string | null;
  kernel_package_version: string | null;
  newest_kernel: string | null;
  newest_kernel_version: string | null;
  reboot_needed_kernel: boolean | null;
  reboot_required_file: boolean | null;
  reboot_needed: boolean;
  updates_pending: number | null;
  updates_security: number | null;
  uptime_seconds: number | null;
  is_proxmox: boolean;
  proxmox_version: string | null;
  status: HostStatus;
  status_changed_at: string | null;
  last_report_at: string | null;
  created_at: string;
  agent_version: string | null;
  /** Absenderadresse des letzten Berichts (wie der Server sie sieht). */
  last_report_ip?: string | null;
  last_checkin_at: string | null;
  report_requested_at: string | null;
  cve_vulnerable: number;
  cve_fix_pending: number;
  cve_unknown: number;
  cve_reboot: number;
  cve_fixed: number;
  /** Zustand der Docker-Erfassung; `null` = nicht aktiviert (oder kein Recht `containers.read`). */
  docker_state?: "ok" | "unavailable" | null;
  /** Container mit neuerem Image; nur bei aktiver Docker-Erfassung. */
  containers_outdated?: number | null;
}

export interface HistoryRow {
  id: number;
  received_at: string;
  running_kernel: string | null;
  updates_pending: number | null;
  updates_security: number | null;
  reboot_needed: boolean;
  status: HostStatus;
}

export interface SourceEntry {
  source: string;
  release: string;
  package: string;
  status: string;
  fix_version: string | null;
}

export interface HostCve {
  cve_id: string;
  status: CveStatus;
  reason: string;
  computed_at: string;
  sources: SourceEntry[];
  description: string | null;
  priority: string | null;
  watched: boolean;
  reviewed_at: string | null;
  reviewed_by: string | null;
  /** Priorität als Stufe 0–10 (0 = unbekannt). */
  level: number;
  /** Fix-Version und Name der zuständigen Quelle. */
  fix_version: string | null;
  source: string | null;
  /** Seit wann die CVE öffentlich bekannt ist. */
  published_at: string | null;
}

export interface CveGroup {
  /** `null`: Eintrag ohne Fix-Version. */
  fix_version: string | null;
  count: number;
}

export interface HostCveGroupsResponse {
  groups: CveGroup[];
  total: number;
}

export interface HostCvesResponse {
  items: HostCve[];
  /** Treffer für den aktuellen Filter (ohne Seitenbegrenzung). */
  total: number;
  /** Zähler je Zustand für den ganzen Host (unabhängig von Filter und Suche). */
  counts: Record<CveStatus, number>;
  /** Offene CVEs, für die eine Quelle bereits eine Fix-Version kennt (im Archiv, nicht installiert). */
  open_with_fix: number;
  /** Warum die Bewertung eingeschränkt ist (Quelle unvollständig/veraltet), sonst null. */
  issue: string | null;
  host: {
    is_proxmox: boolean;
    running_kernel: string | null;
    running_kernel_version: string | null;
    newest_kernel: string | null;
    newest_kernel_version: string | null;
    reboot_needed: boolean;
  };
}

export interface Cve {
  id: string;
  description: string | null;
  priority: string | null;
  /** Priorität als Stufe 0–10 (0 = unbekannt). */
  level: number;
  published_at: string | null;
  /** Letzte Änderung laut Quelle; `null` = keine Quelle liefert ein Datum (nie der Importzeitpunkt). */
  updated_at: string | null;
  /** Zuletzt mit einer Quelle abgeglichen. */
  last_synced_at: string | null;
  watched: boolean;
  note: string | null;
  /** In der CISA-KEV-Liste (aktiv ausgenutzt). */
  exploited: boolean;
  hosts_vulnerable: number;
  hosts_fix_pending: number;
  /** Fix installiert, läuft erst nach dem Neustart. */
  hosts_reboot: number;
  hosts_unknown: number;
  /** Namen betroffener Hosts (höchstens 6, nur in der Liste); die Gesamtzahl steht in den `hosts_*`-Zählern. */
  affected_hosts?: string[];
}

/** Ein Chip je (Quelle, Release): ungünstigster Status über alle Pakete. */
export interface Distro {
  source: string;
  release: string;
  status: string;
  package: string;
  fix_version: string | null;
  updated_at: string;
  mine: boolean;
  packages: number;
  /** Debian: Status und Version je Suite (`trixie`, `trixie-security`); null, wenn noch nicht importiert. */
  suites: Record<string, { version: string; status: string }> | null;
}

export interface CveListItem extends Cve {
  distros: Distro[];
  /** Releases, die wegen „nur meine Releases“ nicht in `distros` stehen. */
  hidden_releases: number;
}

export interface CveSourceRow {
  source: string;
  release: string;
  package: string;
  status: string;
  fix_version: string | null;
  updated_at: string;
}

export interface CveDetail {
  cve: Cve;
  sources: CveSourceRow[];
  distros: Distro[];
  links: { source: string; url: string }[];
  last_change_at: string | null;
  last_synced_at: string | null;
  hosts: { id: number; name: string; os_codename: string | null; status: CveStatus; reason: string }[];
}

export interface ChannelView {
  kind: string;
  enabled: boolean;
  from_env: boolean;
  config: Record<string, string>;
  secret_set: boolean;
  events: string[];
  summary_time: string | null;
  timezone: string | null;
  last_error: string | null;
  last_ok_at: string | null;
}

export interface NotificationsResponse {
  secret_storage: boolean;
  events: string[];
  channels: ChannelView[];
}

export type ReportSchedule =
  | { mode: "off" }
  | { mode: "interval"; every_hours: number }
  | { mode: "daily"; at: string; tz: string };

export interface Settings {
  report_retention_days: number;
  session_ttl_hours: number;
  session_ttl_default_hours: number;
  session_ttl_min_hours: number;
  session_ttl_max_hours: number;
  report_retention_default_days: number;
  report_retention_min_days: number;
  report_retention_max_days: number;
  stale_after_hours: number;
  stale_after_default_hours: number;
  stale_after_min_hours: number;
  stale_after_max_hours: number;
  container_interval_hours: number;
  container_interval_default_hours: number;
  container_interval_min_hours: number;
  container_interval_max_hours: number;
  feeds: { source: string; label: string; interval_minutes: number; default_minutes: number; bulk_interval_minutes: number | null; bulk_default_minutes: number | null }[];
  feed_interval_min_minutes: number;
  feed_interval_max_minutes: number;
  report_schedule: ReportSchedule & { last_run: string | null; due_now: boolean; next_run: string | null };
  report_every_hours_min: number;
  report_every_hours_max: number;
  checkin_interval_hint: string;
}

export interface Feed {
  /** Stabile ID (nicht der Anzeigename). */
  source: string;
  type: "debian" | "ubuntu" | "osv" | "nvd" | "cisa_kev";
  /** Anzeigename, frei wählbar; immer als Text ausgeben. */
  label: string;
  ecosystem: string | null;
  takes_ecosystem: boolean;
  kind: "builtin" | "managed";
  enabled: boolean;
  /** Alt-Feld: eingeschaltet. */
  configured: boolean;
  enrich_only: boolean;
  takes_secret: boolean;
  takes_base_url: boolean;
  secret_set: boolean;
  base_url: string | null;
  interval_minutes: number;
  state: "ok" | "stale" | "incomplete" | "never" | "disabled";
  healthy: boolean;
  last_attempt_at: string | null;
  last_success_at: string | null;
  stale_since: string | null;
  /** Seit wann der Zustand gilt; ändert sich nur bei einem Zustandswechsel. */
  state_since: string | null;
  last_error: string | null;
  last_error_at: string | null;
  consecutive_failures: number;
  /** Fehlläufe in Folge, Zeitpunkt des nächsten Versuchs und der Fehler als verständlicher Text. */
  failed_runs?: number;
  next_attempt_at?: string | null;
  error_text?: string | null;
  /** Nur bei state "incomplete": Fortschritt des Rückstandsabbaus. */
  backfill: { pages_done: number; runs: number; next_offset: number; pages_per_run: number | null; since: string; progress: string; initial?: boolean; position_pages?: number; est_pages?: number | null; target?: string } | null;
  /** Nur Ubuntu im Hybridmodus: Massendaten je Release und stündlicher Abruf. */
  bulk?: FeedBulk | null;
  /** Letzter Lauf und Mediane der letzten zehn (nur Zahlen). */
  run_stats?: FeedRunStats;
}

export interface FeedRunStats {
  last: {
    status: string;
    total_ms: number;
    phases: Partial<Record<"connect" | "download" | "parse" | "store" | "evaluate", number>>;
    requests: number | null;
    retries: number | null;
    wait_ms: number | null;
    page_size: number | null;
    bytes: number;
    /** Über das Netz übertragen; null = nicht messbar (komprimierte Antworten werden vom HTTP-Client entpackt). */
    bytes_wire?: number | null;
    bytes_unpacked?: number | null;
    /** Geschriebene Datenbankzeilen; unveränderte zählen nicht. */
    rows_written?: number | null;
    statuses: Record<string, number>;
  } | null;
  /** Summe der letzten 24 Stunden (nur Zahlen). */
  day?: { runs: number; not_modified: number; bytes_wire: number; bytes_unpacked: number; rows_written: number; unmeasured: number };
  median_ms: number | null;
  phase_median_ms: Record<string, number>;
  runs: number;
}

export interface FeedBulkRelease {
  release: string;
  state: "ok" | "error" | "stale" | "pending";
  result_text: string;
  imported_at: string | null;
  verified_at: string | null;
  bytes: number | null;
  records: number | null;
  status: number | null;
  retry_after_secs: number | null;
  next_attempt_at: string | null;
  fresh_until: string | null;
}

export interface FeedBulk {
  complete: boolean;
  bulk_interval_minutes: number;
  releases: FeedBulkRelease[];
  hourly: {
    last_run_at: string | null;
    last_ok_at: string | null;
    page_size: number;
    max_page: number | null;
    pages_last: number;
    failures: number;
    status: number | null;
    retry_after_secs: number | null;
    error_text: string | null;
    next_attempt_at: string | null;
    hint: string | null;
  };
}

export interface Me {
  username: string;
  /** Anzeigename (Fallback: `username`). */
  display_name?: string | null;
  /** `admin`, `operator` oder `viewer`; Rechte stehen in `permissions` (der Server setzt sie bei jeder Anfrage durch). */
  role?: string;
  role_title?: string;
  permissions?: string[];
  auth_kind?: "local" | "oidc" | "ldap";
  totp_enabled?: boolean;
  csrf_token: string;
  /** Start-Passwort (erzeugt oder früherer Standardwert): bis zum Wechsel ist nur der Passwortwechsel möglich. */
  must_change_password?: boolean;
  /** Zeitstempel (Sekunden) des eigenen Profilbilds; `null` = Kreis mit Initialen. Dient als Cache-Schlüssel. */
  avatar?: number | null;
}

export interface NewHost {
  id: number;
  name: string;
  token: string;
}

/** Ein offenes Paket-Update aus dem Report des Agents. */
export interface UpdateItem {
  name: string;
  /** Installierte Version; fehlt bei neu hinzukommenden Paketen. */
  from: string | null;
  to: string;
  origin: string;
  security: boolean;
}

/** Benutzer in der Verwaltung (`GET /users`). */
export interface UserRow {
  id: number;
  username: string;
  display_name: string;
  email: string | null;
  auth_kind: "local" | "oidc" | "ldap";
  role: string;
  role_title: string | null;
  status: "active" | "locked" | "pending";
  created_at: string;
  last_login_at: string | null;
  has_avatar: boolean;
  oidc_linked: boolean;
  requested_role: string | null;
  is_self: boolean;
  /** Wirksame Rechte (Vorlage der Rolle oder eigene Auswahl). */
  permissions: string[];
  /** `true`: eigene Auswahl statt Vorlage der Rolle. */
  custom_permissions: boolean;
}

export interface AuditEntry {
  id: number;
  at: string;
  actor_name: string;
  action: string;
  target: string | null;
  result: "ok" | "denied" | "failed";
  ip: string | null;
}

export interface OidcSettings {
  source: "ui" | "env" | "none";
  enabled: boolean;
  issuer: string;
  client_id: string;
  redirect_url: string;
  public_url_set: boolean;
  name: string;
  scopes: string;
  allowed_emails: string[];
  allowed_domains: string[];
  group_claim: string;
  group_roles: { group: string; role: string }[];
  new_account: "pending" | "viewer" | "reject";
  secret_set: boolean;
  secret_storage: boolean;
}

export interface LdapSettings {
  enabled: boolean;
  security: "ldaps" | "starttls";
  server: string;
  bind_pattern: string;
  name: string;
  new_account: "pending" | "viewer" | "reject";
}

/** Zeile der Paketliste eines Hosts (`GET /hosts/{id}/packages`): installiert und/oder ausstehendes Update. */
export interface PackageRow {
  name: string;
  installed: string | null;
  arch: string | null;
  candidate: string | null;
  /** Art des ausstehenden Updates; ohne Update `null`. */
  kind: "upgrade" | "new" | "remove" | null;
  origin: string | null;
  security: boolean;
  update_since: string | null;
}

export interface PackagesResponse {
  items: PackageRow[];
  /** Treffer mit Suche und Filter (für „Mehr anzeigen“). */
  total: number;
  host: {
    installed: number;
    packages_count: number | null;
    /** Der Agent hat die Liste bei 20.000 Paketen abgeschnitten. */
    truncated: boolean;
    packages_updated_at: string | null;
    /** Neueste Änderung der apt-Paketlisten auf dem Host; `null` = unbekannt. */
    apt_lists_updated_at: string | null;
    updates_listed: boolean;
    updates: number;
    security: number;
    new: number;
    remove: number | null;
  };
}

/** Zeile der Paketübersicht über alle Hosts (`GET /packages`). */
export interface PackageOverviewRow {
  name: string;
  /** Hosts, auf denen das Paket installiert ist. */
  hosts: number;
  /** Verschiedene installierte Versionen (Streuung). */
  versions: number;
  /** Hosts mit ausstehendem Update bzw. Sicherheitsupdate. */
  updates: number;
  security: number;
}

/** Bewertung eines Containers (`status` benennt die Art; siehe README „Bewertungsregeln“). */
export type ContainerVerdict =
  | { status: "pinned" | "unsupported" | "pending" | "deferred" | "current" | "incomparable" | "incomplete" | "no_local_digest" | "not_public" }
  | { status: "error"; text: string }
  | { status: "update_available"; platform_confirmed: boolean }
  | { status: "newer_version"; patch: string | null; minor: string | null; major: string | null };

/** Fund aus dem zugeordneten SBOM eines Containers. */
export interface ContainerFinding {
  id: string;
  package: string;
  version: string | null;
  url: string | null;
}

/** Sicherheitslage aus einem importierten SBOM (Art „container“, passende Image-Angabe). */
export interface ContainerSbom {
  /** Schlüssel des Inventars (für Bearbeiten und Entfernen). */
  key: string;
  label: string;
  /** Zuordnung zum Container (Image-Angabe). */
  identity: string;
  components: number;
  /** Komponenten mit Aussage (Fund oder „keine bekannten Meldungen“); der Rest wurde nicht bewertet. */
  assessed: number;
  vulnerable: number;
  scanned_at: string | null;
  scan_error: string | null;
  findings: ContainerFinding[];
}

/** Auftrag zur SBOM-Erzeugung (`status`: wartend, laufend, fertig, fehlgeschlagen). */
export interface SbomJob {
  id: number;
  host_id: number;
  container_name: string;
  image_ref: string;
  status: "queued" | "running" | "done" | "failed";
  /** Klartext des aktuellen Schritts. */
  step: string;
  error: string | null;
  requested_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  components: number | null;
  /** `null` ohne Berechtigung `cves.read`. */
  vulnerable: number | null;
}

/** Zustand des SBOM-Workers: eingerichtet (Token gesetzt) und in der letzten Minute gesehen. */
export interface SbomWorker {
  configured: boolean;
  online: boolean;
}

export interface ContainerItem {
  host_id: number;
  host_name: string;
  name: string;
  state: string;
  status_text: string;
  created_at: string | null;
  image: string;
  compose_project: string | null;
  compose_service: string | null;
  last_seen: string;
  verdict: ContainerVerdict;
  checked_at: string | null;
  /** Nur zum Kopieren; patchwatch führt ihn nie aus. */
  command: string | null;
  /** `null`: kein SBOM zu diesem Image importiert (oder keine Berechtigung `cves.read`). */
  sbom: ContainerSbom | null;
  /** Jüngster Auftrag zur SBOM-Erzeugung für diesen Container. */
  sbom_job: SbomJob | null;
  /** Klartext, warum sich kein SBOM erzeugen lässt (z. B. lokal gebaut); `null`, wenn es geht. */
  sbom_blocked: string | null;
}

/** `GET /hosts/{id}/containers`; `docker` ist `null`, wenn die Erfassung auf dem Host nicht aktiviert ist. */
export interface HostContainersResponse {
  docker: { state: "ok" | "unavailable"; reason: string | null; checked_at: string | null } | null;
  items: ContainerItem[];
  outdated: number;
  sbom_worker: SbomWorker;
}

/** `GET /containers`: alle Container (Probleme zuerst); die Zähler gelten für die Suche, nicht für die Filter. */
export interface ContainersOverview {
  items: ContainerItem[];
  total: number;
  counts: { all: number; running: number; updates: number; vulnerable: number; without_sbom: number; hosts: number };
  sbom_worker: SbomWorker;
  /** Waiting and running SBOM jobs of all containers. */
  active_jobs: number;
}
