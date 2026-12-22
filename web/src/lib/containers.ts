// Reine Logik der Container-Ansicht (ohne React, damit sie mit `npm test` geprüft werden kann).
import type { StatusInfo } from "./status.ts";
import { tr } from "@/i18n/dict";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";
import type { ContainerItem, ContainerSbom, ContainerVerdict, HostContainersResponse, SbomJob } from "./types.ts";

/** Gruppen für den Filter: was der Nutzer unterscheiden will (aktuell, neues Image, neue Version, gepinnt, nicht prüfbar, Fehler). */
export type VerdictGroup = "current" | "image" | "version" | "pinned" | "unchecked" | "error";

export function verdictGroup(v: ContainerVerdict): VerdictGroup {
  switch (v.status) {
    case "current":
      return "current";
    case "update_available":
      return "image";
    case "newer_version":
      return "version";
    case "pinned":
      return "pinned";
    case "error":
      return "error";
    default:
      return "unchecked";
  }
}

const GROUP_KEY: Record<VerdictGroup, Key> = {
  current: "containers.group.current",
  image: "containers.group.image",
  version: "containers.group.version",
  pinned: "containers.group.pinned",
  unchecked: "containers.group.unchecked",
  error: "containers.group.error",
};

/** Beschriftung einer Gruppe in der aktuellen Sprache. */
export const groupLabel = (g: VerdictGroup): string => tr(GROUP_KEY[g]);

export type ContainerFilter = "all" | "updates" | VerdictGroup;

/** Filterknöpfe; eine Funktion, damit die Beschriftung der aktuellen Sprache folgt. */
export const filterOptions = (): readonly { id: ContainerFilter; label: string }[] => [
  { id: "all", label: tr("containers.filter.all") },
  { id: "updates", label: tr("containers.filter.updates") },
  { id: "current", label: groupLabel("current") },
  { id: "pinned", label: groupLabel("pinned") },
  { id: "unchecked", label: groupLabel("unchecked") },
  { id: "error", label: groupLabel("error") },
];

export function matchesFilter(v: ContainerVerdict, f: ContainerFilter): boolean {
  if (f === "all") return true;
  const g = verdictGroup(v);
  return f === "updates" ? g === "image" || g === "version" : g === f;
}

/** Die höchste angebotene Version (Major vor Minor vor Patch). */
function newest(v: Extract<ContainerVerdict, { status: "newer_version" }>): string | null {
  return v.major ?? v.minor ?? v.patch;
}

/** Warum ein Eintrag nicht bewertet werden kann (kurzer Klartext, nie geraten). */
const UNCHECKED_REASON: Record<string, Key> = {
  unsupported: "containers.unchecked.unsupported",
  pending: "containers.unchecked.pending",
  deferred: "containers.unchecked.deferred",
  incomparable: "containers.unchecked.incomparable",
  incomplete: "containers.unchecked.incomplete",
  no_local_digest: "containers.unchecked.no_local_digest",
  not_public: "containers.unchecked.not_public",
};
const reasonText = (status: string): string | null => (UNCHECKED_REASON[status] ? tr(UNCHECKED_REASON[status]) : null);

export interface VerdictView {
  info: StatusInfo;
  /** Ergänzung unter oder neben dem Chip. */
  detail: string | null;
}

/** Chip und Erklärung zu einer Bewertung. Unbekanntes ist nie „aktuell“ und nie rot. */
export function verdictView(v: ContainerVerdict): VerdictView {
  const chip = (label: string, tone: StatusInfo["tone"], icon: StatusInfo["icon"], rank: number): StatusInfo => ({ label, tone, icon, rank });
  switch (v.status) {
    case "current":
      return { info: chip(tr("containers.verdict.current"), "ok", "ok", 6), detail: null };
    case "update_available":
      return {
        info: chip(tr("containers.verdict.updateAvailable"), "warn", "warn", 1),
        detail: v.platform_confirmed ? null : tr("containers.verdict.platformUnconfirmed"),
      };
    case "newer_version": {
      const parts = [v.patch && tr("containers.verdict.patch", { v: v.patch }), v.minor && tr("containers.verdict.minor", { v: v.minor }), v.major && tr("containers.verdict.major", { v: v.major })].filter(Boolean);
      const top = newest(v);
      return { info: chip(top ? tr("containers.verdict.newerVersion", { v: top }) : tr("containers.verdict.newerVersionBare"), "warn", "warn", 1), detail: parts.join(" · ") || null };
    }
    case "pinned":
      return { info: chip(tr("containers.verdict.pinned"), "unknown", "pending", 5), detail: tr("containers.verdict.pinnedDetail") };
    case "error":
      return { info: chip(tr("containers.verdict.error"), "warn", "warn", 2), detail: translateServer(v.text) };
    case "no_local_digest":
      return { info: chip(tr("containers.verdict.localBuild"), "unknown", "pending", 4), detail: reasonText("no_local_digest") };
    case "not_public":
      return { info: chip(tr("containers.verdict.notPublic"), "unknown", "pending", 4), detail: reasonText("not_public") };
    default:
      return { info: chip(tr("containers.verdict.unchecked"), "unknown", "pending", 4), detail: reasonText(v.status) };
  }
}

/** Hinweis, wenn Docker auf dem Host aus oder nicht erreichbar ist; `null`, wenn alles läuft. */
export function dockerNotice(d: HostContainersResponse["docker"]): { title: string; text: string } | null {
  if (!d) {
    return {
      title: tr("containers.docker.offTitle"),
      text: tr("containers.docker.offText"),
    };
  }
  if (d.state === "ok") return null;
  const why: Record<string, Key> = {
    socket_missing: "containers.docker.why.socket_missing",
    no_permission: "containers.docker.why.no_permission",
    timeout: "containers.docker.why.timeout",
    bad_response: "containers.docker.why.bad_response",
  };
  return { title: tr("containers.docker.downTitle"), text: d.reason && why[d.reason] ? tr(why[d.reason]) : tr("containers.docker.downFallback") };
}

export function countOutdated(items: ContainerItem[]): number {
  return items.filter((c) => matchesFilter(c.verdict, "updates")).length;
}

const STATE_LABEL: Record<string, Key> = {
  running: "containers.state.running",
  exited: "containers.state.exited",
  created: "containers.state.created",
  paused: "containers.state.paused",
  restarting: "containers.state.restarting",
  removing: "containers.state.removing",
  dead: "containers.state.dead",
};

/** Zustand des Containers laut Docker: Symbol + Text (nie nur Farbe); Neustartschleifen und defekte Container fallen auf. */
export function stateInfo(state: string): StatusInfo {
  const label = STATE_LABEL[state] ? tr(STATE_LABEL[state]) : state;
  if (state === "running") return { label, tone: "ok", icon: "ok", rank: 3 };
  if (state === "restarting" || state === "dead") return { label, tone: "warn", icon: "warn", rank: 1 };
  return { label, tone: "unknown", icon: "pending", rank: 4 };
}

export interface SecurityView {
  info: StatusInfo;
  /** Erklärung unter dem Chip. */
  detail: string | null;
}

/**
 * Sicherheitslage eines Containers. Ohne SBOM oder ohne bewertbare Komponenten gibt es keine Aussage, und das steht
 * so da: nie „sauber“, wenn nur nichts geprüft wurde.
 */
export function securityView(sbom: ContainerSbom | null): SecurityView {
  const chip = (label: string, tone: StatusInfo["tone"], icon: StatusInfo["icon"], rank: number): StatusInfo => ({ label, tone, icon, rank });
  if (!sbom) return { info: chip(tr("containers.sec.noSbom"), "unknown", "pending", 3), detail: tr("containers.sec.noSbomDetail") };
  const n = sbom.vulnerable;
  if (n > 0) return { info: chip(tr("containers.sec.vulnerable", { n }), "crit", "crit", 0), detail: tr(n === 1 ? "containers.sec.vulnerableOne" : "containers.sec.vulnerableMany", { n }) };
  if (sbom.scan_error) return { info: chip(tr("containers.sec.incomplete"), "unknown", "pending", 2), detail: translateServer(sbom.scan_error) };
  if (!sbom.scanned_at) return { info: chip(tr("containers.sec.notScanned"), "unknown", "pending", 2), detail: tr("containers.sec.notScannedDetail") };
  if (sbom.assessed === 0) return { info: chip(tr("containers.sec.notAssessable"), "unknown", "pending", 2), detail: tr("containers.sec.notAssessableDetail", { n: sbom.components }) };
  const rest = sbom.components - sbom.assessed;
  return {
    info: chip(tr("containers.sec.noHits"), "unknown", "pending", 2),
    detail: tr(rest > 0 ? "containers.sec.noHitsDetailRest" : "containers.sec.noHitsDetail", { assessed: sbom.assessed, total: sbom.components, rest }),
  };
}

export interface SbomStep {
  label: string;
  state: "todo" | "active" | "done" | "failed";
}

/**
 * Schritte der SBOM-Erzeugung für die Anzeige. Der Server meldet Status und Klartext des Schritts; hier wird daraus
 * eine feste Liste, damit der Fortschritt lesbar bleibt (und bei einem Fehler zeigt, wo es hakte).
 */
export function sbomSteps(job: Pick<SbomJob, "status" | "step">): SbomStep[] {
  const labels = [tr("containers.step.accepted"), tr("containers.step.readImage"), tr("containers.step.import"), tr("containers.step.osv")];
  // Der Schritt bleibt auch bei einem Fehler stehen: so zeigt die Liste, wo es hakte.
  let at = job.step.startsWith("SBOM wird importiert") ? 2 : job.step.startsWith("Pakete werden") ? 3 : job.step.startsWith("Image wird") ? 1 : 0;
  if (job.status === "queued") at = 0;
  if (job.status === "done") at = labels.length;
  return labels.map((label, i) => {
    if (job.status === "failed") return { label, state: i < at ? "done" : i === at ? "failed" : "todo" };
    if (i < at) return { label, state: "done" };
    return { label, state: i === at ? "active" : "todo" };
  });
}
