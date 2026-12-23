// Patch management: what the UI knows about the write agent (without JSX, so `npm test` can check it).
// The host decides what is allowed; the server and the agent both check every order again.
import { tr } from "@/i18n/dict";
import type { Key } from "@/i18n/de";
import type { StatusInfo } from "./status";
import type { Host } from "./types";

/** The fixed actions of the write agent, in the order in which they are offered. */
export const PATCH_ACTIONS = ["upgrade_security", "upgrade_all", "install", "remove", "refresh"] as const;
export type PatchAction = (typeof PATCH_ACTIONS)[number];
export type JobStatus = "queued" | "running" | "done" | "failed" | "lost" | "canceled";
export type AgentMode = "read-only" | "write";

export interface PatchJob {
  id: number;
  host_id: number;
  action: string;
  packages: string[];
  status: JobStatus;
  requested_by: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  exit_code: number | null;
  /** A key for `reasonText`; what it is about (package names) stands in `detail`. */
  reason: string | null;
  detail: string | null;
  /** The end of the output; only in `GET /patch-jobs/{id}`. */
  output?: string | null;
}

export interface PatchState {
  /** What the file on the host allows; `null`: read-only agent. */
  allow: string[] | null;
  seen_at: string | null;
  items: PatchJob[];
}

export const agentMode = (h: Pick<Host, "patch_actions">): AgentMode => (h.patch_actions ? "write" : "read-only");

export const JOB_STATUS: Record<JobStatus, StatusInfo> = {
  queued: { get label() { return tr("hosts.patch.status.queued"); }, tone: "unknown", icon: "clock", rank: 1 },
  running: { get label() { return tr("hosts.patch.status.running"); }, tone: "unknown", icon: "pending", rank: 0 },
  done: { get label() { return tr("hosts.patch.status.done"); }, tone: "ok", icon: "ok", rank: 4 },
  failed: { get label() { return tr("hosts.patch.status.failed"); }, tone: "crit", icon: "crit", rank: 2 },
  lost: { get label() { return tr("hosts.patch.status.lost"); }, tone: "warn", icon: "warn", rank: 3 },
  canceled: { get label() { return tr("hosts.patch.status.canceled"); }, tone: "unknown", icon: "unknown", rank: 5 },
};

export const isOpen = (j: Pick<PatchJob, "status">): boolean => j.status === "queued" || j.status === "running";

const ACTION_LABEL: Record<PatchAction, Key> = {
  upgrade_security: "hosts.patch.action.upgrade_security",
  upgrade_all: "hosts.patch.action.upgrade_all",
  install: "hosts.patch.action.install",
  remove: "hosts.patch.action.remove",
  refresh: "hosts.patch.action.refresh",
};

export function actionLabel(action: string, windows = false): string {
  if (windows && action === "refresh") return tr("hosts.patch.action.refreshWindows");
  const key = (ACTION_LABEL as Record<string, Key>)[action];
  return key ? tr(key) : action;
}

const REASONS: Record<string, Key> = {
  action_not_allowed: "hosts.patch.reason.action_not_allowed",
  package_not_allowed: "hosts.patch.reason.package_not_allowed",
  invalid_package: "hosts.patch.reason.invalid_package",
  package_not_found: "hosts.patch.reason.package_not_found",
  would_remove_others: "hosts.patch.reason.would_remove_others",
  nothing_to_do: "hosts.patch.reason.nothing_to_do",
  reboot_required: "hosts.patch.reason.reboot_required",
  package_failed: "hosts.patch.reason.package_failed",
  winget_missing: "hosts.patch.reason.winget_missing",
  no_machine_installer: "hosts.patch.reason.no_machine_installer",
  start_failed: "hosts.patch.reason.start_failed",
  interrupted: "hosts.patch.reason.interrupted",
  expired: "hosts.patch.reason.expired",
  no_result: "hosts.patch.reason.no_result",
  write_mode_off: "hosts.patch.reason.write_mode_off",
};

export function reasonText(reason: string | null): string | null {
  if (!reason) return null;
  const key = REASONS[reason];
  return key ? tr(key) : reason;
}

/** What to do about it, for the reasons where there is something to do. */
const HINTS: Record<string, Key> = {
  action_not_allowed: "hosts.patch.hint.action_not_allowed",
  package_not_allowed: "hosts.patch.hint.package_not_allowed",
  would_remove_others: "hosts.patch.hint.would_remove_others",
  no_machine_installer: "hosts.patch.hint.no_machine_installer",
  winget_missing: "hosts.patch.hint.winget_missing",
  interrupted: "hosts.patch.hint.check_host",
  no_result: "hosts.patch.hint.check_host",
  expired: "hosts.patch.hint.expired",
};

export function reasonHint(reason: string | null, windows = false): string | null {
  if (reason === "package_not_found") return tr(windows ? "hosts.patch.hint.not_found_windows" : "hosts.patch.hint.not_found");
  const key = reason ? HINTS[reason] : undefined;
  return key ? tr(key) : null;
}

/** Refused before any program ran: there is no output to show. */
const NEVER_RAN = new Set(["action_not_allowed", "package_not_allowed", "invalid_package", "winget_missing"]);
export const hasOutput = (j: Pick<PatchJob, "status" | "reason">): boolean =>
  (j.status === "done" || j.status === "failed") && !NEVER_RAN.has(j.reason ?? "");

/** Same rules as `valid_package` (Debian policy) and `valid_winget_id` on the server. */
const PACKAGE_RE = /^[a-z0-9][a-z0-9+.-]*[a-z0-9+.]$/;
const WINGET_RE = /^(?=[A-Za-z0-9])[A-Za-z0-9+_-]{1,32}(\.[A-Za-z0-9+_-]{1,32}){1,7}$/;

/** Splits what was typed into package names; `invalid` lists what is none. */
export function parsePackages(text: string, windows = false): { packages: string[]; invalid: string[] } {
  const packages = [...new Set(text.split(/[\s,]+/).filter(Boolean))];
  return { packages, invalid: packages.filter((p) => !(windows ? WINGET_RE : PACKAGE_RE).test(p)) };
}
