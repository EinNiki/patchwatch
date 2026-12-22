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
  /** The end of apt's output; only in `GET /patch-jobs/{id}`. */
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

export function actionLabel(action: string): string {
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

/** Same rule as `valid_package` on the server (Debian policy). */
const PACKAGE_RE = /^[a-z0-9][a-z0-9+.-]*[a-z0-9+.]$/;

/** Splits what was typed into package names; `invalid` lists what is none. */
export function parsePackages(text: string): { packages: string[]; invalid: string[] } {
  const packages = [...new Set(text.split(/[\s,]+/).filter(Boolean))];
  return { packages, invalid: packages.filter((p) => !PACKAGE_RE.test(p)) };
}
