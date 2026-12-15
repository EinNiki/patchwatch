import { tr } from "@/i18n/dict";
import type { CveStatus, HostStatus } from "./types";

export type Tone = "ok" | "warn" | "crit" | "unknown";
export type IconName = "ok" | "warn" | "crit" | "unknown" | "reboot" | "clock" | "pending";

export interface StatusInfo {
  label: string;
  tone: Tone;
  icon: IconName;
  /** Sortierung: kleiner = dringlicher. */
  rank: number;
}

/** Zuordnung gemäß DESIGN.md. Unbekannt ist nie "ok". */
export const HOST_STATUS: Record<HostStatus, StatusInfo> = {
  cve_vulnerable: { get label() { return tr("status.host.cve_vulnerable"); }, tone: "crit", icon: "crit", rank: 0 },
  security_updates: { get label() { return tr("status.host.security_updates"); }, tone: "crit", icon: "crit", rank: 1 },
  cve_unknown: { get label() { return tr("status.host.cve_unknown"); }, tone: "unknown", icon: "unknown", rank: 1.5 },
  stale: { get label() { return tr("status.host.stale"); }, tone: "unknown", icon: "clock", rank: 2 },
  reboot_required: { get label() { return tr("status.host.reboot_required"); }, tone: "warn", icon: "reboot", rank: 3 },
  updates_pending: { get label() { return tr("status.host.updates_pending"); }, tone: "warn", icon: "warn", rank: 4 },
  pending: { get label() { return tr("status.host.pending"); }, tone: "unknown", icon: "pending", rank: 5 },
  ok: { get label() { return tr("status.host.ok"); }, tone: "ok", icon: "ok", rank: 6 },
};

export const CVE_STATUS: Record<CveStatus, StatusInfo> = {
  vulnerable: { get label() { return tr("status.cve.vulnerable"); }, tone: "crit", icon: "crit", rank: 0 },
  fixed_installed_reboot_required: { get label() { return tr("status.cve.fixed_installed_reboot_required"); }, tone: "warn", icon: "reboot", rank: 1 },
  fix_pending: { get label() { return tr("status.cve.fix_pending"); }, tone: "warn", icon: "warn", rank: 2 },
  unknown: { get label() { return tr("status.cve.unknown"); }, tone: "unknown", icon: "unknown", rank: 3 },
  fixed: { get label() { return tr("status.cve.fixed"); }, tone: "ok", icon: "ok", rank: 4 },
  not_affected: { get label() { return tr("status.cve.not_affected"); }, tone: "ok", icon: "ok", rank: 5 },
};

export const TONE_CLASS: Record<Tone, string> = {
  ok: "bg-ok-soft text-ok",
  warn: "bg-warn-soft text-warn",
  crit: "bg-crit-soft text-crit",
  unknown: "bg-unknown-soft text-unknown",
};

export const HOST_STATUS_ORDER = Object.keys(HOST_STATUS) as HostStatus[];
