// Known CVEs outside the kernel, per host: packages and components of containers. The status of a host only judges updates and
// its kernel, so without these numbers a host with vulnerable packages would look fine in the list.
import { tr } from "@/i18n/dict";
import { HOST_STATUS, type StatusInfo } from "./status.ts";
import type { HostStatus } from "./types";

export interface HostFindings {
  host_id: number;
  system: number;
  components: number;
}

export const HOST_FINDINGS_PATH = "/software/by-host";
export const HOST_FINDINGS_LIVE = ["report_received", "software_inventory", "feed_run"] as const;

export const findingsOf = (all: HostFindings[] | undefined, id: number): HostFindings | null => all?.find((f) => f.host_id === id) ?? null;

const KNOWN_CVES: StatusInfo = { get label() { return tr("status.host.known_cves"); }, tone: "warn", icon: "warn", rank: 5.5 };

/** The status as it is shown: never a green "up to date" while CVEs are known for the host. */
export const shownStatus = (status: HostStatus, f: HostFindings | null): StatusInfo => (status === "ok" && f ? KNOWN_CVES : HOST_STATUS[status]);
