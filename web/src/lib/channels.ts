import { tr } from "@/i18n/dict";
import type { Key } from "@/i18n/de";

/** Kanäle (Schlüssel = `kind` der API); `name` ist ein Eigenname, `key` ein Wörterbuchschlüssel. */
const DEFS = [
  { kind: "ntfy", name: "ntfy" },
  { kind: "matrix", name: "Matrix" },
  { kind: "gotify", name: "Gotify" },
  { kind: "discord", name: "Discord" },
  { kind: "telegram", name: "Telegram" },
  { kind: "slack", name: "Slack" },
  { kind: "smtp", key: "monitoring.channel.smtp" },
  { kind: "webhook", name: "Webhook" },
  { kind: "browser", key: "monitoring.channel.browser" },
] as const satisfies readonly { kind: string; name?: string; key?: Key }[];

export type ChannelKind = (typeof DEFS)[number]["kind"];

/** Anzeigenamen der Benachrichtigungskanäle; `label` liefert beim Lesen die Beschriftung der aktuellen Sprache. */
export const CHANNELS: readonly { kind: ChannelKind; readonly label: string }[] = DEFS.map((d) => ({
  kind: d.kind,
  get label(): string {
    return "key" in d ? tr(d.key) : d.name;
  },
}));

export const channelLabel = (kind: string): string => CHANNELS.find((c) => c.kind === kind)?.label ?? kind;
export const isChannelKind = (kind: string): kind is ChannelKind => CHANNELS.some((c) => c.kind === kind);

/** Ereignisarten wie im Server (notify/events.rs) mit Erklärung für die UI. */
const EVENT_IDS = ["host_status", "agent_silent", "watchlist_cve", "fix_available", "feed_failing", "daily_summary", "software_update", "security_update_new", "image_update", "service_state"] as const;

/** `label` und `hint` liefern beim Lesen den Text der aktuellen Sprache. */
export const EVENTS: readonly { id: string; readonly label: string; readonly hint: string }[] = EVENT_IDS.map((id) => ({
  id,
  get label(): string {
    return tr(`monitoring.event.${id}`);
  },
  get hint(): string {
    return tr(`monitoring.event.${id}.hint`);
  },
}));
