"use client";

import { use, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { useApi } from "@/lib/useApi";
import { channelLabel, EVENTS, isChannelKind, type ChannelKind } from "@/lib/channels";
import type { ChannelView, NotificationsResponse } from "@/lib/types";
import { Button, Checkbox, Field, Select, TextInput } from "@/components/Controls";
import { Icon } from "@/components/Icons";
import { PageHeader, SectionHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { ErrorNote, Loading } from "@/components/States";
import { Mono } from "@/components/Version";
import { useT } from "@/i18n";
import type { Key } from "@/i18n/de";
import { translateServer } from "@/i18n/serverMessages";

interface FieldDef {
  key: string;
  label: Key;
  /** Beispielwerte (Adressen, Namen); werden nicht übersetzt. */
  placeholder: string;
  hint?: Key;
  /** Feste Auswahl statt Freitext; `labelKey` übersetzt, sonst gilt `label` (technische Angabe). */
  options?: { value: string; label: string; labelKey?: Key }[];
  /** Kein Monospace (Namen, Adressen mit Anzeigename). */
  plain?: boolean;
}

interface Spec {
  config: FieldDef[];
  /** Beschriftung des Geheimnisfelds; `null`: der Kanal hat keines. */
  secret: { label: Key; hint: Key; required: boolean } | null;
  intro: Key;
}

const SPEC: Record<ChannelKind, Spec> = {
  ntfy: {
    intro: "monitoring.ch.ntfy.intro",
    config: [
      { key: "url", label: "monitoring.ch.serverUrl", placeholder: "https://ntfy.example.org" },
      { key: "topic", label: "monitoring.ch.ntfy.topic", placeholder: "patchwatch", hint: "monitoring.ch.ntfy.topicHint" },
    ],
    secret: { label: "monitoring.ch.ntfy.secretLabel", hint: "monitoring.ch.ntfy.secretHint", required: false },
  },
  matrix: {
    intro: "monitoring.ch.matrix.intro",
    config: [
      { key: "homeserver", label: "monitoring.ch.matrix.homeserver", placeholder: "https://matrix.example.org" },
      { key: "room_id", label: "monitoring.ch.matrix.roomId", placeholder: "!abcdef:example.org", hint: "monitoring.ch.matrix.roomIdHint" },
    ],
    secret: { label: "monitoring.ch.matrix.secretLabel", hint: "monitoring.ch.matrix.secretHint", required: true },
  },
  gotify: {
    intro: "monitoring.ch.gotify.intro",
    config: [{ key: "url", label: "monitoring.ch.serverUrl", placeholder: "https://gotify.example.org" }],
    secret: { label: "monitoring.ch.gotify.secretLabel", hint: "monitoring.ch.gotify.secretHint", required: true },
  },
  discord: {
    intro: "monitoring.ch.discord.intro",
    config: [],
    secret: { label: "monitoring.ch.webhookUrl", hint: "monitoring.ch.discord.secretHint", required: true },
  },
  telegram: {
    intro: "monitoring.ch.telegram.intro",
    config: [{ key: "chat_id", label: "monitoring.ch.telegram.chatId", placeholder: "123456789", hint: "monitoring.ch.telegram.chatIdHint" }],
    secret: { label: "monitoring.ch.telegram.secretLabel", hint: "monitoring.ch.telegram.secretHint", required: true },
  },
  slack: {
    intro: "monitoring.ch.slack.intro",
    config: [],
    secret: { label: "monitoring.ch.webhookUrl", hint: "monitoring.ch.slack.secretHint", required: true },
  },
  smtp: {
    intro: "monitoring.ch.smtp.intro",
    config: [
      { key: "host", label: "monitoring.ch.smtp.host", placeholder: "mail.example.org", hint: "monitoring.ch.smtp.hostHint" },
      {
        key: "port",
        label: "monitoring.ch.port",
        placeholder: "587",
        options: [
          { value: "587", label: "587 (STARTTLS)" },
          { value: "465", label: "465 (TLS)" },
          { value: "25", label: "25" },
          { value: "2525", label: "2525" },
        ],
      },
      {
        key: "security",
        label: "monitoring.ch.smtp.security",
        placeholder: "",
        options: [
          { value: "starttls", label: "STARTTLS" },
          { value: "tls", label: "TLS", labelKey: "monitoring.ch.tlsImplicit" },
        ],
      },
      { key: "username", label: "monitoring.ch.smtp.username", placeholder: "patchwatch@example.org", hint: "monitoring.ch.smtp.usernameHint" },
      { key: "from", label: "monitoring.ch.smtp.from", placeholder: "patchwatch <patchwatch@example.org>", plain: true },
      { key: "to", label: "monitoring.ch.smtp.to", placeholder: "admin@example.org, ops@example.org", hint: "monitoring.ch.smtp.toHint", plain: true },
    ],
    secret: { label: "monitoring.ch.smtp.secretLabel", hint: "monitoring.ch.smtp.secretHint", required: false },
  },
  webhook: {
    intro: "monitoring.ch.webhook.intro",
    config: [{ key: "url", label: "monitoring.ch.url", placeholder: "https://hooks.example.org/patchwatch" }],
    secret: { label: "monitoring.ch.webhook.secretLabel", hint: "monitoring.ch.webhook.secretHint", required: false },
  },
  browser: {
    intro: "monitoring.ch.browser.intro",
    config: [],
    secret: null,
  },
};

const COMMON_ZONES = ["Europe/Berlin", "Europe/Vienna", "Europe/Zurich", "Europe/London", "UTC"];

/** Vorbelegung: gespeicherter Wert, sonst bei Auswahlfeldern die erste Option (z. B. Port 587 mit STARTTLS). */
const initialValue = (f: FieldDef, saved: string | undefined): string => saved ?? f.options?.[0]?.value ?? "";

function zones(): string[] {
  try {
    const f = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf;
    return f ? f("timeZone") : COMMON_ZONES;
  } catch {
    return COMMON_ZONES;
  }
}

/** Felder, die bestimmen, wohin das Geheimnis gesendet wird (der Server verwirft es bei Änderung, siehe notify::secret_target). */
const ADDRESS_KEYS: Partial<Record<ChannelKind, string[]>> = { ntfy: ["url"], gotify: ["url"], webhook: ["url"], matrix: ["homeserver"], smtp: ["host", "port"] };

export default function ChannelPage({ params }: { params: Promise<{ kind: string }> }) {
  const t = useT();
  const { kind } = use(params);
  if (!isChannelKind(kind)) return <ErrorNote message={t("monitoring.ch.unknown")} />;
  return <Channel kind={kind} />;
}

function Channel({ kind }: { kind: ChannelKind }) {
  const t = useT();
  const all = useApi<NotificationsResponse>("/notifications");
  const ch = all.data?.channels.find((c) => c.kind === kind);
  if (all.error && !all.data) return <ErrorNote message={all.error} />;
  if (!all.data || !ch) return <Loading what={t("monitoring.ch.loading")} />;
  return <Form key={kind} kind={kind} ch={ch} secretStorage={all.data.secret_storage} reload={all.reload} />;
}

function Form({ kind, ch, secretStorage, reload }: { kind: ChannelKind; ch: ChannelView; secretStorage: boolean; reload: () => Promise<void> }) {
  const router = useRouter();
  const t = useT();
  const spec = SPEC[kind];
  const [enabled, setEnabled] = useState(ch.enabled);
  const [config, setConfig] = useState<Record<string, string>>(() => Object.fromEntries(spec.config.map((f) => [f.key, initialValue(f, ch.config[f.key])])));
  const [events, setEvents] = useState<string[]>(ch.events);
  const [time, setTime] = useState(ch.summary_time ?? "08:00");
  const [tz, setTz] = useState(ch.timezone ?? "Europe/Berlin");
  const [replacing, setReplacing] = useState(!ch.secret_set);
  const [secret, setSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const zoneList = useMemo(() => zones(), []);

  const label = channelLabel(kind);
  // Neue Adresse: der gespeicherte Schlüssel geht nicht mit, er muss neu eingegeben werden.
  const addressChanged =
    ch.secret_set && spec.secret !== null && (ADDRESS_KEYS[kind] ?? []).some((k) => (config[k] ?? "").trim() !== initialValue(spec.config.find((f) => f.key === k)!, ch.config[k]).trim());
  const needsSecret = spec.secret?.required === true && (!ch.secret_set || addressChanged) && secret === "";
  const keyMissing = spec.secret !== null && !secretStorage;
  const dirty =
    enabled !== ch.enabled ||
    secret !== "" ||
    clearSecret ||
    spec.config.some((f) => (config[f.key] ?? "") !== initialValue(f, ch.config[f.key])) ||
    events.slice().sort().join() !== ch.events.slice().sort().join() ||
    (events.includes("daily_summary") && (time !== (ch.summary_time ?? "08:00") || tz !== (ch.timezone ?? "Europe/Berlin")));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    if (enabled && needsSecret) {
      setError(t("monitoring.ch.missing", { label: spec.secret ? t(spec.secret.label) : t("monitoring.ch.credentials") }));
      return;
    }
    setSaving(true);
    try {
      const body: Record<string, unknown> = { enabled, config: Object.fromEntries(spec.config.map((f) => [f.key, config[f.key]?.trim() ?? ""])), events };
      if (secret !== "") body.secret = secret;
      if (clearSecret) body.clear_secret = true;
      if (events.includes("daily_summary")) {
        body.summary_time = time;
        body.timezone = tz.trim();
      }
      await api.put(`/notifications/${kind}`, body);
      // Nach dem Speichern zeigt das Feld wieder „Gespeichert“ (oder bleibt offen, wenn nichts gespeichert ist).
      setReplacing(clearSecret ? true : !(secret !== "" || ch.secret_set));
      setSecret("");
      setClearSecret(false);
      toast.success(t("monitoring.ch.saved", { label }));
      await reload();
    } catch (err) {
      // Serverfehler zeigt der API-Client als Toast.
      if (!(err instanceof ApiError)) setError(t("monitoring.ch.saveFailed"));
    } finally {
      setSaving(false);
    }
  }

  async function sendTest() {
    setTesting(true);
    setError(null);
    try {
      const r = await api.post<{ ok: boolean; result: string }>(`/notifications/${kind}/test`, undefined, { what: t("monitoring.ch.testFailed") });
      if (r.ok) toast.success(t("monitoring.ch.testSent"));
      else toast.warning(t("monitoring.ch.testNotDelivered", { result: r.result }));
      await reload();
    } catch {
      // Der API-Client hat den Fehler bereits als Toast gemeldet.
    } finally {
      setTesting(false);
    }
  }

  return (
    <>
      <PageHeader title={label} />
      <SectionHeader
        title={t("monitoring.ch.section")}
        actions={
          <Button onClick={() => void sendTest()} busy={testing} disabled={dirty || !ch.enabled}>
            {t("monitoring.ch.sendTest")}
          </Button>
        }
      />
      <p className="mb-4 max-w-prose text-fg2">{t(spec.intro)}</p>

      {ch.from_env ? (
        <p className="mb-4 max-w-prose border-l-4 border-accent bg-accent-soft px-3 py-2">
          {t("monitoring.ch.envPre")} (<Mono>PATCHWATCH_NTFY_*</Mono>). {t("monitoring.ch.envPost")}
        </p>
      ) : null}
      {keyMissing ? (
        <p className="mb-4 max-w-prose border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
          <Mono>PATCHWATCH_SECRET_KEY</Mono> {t("monitoring.ch.keyMissing", { label: spec.secret ? t(spec.secret.label) : "" })}{" "}
          <Mono>openssl rand -base64 32</Mono>{t("monitoring.ch.keyMissingPost")}
        </p>
      ) : null}
      {ch.last_error ? (
        <p role="status" className="mb-4 flex max-w-prose items-start gap-2 border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
          <Icon name="warn" />
          {t("monitoring.ch.lastFailed", { error: translateServer(ch.last_error) })}
        </p>
      ) : null}
      {error ? <div className="mb-4 max-w-prose"><ErrorNote message={error} /></div> : null}

      <form onSubmit={(e) => void save(e)} className="max-w-xl xl:max-w-[64rem]">
        <Checkbox className="mb-4" label={t("monitoring.ch.active")} checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />

        <div className="xl:grid xl:grid-cols-2 xl:items-start xl:gap-x-12">
        {spec.config.length > 0 || spec.secret ? (
          <fieldset className="mb-6 flex flex-col gap-4">
            <legend className="mb-2 text-lg font-semibold">{t("monitoring.ch.access")}</legend>
            {spec.config.map((f) => (
              <div key={f.key}>
                <Field label={t(f.label)}>
                  {f.options ? (
                    <Select value={config[f.key] ?? ""} onChange={(e) => setConfig({ ...config, [f.key]: e.target.value })}>
                      {f.options.map((o) => (
                        <option key={o.value} value={o.value}>
                          {o.labelKey ? t(o.labelKey) : o.label}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <TextInput
                      value={config[f.key] ?? ""}
                      onChange={(e) => setConfig({ ...config, [f.key]: e.target.value })}
                      placeholder={f.placeholder}
                      autoComplete="off"
                      spellCheck={false}
                      maxLength={300}
                      className={f.plain ? "" : "font-mono"}
                    />
                  )}
                </Field>
                {f.hint ? <p className="mt-1 text-xs text-fg3">{t(f.hint)}</p> : null}
              </div>
            ))}
            {spec.secret ? (
              <div>
                {ch.secret_set && !replacing && !addressChanged ? (
                  <>
                    <p className="mb-1 text-xs font-semibold text-fg2">{t(spec.secret.label)}</p>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex min-h-8 items-center gap-1.5 border border-line bg-sunk px-2 text-fg2">
                        <Icon name="ok" /> {t("monitoring.ch.stored")}
                      </span>
                      <Button onClick={() => setReplacing(true)} disabled={keyMissing}>
                        {t("monitoring.ch.replace")}
                      </Button>
                      {!spec.secret.required || !enabled ? (
                        <Button variant="danger" onClick={() => setClearSecret(!clearSecret)} aria-pressed={clearSecret}>
                          {clearSecret ? t("monitoring.ch.removeUndo") : t("monitoring.ch.remove")}
                        </Button>
                      ) : null}
                    </div>
                    {clearSecret ? <p className="mt-1 text-xs text-warn">{t("monitoring.ch.removeOnSave")}</p> : null}
                  </>
                ) : (
                  <>
                    <Field label={`${t(spec.secret.label)}${addressChanged ? t("monitoring.ch.suffixNew") : ch.secret_set ? t("monitoring.ch.suffixReplaces") : spec.secret.required ? "" : t("monitoring.ch.suffixOptional")}`}>
                      <TextInput
                        type="password"
                        value={secret}
                        onChange={(e) => setSecret(e.target.value)}
                        autoComplete="new-password"
                        spellCheck={false}
                        maxLength={2048}
                        disabled={keyMissing}
                        className="font-mono"
                      />
                    </Field>
                    {addressChanged ? <p className="mt-1 text-xs text-warn">{t("monitoring.ch.addressHint")}</p> : null}
                    {ch.secret_set && !addressChanged ? (
                      <Button
                        className="mt-2"
                        onClick={() => {
                          setReplacing(false);
                          setSecret("");
                        }}
                      >
                        {t("monitoring.ch.keepStored")}
                      </Button>
                    ) : null}
                  </>
                )}
                <p className="mt-1 text-xs text-fg3">{t(spec.secret.hint)} {t("monitoring.ch.secretNote")}</p>
              </div>
            ) : null}
          </fieldset>
        ) : null}

        <fieldset className="mb-6">
          <legend className="mb-2 text-lg font-semibold">{t("monitoring.ch.events")}</legend>
          <ul className="flex flex-col gap-1">
            {EVENTS.map((ev) => (
              <li key={ev.id}>
                <Checkbox
                  label={ev.label}
                  hint={ev.hint}
                  checked={events.includes(ev.id)}
                  onChange={(e) => setEvents(e.target.checked ? [...events, ev.id] : events.filter((x) => x !== ev.id))}
                />
              </li>
            ))}
          </ul>
          {events.includes("daily_summary") ? (
            <div className="mt-4 flex flex-wrap gap-4 border-l-4 border-line pl-3">
              <Field label={t("monitoring.ch.time")}>
                <TextInput type="time" value={time} onChange={(e) => setTime(e.target.value)} required className="w-32" />
              </Field>
              <Field label={t("monitoring.ch.zone")}>
                <TextInput list="zones" value={tz} onChange={(e) => setTz(e.target.value)} required maxLength={64} className="w-56" autoComplete="off" />
              </Field>
              <datalist id="zones">
                {zoneList.map((z) => (
                  <option key={z} value={z} />
                ))}
              </datalist>
            </div>
          ) : null}
          <p className="mt-3 text-xs text-fg3">{t("monitoring.ch.proxmoxNote")}</p>
        </fieldset>

        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" variant="primary" busy={saving} disabled={!dirty}>
            {t("monitoring.ch.save")}
          </Button>
          {/* Gleiche Form wie Speichern (Knopf statt losem Link in der Knopfreihe). */}
          <Button onClick={() => router.push("/notifications")}>{t("monitoring.ch.back")}</Button>
        </div>
        {dirty ? <p className="mt-2 text-xs text-fg3">{t("monitoring.ch.dirty")}</p> : null}
      </form>

      <section aria-labelledby="res-h" className="mt-8 max-w-xl">
        <h2 id="res-h" className="mb-1 text-lg font-semibold">
          {t("monitoring.ch.result")}
        </h2>
        {ch.last_error ? (
          <p className="text-warn">{t("monitoring.ch.resultError", { error: translateServer(ch.last_error) })}</p>
        ) : ch.last_ok_at ? (
          <p>
            {t("monitoring.ch.resultOk")} <RelTime iso={ch.last_ok_at} />.
          </p>
        ) : (
          <p className="text-fg3">{t("monitoring.ch.resultNone")}</p>
        )}
      </section>
    </>
  );
}
