"use client";

import { useState } from "react";
import { api, ApiError } from "@/lib/api";
import { toast } from "@/lib/toastStore";
import { useApi } from "@/lib/useApi";
import { Button, Field, Select, Switch, TextInput } from "@/components/Controls";
import { CodeField } from "@/components/CopyButton";
import { Dialog } from "@/components/Dialog";
import { FilterGroup } from "@/components/FilterGroup";
import { Mono } from "@/components/Version";
import { passiveCurl, type Category, type Service } from "@/lib/monitoring";
import { activeLang, tr, useT } from "@/i18n";
import { categoryLabel, stateInfo } from "@/lib/monitoring";
import { MAX_IMPORT_BYTES, MAX_IMPORT_SERVICES, parseNagiosServices, type NagiosService } from "@/lib/nagiosCfg";

function FormError({ message }: { message: string | null }) {
  return message ? (
    <p role="alert" className="mb-3 border-l-2 border-crit bg-crit-soft px-3 py-2 text-sm text-crit">
      {message}
    </p>
  ) : null;
}

const errText = (e: unknown) => (e instanceof ApiError ? e.message : tr("monitoring.dlg.unreachable"));

/** Der Token eines passiven Checks: nur jetzt sichtbar, dazu der Aufruf für das Skript. */
export function PassiveToken({ name, token, onDone }: { name: string; token: string; onDone: () => void }) {
  const t = useT();
  const origin = typeof window === "undefined" ? "https://patchwatch.example.org" : window.location.origin;
  return (
    <>
      <p className="mb-3 border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
        {t("monitoring.dlg.tokenPre")} <strong>{name}</strong> {t("monitoring.dlg.tokenPost")}
      </p>
      <p className="mb-1 text-xs font-semibold text-fg2">{t("monitoring.dlg.step1")}</p>
      <CodeField className="mb-4" text={token} label={t("monitoring.dlg.copyToken")} />
      <p className="mb-1 text-xs font-semibold text-fg2">{t("monitoring.dlg.step2")}</p>
      <CodeField className="mb-1" text={`PW_CHECK_TOKEN=$(cat /etc/pw-check.token)\n${passiveCurl(origin)}`} label={t("monitoring.dlg.copyCommand")} />
      <p className="mb-4 text-xs text-fg2">
        {t("monitoring.dlg.outPre")} <Mono>|</Mono> {t("monitoring.dlg.outMid")} <Mono>size=12GB duration=345s</Mono>{t("monitoring.dlg.outPost")}
      </p>
      <div className="flex justify-end">
        <Button variant="primary" onClick={onDone}>
          {t("monitoring.dlg.tokenDone")}
        </Button>
      </div>
    </>
  );
}

type Kind = "passive" | "external";

/**
 * Neuen passiven oder externen Check anlegen. Agent-Checks entstehen auf dem Host (`/etc/patchwatch/checks.d`).
 * Die Dialoge dieser Datei werden nur eingehängt, solange sie offen sind (frischer Zustand bei jedem Öffnen).
 */
export function NewCheckDialog({
  open,
  onClose,
  onCreated,
  hostId,
  initialKind = "passive",
}: {
  open: boolean;
  onClose: () => void;
  onCreated: () => void;
  hostId?: number;
  initialKind?: Kind;
}) {
  const t = useT();
  const hosts = useApi<{ id: number; name: string }[]>(open ? "/hosts" : null);
  const kinds: readonly { id: Kind; label: string }[] = [
    { id: "passive", label: t("monitoring.dlg.kindPassive") },
    { id: "external", label: t("monitoring.dlg.kindExternal") },
  ];
  const [kind, setKind] = useState<Kind>(initialKind);
  const [name, setName] = useState("");
  const [category, setCategory] = useState<Category>(initialKind === "external" ? "reachability" : "other");
  const [host, setHost] = useState(hostId ? String(hostId) : "");
  const [hours, setHours] = useState("26");
  const [stale, setStale] = useState("critical");
  const [type, setType] = useState("http");
  const [target, setTarget] = useState("");
  const [port, setPort] = useState("");
  const [interval, setIntervalSecs] = useState("300");
  const [timeout, setTimeoutSecs] = useState("5");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null);
  // Import einer Nagios-Datei: erkannte Services, danach das Ergebnis (Tokens nur jetzt sichtbar).
  const [found, setFound] = useState<NagiosService[] | null>(null);
  const [imported, setImported] = useState<{ made: { name: string; token: string }[]; failed: { name: string; why: string }[] } | null>(null);

  async function pickFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    if (file.size > MAX_IMPORT_BYTES) return setError(t("monitoring.dlg.fileTooBig"));
    const list = parseNagiosServices(await file.text());
    if (list.length === 0) return setError(t("monitoring.dlg.noServices"));
    if (list.length > MAX_IMPORT_SERVICES) return setError(t("monitoring.dlg.tooMany", { n: list.length, max: MAX_IMPORT_SERVICES }));
    setFound(list);
  }

  async function runImport() {
    if (!found) return;
    setBusy(true);
    const made: { name: string; token: string }[] = [];
    const failed: { name: string; why: string }[] = [];
    const ids = new Map((hosts.data ?? []).map((h) => [h.name.toLowerCase(), h.id] as const));
    // Nacheinander, damit die Ratenbegrenzung des Servers nicht greift und die Reihenfolge erhalten bleibt.
    for (const svc of found) {
      try {
        const r = await api.post<Service & { token?: string }>(
          "/monitoring/services",
          { kind: "passive", name: svc.name, category: "other", host_id: ids.get(svc.host.toLowerCase()) ?? (hostId ?? null), freshness_secs: 26 * 3600, stale_state: "critical" },
          { silent: true },
        );
        if (r.token) made.push({ name: r.name, token: r.token });
      } catch (err) {
        failed.push({ name: svc.name, why: errText(err) });
      }
    }
    setBusy(false);
    setFound(null);
    setImported({ made, failed });
    onCreated();
  }

  function close() {
    setCreated(null);
    setFound(null);
    setImported(null);
    onClose();
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const base = { kind, name: name.trim(), category, host_id: host ? Number(host) : null };
    const body =
      kind === "passive"
        ? { ...base, freshness_secs: Math.round(Number(hours.replace(",", ".")) * 3600), stale_state: stale }
        : {
            ...base,
            ext_type: type,
            target: target.trim(),
            port: type === "tcp" && port ? Number(port) : null,
            interval_secs: Number(interval),
            timeout_secs: Number(timeout),
          };
    try {
      const r = await api.post<Service & { token?: string }>("/monitoring/services", body, { silent: true });
      onCreated();
      if (r.token) setCreated({ name: r.name, token: r.token });
      else {
        toast.success(t("monitoring.dlg.created", { name: r.name }));
        close();
      }
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={created ? t("monitoring.dlg.titleCreated", { name: created.name }) : imported ? t("monitoring.dlg.titleImported") : t("monitoring.dlg.titleNew")} onClose={close} dismissible={!created && !imported && !busy}>
      {imported ? (
        <>
          <p className="mb-3 border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
            {t("monitoring.dlg.tokensNotice")}
          </p>
          <p className="mb-2 text-sm">{imported.failed.length ? t("monitoring.dlg.madeSome", { n: imported.made.length, f: imported.failed.length }) : t("monitoring.dlg.madeOk", { n: imported.made.length })}</p>
          <ul className="m-0 mb-3 flex list-none flex-col gap-2 p-0">
            {imported.made.map((c) => (
              <li key={c.name}>
                <p className="mb-1 text-xs font-semibold text-fg2">{c.name}</p>
                <CodeField text={c.token} label={t("monitoring.dlg.copyTokenOf", { name: c.name })} />
              </li>
            ))}
          </ul>
          {imported.failed.length ? (
            <ul className="mb-3 list-disc pl-5 text-sm text-crit">
              {imported.failed.map((f) => (
                <li key={f.name}>
                  <Mono>{f.name}</Mono>: {f.why}
                </li>
              ))}
            </ul>
          ) : null}
          <p className="mb-3 text-xs text-fg2">{t("monitoring.dlg.importNote")}</p>
          <div className="flex justify-end">
            <Button variant="primary" onClick={close}>
              {t("monitoring.dlg.tokensDone")}
            </Button>
          </div>
        </>
      ) : found ? (
        <>
          <p className="mb-2 text-sm">
            {t("monitoring.dlg.found", { n: found.length })}
          </p>
          <ul className="mb-3 max-h-64 list-none overflow-auto border-y border-line p-0 text-sm">
            {found.map((f, i) => (
              <li key={`${f.name}-${i}`} className="flex flex-wrap gap-x-3 border-b border-line px-2 py-1 last:border-b-0">
                <Mono>{f.name}</Mono>
                <span className="text-fg2">{f.host || t("monitoring.dlg.noHost")}</span>
              </li>
            ))}
          </ul>
          <div className="flex justify-end gap-2">
            <Button onClick={() => setFound(null)}>{t("monitoring.dlg.back")}</Button>
            <Button variant="primary" busy={busy} onClick={() => void runImport()}>
              {t("monitoring.dlg.createN", { n: found.length })}
            </Button>
          </div>
        </>
      ) : created ? (
        <PassiveToken name={created.name} token={created.token} onDone={close} />
      ) : (
        <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
          <FormError message={error} />
          <Field label={t("monitoring.dlg.importFile")}>
            <input type="file" accept=".cfg,.conf,.txt" onChange={(e) => void pickFile(e)} className="max-w-full text-sm text-fg2 file:mr-3 file:min-h-8 file:rounded-[3px] file:border file:border-control file:bg-sunk file:px-3 file:text-fg max-md:file:min-h-11" />
          </Field>
          <FilterGroup
            label={t("monitoring.dlg.kindLabel")}
            options={kinds}
            value={kind}
            onChange={(k) => {
              setKind(k);
              setCategory(k === "external" ? "reachability" : "other");
            }}
          />
          <p className="m-0 text-xs text-fg2">
            {kind === "passive" ? t("monitoring.dlg.helpPassive") : t("monitoring.dlg.helpExternal")}{" "}
            {t("monitoring.dlg.helpAgentPre")} <Mono>/etc/patchwatch/checks.d</Mono>.
          </p>
          <Field label={t("monitoring.dlg.name")}>
            <TextInput value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} pattern="[A-Za-z0-9._\-]+" className="w-[24ch] max-w-full font-mono" placeholder={kind === "passive" ? t("monitoring.dlg.namePassivePh") : "web-https"} />
          </Field>
          <div className="flex flex-wrap gap-3">
            <Field label={t("monitoring.dlg.category")}>
              <Select value={category} onChange={(e) => setCategory(e.target.value as Category)} aria-label={t("monitoring.dlg.category")}>
                <option value="system">{categoryLabel("system")}</option>
                <option value="reachability">{categoryLabel("reachability")}</option>
                <option value="other">{categoryLabel("other")}</option>
              </Select>
            </Field>
            <Field label={t("monitoring.dlg.hostOptional")}>
              <Select value={host} onChange={(e) => setHost(e.target.value)} aria-label={t("monitoring.dlg.host")}>
                <option value="">{t("monitoring.dlg.noHostOpt")}</option>
                {(hosts.data ?? []).map((h) => (
                  <option key={h.id} value={String(h.id)}>
                    {h.name}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          {kind === "passive" ? (
            <div className="flex flex-wrap gap-3">
              <Field label={t("monitoring.dlg.hours")}>
                <TextInput value={hours} onChange={(e) => setHours(e.target.value)} inputMode="decimal" required className="w-[8ch]" />
              </Field>
              <Field label={t("monitoring.dlg.onMissing")}>
                <Select value={stale} onChange={(e) => setStale(e.target.value)} aria-label={t("monitoring.dlg.onMissing")}>
                  <option value="critical">{stateInfo(2).label}</option>
                  <option value="unknown">{stateInfo(3).label}</option>
                </Select>
              </Field>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-3">
                <Field label={t("monitoring.dlg.type")}>
                  <Select value={type} onChange={(e) => setType(e.target.value)} aria-label={t("monitoring.dlg.type")}>
                    <option value="http">{t("monitoring.dlg.typeHttp")}</option>
                    <option value="tcp">{t("monitoring.dlg.typeTcp")}</option>
                    <option value="ping">{t("monitoring.dlg.typePing")}</option>
                  </Select>
                </Field>
                <Field label={type === "http" ? t("monitoring.dlg.url") : t("monitoring.dlg.hostnameOrIp")}>
                  <TextInput value={target} onChange={(e) => setTarget(e.target.value)} required className="w-[40ch] max-w-full font-mono" placeholder={type === "http" ? "https://example.org/health" : "example.org"} />
                </Field>
                {type === "tcp" ? (
                  <Field label={t("monitoring.dlg.port")}>
                    <TextInput value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" required className="w-[8ch]" />
                  </Field>
                ) : null}
              </div>
              <div className="flex flex-wrap gap-3">
                <Field label={t("monitoring.dlg.interval")}>
                  <TextInput value={interval} onChange={(e) => setIntervalSecs(e.target.value)} inputMode="numeric" required className="w-[10ch]" />
                </Field>
                <Field label={t("monitoring.dlg.timeout")}>
                  <TextInput value={timeout} onChange={(e) => setTimeoutSecs(e.target.value)} inputMode="numeric" required className="w-[8ch]" />
                </Field>
              </div>
            </>
          )}
          <div className="mt-1 flex justify-end gap-2">
            <Button onClick={close}>{t("monitoring.dlg.cancel")}</Button>
            <Button variant="primary" type="submit" busy={busy}>
              {t("monitoring.dlg.create")}
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

type DurationId = "1" | "4" | "24" | "custom";

/** Wartungsfenster ab jetzt: für einen Check, einen Host oder alle Checks. */
export function MaintenanceDialog({
  open,
  onClose,
  onDone,
  scope,
  label,
}: {
  open: boolean;
  onClose: () => void;
  onDone: () => void;
  scope: { service_id?: number; host_id?: number };
  label: string;
}) {
  const t = useT();
  const durations: readonly { id: DurationId; label: string }[] = [
    { id: "1", label: t("monitoring.dlg.dur1") },
    { id: "4", label: t("monitoring.dlg.dur4") },
    { id: "24", label: t("monitoring.dlg.dur24") },
    { id: "custom", label: t("monitoring.dlg.durCustom") },
  ];
  const [dur, setDur] = useState<DurationId>("4");
  const [until, setUntil] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const ends = dur === "custom" ? new Date(until) : new Date(Date.now() + Number(dur) * 3600_000);
    if (Number.isNaN(ends.getTime())) {
      setError(t("monitoring.dlg.needEnd"));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.post("/monitoring/maintenance", { ...scope, ends_at: ends.toISOString(), comment }, { silent: true });
      toast.success(t("monitoring.dlg.maintPlanned", { label, until: ends.toLocaleString(activeLang() === "en" ? "en-GB" : "de-DE", { dateStyle: "short", timeStyle: "short" }) }));
      onDone();
      onClose();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={t("monitoring.dlg.maintTitle")} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <FormError message={error} />
        <p className="m-0 text-sm text-fg2">
          {t("monitoring.dlg.maintForPre")} <strong>{label}</strong>{t("monitoring.dlg.maintForPost")}
        </p>
        <FilterGroup label={t("monitoring.dlg.duration")} options={durations} value={dur} onChange={setDur} />
        {dur === "custom" ? (
          <Field label={t("monitoring.dlg.end")}>
            <TextInput type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} required className="w-[24ch]" />
          </Field>
        ) : null}
        <Field label={t("monitoring.dlg.commentOpt")}>
          <TextInput value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} className="w-full" placeholder={t("monitoring.dlg.maintCommentPh")} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>{t("monitoring.dlg.cancel")}</Button>
          <Button variant="primary" type="submit" busy={busy}>
            {t("monitoring.dlg.maintTitle")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Problem bestätigen: keine Wiederholungen mehr bis zum nächsten harten Wechsel. */
export function AckDialog({ open, onClose, onDone, service }: { open: boolean; onClose: () => void; onDone: () => void; service: Service }) {
  const t = useT();
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post(`/monitoring/services/${service.id}/ack`, { comment }, { silent: true });
      toast.success(t("monitoring.dlg.ackToast", { name: service.name }));
      onDone();
      onClose();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={open} title={t("monitoring.dlg.ackTitle")} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <FormError message={error} />
        <p className="m-0 text-sm text-fg2">
          <strong>{service.name}</strong> {t("monitoring.dlg.ackText")}
        </p>
        <Field label={t("monitoring.dlg.commentOpt")}>
          <TextInput value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} className="w-full" placeholder={t("monitoring.dlg.ackCommentPh")} />
        </Field>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>{t("monitoring.dlg.cancel")}</Button>
          <Button variant="primary" type="submit" busy={busy}>
            {t("monitoring.dlg.ackSubmit")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Bewertung eines Checks: Fehlversuche, Frist, Zustand bei Ausbleiben, Benachrichtigung; bei externen Checks das Ziel. */
export function CheckSettingsDialog({ open, onClose, onDone, service }: { open: boolean; onClose: () => void; onDone: () => void; service: Service }) {
  const t = useT();
  const [custom, setCustom] = useState(service.max_attempts_custom !== null);
  const [attempts, setAttempts] = useState(String(service.max_attempts));
  const [hours, setHours] = useState(String(Math.round((service.freshness_secs / 3600) * 100) / 100));
  const [freshCustom, setFreshCustom] = useState(service.freshness_custom !== null || service.kind === "passive");
  const [stale, setStale] = useState(service.stale_state === 2 ? "critical" : "unknown");
  const [notify, setNotify] = useState(service.notify);
  const [target, setTarget] = useState(service.external?.target ?? "");
  const [port, setPort] = useState(service.external?.port ? String(service.external.port) : "");
  const [interval, setIntervalSecs] = useState(String(service.interval_secs));
  const [timeout, setTimeoutSecs] = useState(String(service.external?.timeout_secs ?? 5));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const body: Record<string, unknown> = { max_attempts: custom ? Number(attempts) : null, stale_state: stale, notify };
    if (service.kind !== "external") body.freshness_secs = freshCustom ? Math.round(Number(hours.replace(",", ".")) * 3600) : null;
    if (service.kind === "external") {
      body.target = target.trim();
      body.port = service.external?.type === "tcp" ? Number(port) : null;
      body.interval_secs = Number(interval);
      body.timeout_secs = Number(timeout);
    }
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/monitoring/services/${service.id}`, body, { silent: true });
      toast.success(t("monitoring.dlg.settingsSaved", { name: service.name }));
      onDone();
      onClose();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={t("monitoring.dlg.settingsTitle", { name: service.name })} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <FormError message={error} />
        <Switch label={t("monitoring.dlg.customAttempts")} hint={t("monitoring.dlg.customAttemptsHint")} checked={custom} onChange={(e) => setCustom(e.target.checked)} />
        {custom ? (
          <Field label={t("monitoring.dlg.attempts")}>
            <TextInput value={attempts} onChange={(e) => setAttempts(e.target.value)} inputMode="numeric" className="w-[8ch]" />
          </Field>
        ) : null}
        {service.kind !== "external" ? (
          <>
            {service.kind === "agent" ? (
              <Switch label={t("monitoring.dlg.customDeadline")} hint={t("monitoring.dlg.customDeadlineHint", { n: Math.round((service.interval_secs * 2 + 120) / 60) })} checked={freshCustom} onChange={(e) => setFreshCustom(e.target.checked)} />
            ) : null}
            {freshCustom ? (
              <Field label={t("monitoring.dlg.hours")}>
                <TextInput value={hours} onChange={(e) => setHours(e.target.value)} inputMode="decimal" className="w-[8ch]" />
              </Field>
            ) : null}
            <Field label={t("monitoring.dlg.onMissing")}>
              <Select value={stale} onChange={(e) => setStale(e.target.value)} aria-label={t("monitoring.dlg.onMissing")}>
                <option value="critical">{stateInfo(2).label}</option>
                <option value="unknown">{stateInfo(3).label}</option>
              </Select>
            </Field>
          </>
        ) : (
          <>
            <Field label={service.external?.type === "http" ? t("monitoring.dlg.url") : t("monitoring.dlg.hostnameOrIp")}>
              <TextInput value={target} onChange={(e) => setTarget(e.target.value)} className="w-[40ch] max-w-full font-mono" />
            </Field>
            <div className="flex flex-wrap gap-3">
              {service.external?.type === "tcp" ? (
                <Field label={t("monitoring.dlg.port")}>
                  <TextInput value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" className="w-[8ch]" />
                </Field>
              ) : null}
              <Field label={t("monitoring.dlg.interval")}>
                <TextInput value={interval} onChange={(e) => setIntervalSecs(e.target.value)} inputMode="numeric" className="w-[10ch]" />
              </Field>
              <Field label={t("monitoring.dlg.timeout")}>
                <TextInput value={timeout} onChange={(e) => setTimeoutSecs(e.target.value)} inputMode="numeric" className="w-[8ch]" />
              </Field>
            </div>
          </>
        )}
        <Switch label={t("monitoring.dlg.notify")} hint={t("monitoring.dlg.notifyHint")} checked={notify} onChange={(e) => setNotify(e.target.checked)} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>{t("monitoring.dlg.cancel")}</Button>
          <Button variant="primary" type="submit" busy={busy}>
            {t("monitoring.dlg.save")}
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
