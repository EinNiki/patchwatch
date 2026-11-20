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

function FormError({ message }: { message: string | null }) {
  return message ? (
    <p role="alert" className="mb-3 border-l-2 border-crit bg-crit-soft px-3 py-2 text-sm text-crit">
      {message}
    </p>
  ) : null;
}

const errText = (e: unknown) => (e instanceof ApiError ? e.message : "Server nicht erreichbar");

/** Der Token eines passiven Checks: nur jetzt sichtbar, dazu der Aufruf für das Skript. */
export function PassiveToken({ name, token, onDone }: { name: string; token: string; onDone: () => void }) {
  const origin = typeof window === "undefined" ? "https://patchwatch.example.org" : window.location.origin;
  return (
    <>
      <p className="mb-3 border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
        Der Token für <strong>{name}</strong> wird nur jetzt angezeigt. Der Server speichert nur einen Hash. Er darf nur Ergebnisse für genau
        diesen Check melden.
      </p>
      <p className="mb-1 text-xs font-semibold text-fg2">1. Token kopieren und auf dem meldenden System ablegen (z. B. Datei mit Rechten 0600)</p>
      <CodeField className="mb-4" text={token} label="Token kopieren" />
      <p className="mb-1 text-xs font-semibold text-fg2">2. Am Ende des Skripts melden (Exit-Code 0 OK, 1 Warnung, 2 Kritisch, 3 Unbekannt)</p>
      <CodeField className="mb-1" text={`PW_CHECK_TOKEN=$(cat /etc/backup/pw-check.token)\n${passiveCurl(origin)}`} label="Befehl kopieren" />
      <p className="mb-4 text-xs text-fg2">
        Die Ausgabe folgt dem Nagios-Format: erste Zeile Statustext, nach <Mono>|</Mono> Messwerte wie <Mono>size=12GB duration=345s</Mono>.
        Beispiele für restic, borg und rsync stehen in der README (Abschnitt „Monitoring“).
      </p>
      <div className="flex justify-end">
        <Button variant="primary" onClick={onDone}>
          Fertig, Token gesichert
        </Button>
      </div>
    </>
  );
}

const KINDS = [
  { id: "passive", label: "Passiv: ein Skript meldet" },
  { id: "external", label: "Extern: der Server prüft" },
] as const;
type Kind = (typeof KINDS)[number]["id"];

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
  const hosts = useApi<{ id: number; name: string }[]>(open ? "/hosts" : null);
  const [kind, setKind] = useState<Kind>(initialKind);
  const [name, setName] = useState("");
  const [category, setCategory] = useState<Category>(initialKind === "external" ? "reachability" : "backup");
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

  function close() {
    setCreated(null);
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
        toast.success(`Check ${r.name} angelegt. Die erste Prüfung läuft in wenigen Sekunden.`);
        close();
      }
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={created ? `Check ${created.name} angelegt` : "Check hinzufügen"} onClose={close} dismissible={!created}>
      {created ? (
        <PassiveToken name={created.name} token={created.token} onDone={close} />
      ) : (
        <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
          <FormError message={error} />
          <FilterGroup
            label="Art des Checks"
            options={KINDS}
            value={kind}
            onChange={(k) => {
              setKind(k);
              setCategory(k === "external" ? "reachability" : "backup");
            }}
          />
          <p className="m-0 text-xs text-fg2">
            {kind === "passive"
              ? "Für Backup-Skripte, NAS und Systeme ohne Agent: das Skript meldet sein Ergebnis per HTTPS mit einem eigenen Token. Bleibt die Meldung länger als die Frist aus, schlägt der Check Alarm."
              : "Der Server prüft Erreichbarkeit von außen. Interne Ziele nur, wenn sie in PATCHWATCH_MONITOR_ALLOWED_TARGETS freigegeben sind; Loopback und Metadaten-Adressen nie."}{" "}
            Checks auf einem Host mit Agent stehen dort in <Mono>/etc/patchwatch/checks.d</Mono>.
          </p>
          <Field label="Name">
            <TextInput value={name} onChange={(e) => setName(e.target.value)} required maxLength={64} pattern="[A-Za-z0-9._\-]+" className="w-[24ch] max-w-full font-mono" placeholder={kind === "passive" ? "nas-backup" : "web-https"} />
          </Field>
          <div className="flex flex-wrap gap-3">
            <Field label="Kategorie">
              <Select value={category} onChange={(e) => setCategory(e.target.value as Category)} aria-label="Kategorie">
                <option value="backup">Backup</option>
                <option value="system">System</option>
                <option value="reachability">Erreichbarkeit</option>
                <option value="other">Sonstiges</option>
              </Select>
            </Field>
            <Field label="Host (optional)">
              <Select value={host} onChange={(e) => setHost(e.target.value)} aria-label="Host">
                <option value="">kein Host</option>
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
              <Field label="Frist in Stunden">
                <TextInput value={hours} onChange={(e) => setHours(e.target.value)} inputMode="decimal" required className="w-[8ch]" />
              </Field>
              <Field label="Bei Ausbleiben">
                <Select value={stale} onChange={(e) => setStale(e.target.value)} aria-label="Bei Ausbleiben">
                  <option value="critical">Kritisch</option>
                  <option value="unknown">Unbekannt</option>
                </Select>
              </Field>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-3">
                <Field label="Typ">
                  <Select value={type} onChange={(e) => setType(e.target.value)} aria-label="Typ">
                    <option value="http">HTTP(S)</option>
                    <option value="tcp">TCP-Port</option>
                    <option value="ping">Ping</option>
                  </Select>
                </Field>
                <Field label={type === "http" ? "URL" : "Hostname oder IP"}>
                  <TextInput value={target} onChange={(e) => setTarget(e.target.value)} required className="w-[40ch] max-w-full font-mono" placeholder={type === "http" ? "https://example.org/health" : "example.org"} />
                </Field>
                {type === "tcp" ? (
                  <Field label="Port">
                    <TextInput value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" required className="w-[8ch]" />
                  </Field>
                ) : null}
              </div>
              <div className="flex flex-wrap gap-3">
                <Field label="Intervall in Sekunden">
                  <TextInput value={interval} onChange={(e) => setIntervalSecs(e.target.value)} inputMode="numeric" required className="w-[10ch]" />
                </Field>
                <Field label="Timeout in Sekunden">
                  <TextInput value={timeout} onChange={(e) => setTimeoutSecs(e.target.value)} inputMode="numeric" required className="w-[8ch]" />
                </Field>
              </div>
            </>
          )}
          <div className="mt-1 flex justify-end gap-2">
            <Button onClick={close}>Abbrechen</Button>
            <Button variant="primary" type="submit" busy={busy}>
              Check anlegen
            </Button>
          </div>
        </form>
      )}
    </Dialog>
  );
}

const DURATIONS = [
  { id: "1", label: "1 h" },
  { id: "4", label: "4 h" },
  { id: "24", label: "24 h" },
  { id: "custom", label: "Bis …" },
] as const;
type DurationId = (typeof DURATIONS)[number]["id"];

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
  const [dur, setDur] = useState<DurationId>("4");
  const [until, setUntil] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const ends = dur === "custom" ? new Date(until) : new Date(Date.now() + Number(dur) * 3600_000);
    if (Number.isNaN(ends.getTime())) {
      setError("Bitte ein Ende angeben.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.post("/monitoring/maintenance", { ...scope, ends_at: ends.toISOString(), comment }, { silent: true });
      toast.success(`Wartung für ${label} bis ${ends.toLocaleString("de-DE", { dateStyle: "short", timeStyle: "short" })} geplant.`);
      onDone();
      onClose();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title="Wartung planen" onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <FormError message={error} />
        <p className="m-0 text-sm text-fg2">
          Für <strong>{label}</strong>: Zustände werden weiter erfasst, aber keine Benachrichtigungen versendet. Was in der Zeit passiert, wird danach
          gemeldet.
        </p>
        <FilterGroup label="Dauer ab jetzt" options={DURATIONS} value={dur} onChange={setDur} />
        {dur === "custom" ? (
          <Field label="Ende">
            <TextInput type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} required className="w-[24ch]" />
          </Field>
        ) : null}
        <Field label="Kommentar (optional)">
          <TextInput value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} className="w-full" placeholder="z. B. Umbau des NAS" />
        </Field>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Abbrechen</Button>
          <Button variant="primary" type="submit" busy={busy}>
            Wartung planen
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Problem bestätigen: keine Wiederholungen mehr bis zum nächsten harten Wechsel. */
export function AckDialog({ open, onClose, onDone, service }: { open: boolean; onClose: () => void; onDone: () => void; service: Service }) {
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post(`/monitoring/services/${service.id}/ack`, { comment }, { silent: true });
      toast.success(`Problem von ${service.name} bestätigt.`);
      onDone();
      onClose();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={open} title="Problem bestätigen" onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <FormError message={error} />
        <p className="m-0 text-sm text-fg2">
          <strong>{service.name}</strong> bleibt im Zustand, es gibt aber keine Wiederholungen mehr. Die Bestätigung endet beim nächsten harten
          Wechsel (auch bei der Entwarnung).
        </p>
        <Field label="Kommentar (optional)">
          <TextInput value={comment} onChange={(e) => setComment(e.target.value)} maxLength={500} className="w-full" placeholder="z. B. Platte ist bestellt" />
        </Field>
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Abbrechen</Button>
          <Button variant="primary" type="submit" busy={busy}>
            Bestätigen
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

/** Bewertung eines Checks: Fehlversuche, Frist, Zustand bei Ausbleiben, Benachrichtigung; bei externen Checks das Ziel. */
export function CheckSettingsDialog({ open, onClose, onDone, service }: { open: boolean; onClose: () => void; onDone: () => void; service: Service }) {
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
      toast.success(`Bewertung von ${service.name} gespeichert.`);
      onDone();
      onClose();
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} title={`Bewertung von ${service.name}`} onClose={onClose}>
      <form onSubmit={(e) => void submit(e)} className="flex flex-col gap-3">
        <FormError message={error} />
        <Switch label="Eigene Zahl von Fehlversuchen" hint="Sonst gilt die Einstellung des Servers. Eine Angabe in der Definition auf dem Host hat Vorrang." checked={custom} onChange={(e) => setCustom(e.target.checked)} />
        {custom ? (
          <Field label="Fehlversuche bis zum Alarm (1 bis 10)">
            <TextInput value={attempts} onChange={(e) => setAttempts(e.target.value)} inputMode="numeric" className="w-[8ch]" />
          </Field>
        ) : null}
        {service.kind !== "external" ? (
          <>
            {service.kind === "agent" ? (
              <Switch label="Eigene Frist" hint={`Sonst zwei Intervalle plus zwei Minuten (${Math.round((service.interval_secs * 2 + 120) / 60)} min).`} checked={freshCustom} onChange={(e) => setFreshCustom(e.target.checked)} />
            ) : null}
            {freshCustom ? (
              <Field label="Frist in Stunden">
                <TextInput value={hours} onChange={(e) => setHours(e.target.value)} inputMode="decimal" className="w-[8ch]" />
              </Field>
            ) : null}
            <Field label="Bei Ausbleiben">
              <Select value={stale} onChange={(e) => setStale(e.target.value)} aria-label="Bei Ausbleiben">
                <option value="critical">Kritisch</option>
                <option value="unknown">Unbekannt</option>
              </Select>
            </Field>
          </>
        ) : (
          <>
            <Field label={service.external?.type === "http" ? "URL" : "Hostname oder IP"}>
              <TextInput value={target} onChange={(e) => setTarget(e.target.value)} className="w-[40ch] max-w-full font-mono" />
            </Field>
            <div className="flex flex-wrap gap-3">
              {service.external?.type === "tcp" ? (
                <Field label="Port">
                  <TextInput value={port} onChange={(e) => setPort(e.target.value)} inputMode="numeric" className="w-[8ch]" />
                </Field>
              ) : null}
              <Field label="Intervall in Sekunden">
                <TextInput value={interval} onChange={(e) => setIntervalSecs(e.target.value)} inputMode="numeric" className="w-[10ch]" />
              </Field>
              <Field label="Timeout in Sekunden">
                <TextInput value={timeout} onChange={(e) => setTimeoutSecs(e.target.value)} inputMode="numeric" className="w-[8ch]" />
              </Field>
            </div>
          </>
        )}
        <Switch label="Benachrichtigen" hint="Aus: Zustände werden erfasst, aber nie gemeldet." checked={notify} onChange={(e) => setNotify(e.target.checked)} />
        <div className="flex justify-end gap-2">
          <Button onClick={onClose}>Abbrechen</Button>
          <Button variant="primary" type="submit" busy={busy}>
            Speichern
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
