"use client";

import { Select } from "@/components/Select";
import { useRef, useState, type FormEvent } from "react";
import { Link } from "@/components/Link";
import { useAuth } from "./AuthProvider";
import { Button, TextInput } from "./Controls";
import { Dialog } from "./Dialog";
import { ConfirmDialog } from "./ConfirmDialog";
import { ErrorNote } from "./States";
import { SbomEditDialog } from "./SbomEditDialog";
import { RelTime } from "./RelTime";
import { api } from "@/lib/api";
import { useApi } from "@/lib/useApi";
import type { SoftwareResponse } from "@/lib/software";
import type { Key } from "@/i18n/de";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

interface Inventory {
  id: number; host_id: number; host_name: string; inventory_key: string; label: string;
  kind: string; identity: string | null; format: string; spec_version: string;
  imported_at: string; scanned_at: string | null; scan_error: string | null; component_count: number;
}
const KINDS: Record<string, Key> = { application: "containers.inv.kind.application", container: "containers.inv.kind.container", manual: "containers.inv.kind.manual" };
const INPUT = "min-h-8 max-w-full rounded-[3px] border border-control bg-sunk px-2 py-1 text-sm text-fg max-md:min-h-11";

export function SoftwareInventories({ hosts, hostFilter, onChanged }: {
  hosts: SoftwareResponse["hosts"]; hostFilter: string | null; onChanged: () => Promise<void>;
}) {
  const t = useT();
  const { me } = useAuth();
  const mayWrite = me.permissions?.includes("hosts.write") ?? false;
  const mayScan = (me.permissions?.includes("sources.run") && me.permissions?.includes("cves.read")) ?? false;
  const inventories = useApi<{ items: Inventory[]; osv_ready: boolean }>(`/software/inventories${hostFilter ? `?host_id=${encodeURIComponent(hostFilter)}` : ""}`, 60_000, ["software_inventory"]);
  const [open, setOpen] = useState(false);
  const [listOpen, setListOpen] = useState(false);
  const [replacing, setReplacing] = useState<Inventory | null>(null);
  const [removing, setRemoving] = useState<Inventory | null>(null);
  const [editing, setEditing] = useState<Inventory | null>(null);
  const [host, setHost] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);
  const [fileName, setFileName] = useState<string | null>(null);
  const [key, setKey] = useState("");
  const [label, setLabel] = useState("");
  const [kind, setKind] = useState("application");
  const [identity, setIdentity] = useState("");
  const [bom, setBom] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);

  function start(item: Inventory | null = null) {
    setReplacing(item); setHost(String(item?.host_id ?? hostFilter ?? hosts[0]?.id ?? ""));
    setKey(item?.inventory_key ?? ""); setLabel(item?.label ?? ""); setKind(item?.kind ?? "application");
    setIdentity(item?.identity ?? ""); setBom(""); setFileName(null); setError(null); setOpen(true);
  }
  async function reload() { await Promise.all([inventories.reload(), onChanged()]); }
  async function submit(event: FormEvent) {
    event.preventDefault(); setError(null);
    // Ohne natives <select required>: Host-Auswahl hier prüfen.
    if (!host) { setError(t("containers.inv.pickHost")); return; }
    if (new Blob([bom]).size > 8 * 1024 * 1024) { setError(t("containers.inv.tooBig")); return; }
    let sbom: unknown;
    try { sbom = JSON.parse(bom); } catch { setError(t("containers.inv.notJson")); return; }
    setBusy("import");
    try {
      await api.put(`/hosts/${host}/inventories/${encodeURIComponent(key)}`, { label, kind, identity: identity.trim() || null, sbom }, { silent: true });
      setOpen(false); setResult(t("containers.inv.imported", { label }));
      await reload();
    } catch (error) { setError(error instanceof Error ? error.message : t("containers.inv.importFailed")); }
    finally { setBusy(null); }
  }
  async function scan(item: Inventory) {
    setBusy(`scan:${item.id}`); setError(null); setResult(null);
    try {
      const result = await api.post<{ ok: boolean; checked: number; unmatched?: number; error?: string }>(`/software/inventories/${item.id}/scan`, {}, { silent: true });
      if (result.ok) setResult(t("containers.inv.scanned", { checked: result.checked, unmatched: result.unmatched ?? 0 }));
      else setError(result.error ?? t("containers.inv.scanIncomplete"));
      await reload();
    } catch (error) { setError(error instanceof Error ? error.message : t("containers.inv.scanFailed")); }
    finally { setBusy(null); }
  }
  async function remove() {
    if (!removing) return;
    setBusy("remove"); setError(null);
    try { await api.del(`/hosts/${removing.host_id}/inventories/${encodeURIComponent(removing.inventory_key)}`); setRemoving(null); await reload(); }
    catch (error) { setError(error instanceof Error ? error.message : t("containers.inv.removeFailed")); }
    finally { setBusy(null); }
  }

  const count = inventories.data?.items.length ?? 0;
  // Zwei Knöpfe für die Werkzeugleiste der Seite; die Liste der Inventare liegt in einem Dialog statt dauerhaft über der Tabelle.
  return <>
    {count > 0 ? <Button onClick={() => setListOpen(true)}>{t("containers.inv.listButton", { n: count })}</Button> : null}
    {mayWrite ? <Button disabled={!hosts.length || busy !== null} onClick={() => start()}>{t("containers.inv.importButton")}</Button> : null}
    <Dialog open={listOpen} title={t("containers.inv.listTitle")} onClose={() => setListOpen(false)}>
      {!open && error ? <ErrorNote message={error} /> : null}
      {inventories.error ? <ErrorNote message={inventories.error} /> : null}
      {result ? <p role="status" className="mb-2 text-sm text-fg2">{result}</p> : null}
      {inventories.data?.items.length ? <>
        <p className="mb-2 max-w-prose text-xs text-fg3">{t("containers.inv.hint")} {inventories.data.osv_ready ? "" : t("containers.inv.hintNeedSource")} <Link href="/cves#feeds">{t("containers.inv.manageSources")}</Link></p>
        <ul className="divide-y divide-line">{inventories.data.items.map((item) => <li key={item.id} className="flex flex-wrap items-start justify-between gap-3 py-2">
          <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
            <p className="font-semibold">{item.label} <span className="text-xs font-normal text-fg3">{KINDS[item.kind] ? t(KINDS[item.kind]) : item.kind} · {item.host_name}</span></p>
            {item.identity ? <p className="mono text-xs text-fg2">{item.identity}</p> : null}
            <p className="text-xs text-fg3">{t("containers.inv.components", { n: item.component_count, format: item.format, spec: item.spec_version })} · {t("containers.inv.import")} <RelTime iso={item.imported_at} /> · {item.scanned_at ? <>{t("containers.inv.scan")} <RelTime iso={item.scanned_at} /></> : t("containers.inv.notScanned")}</p>
            {item.scan_error ? <p className="mt-1 text-xs text-warn">{translateServer(item.scan_error)}</p> : null}
          </div>
          <div className="flex flex-wrap gap-2">
            {mayScan ? <Button busy={busy === `scan:${item.id}`} disabled={busy !== null && busy !== `scan:${item.id}` || !inventories.data?.osv_ready} onClick={() => void scan(item)}>{t("containers.inv.scanButton")}</Button> : null}
            {mayWrite ? <><Button disabled={busy !== null} onClick={() => { setListOpen(false); setEditing(item); }}>{t("containers.inv.edit")}</Button><Button disabled={busy !== null} onClick={() => { setListOpen(false); start(item); }}>{t("containers.inv.replace")}</Button><Button disabled={busy !== null} onClick={() => { setListOpen(false); setRemoving(item); }}>{t("containers.inv.remove")}</Button></> : null}
          </div>
        </li>)}</ul>
      </> : null}
    </Dialog>
    <Dialog open={open} title={replacing ? t("containers.inv.replaceTitle") : t("containers.inv.importTitle")} onClose={() => { if (!busy) setOpen(false); }} dismissible={!busy}>
      <form onSubmit={(event) => void submit(event)} className="flex flex-col gap-3">
        <label className="flex flex-col gap-1 text-sm font-semibold">{t("containers.inv.host")}<Select aria-label={t("containers.inv.host")} disabled={!!replacing || !!busy} value={host} onChange={(e) => setHost(e.target.value)}><option value="" disabled>{t("containers.inv.pickHost")}</option>{hosts.map((h) => <option key={h.id} value={h.id}>{h.name}</option>)}</Select></label>
        <label className="flex flex-col gap-1 text-sm font-semibold">{t("containers.inv.key")}<TextInput required maxLength={80} pattern="[A-Za-z0-9._-]+" readOnly={!!replacing} value={key} onChange={(e) => setKey(e.target.value)} placeholder={t("containers.inv.keyPlaceholder")} /><span className="text-xs font-normal text-fg3">{t("containers.inv.keyHint")}</span></label>
        <label className="flex flex-col gap-1 text-sm font-semibold">{t("containers.inv.label")}<TextInput required maxLength={200} value={label} onChange={(e) => setLabel(e.target.value)} placeholder={t("containers.inv.labelPlaceholder")} /></label>
        <label className="flex flex-col gap-1 text-sm font-semibold">{t("containers.inv.kind")}<Select aria-label={t("containers.inv.kind")} value={kind} onChange={(e) => setKind(e.target.value)}>{Object.entries(KINDS).map(([k,v]) => <option key={k} value={k}>{t(v)}</option>)}</Select></label>
        <label className="flex flex-col gap-1 text-sm font-semibold">{t("containers.inv.identity")}<TextInput maxLength={512} value={identity} onChange={(e) => setIdentity(e.target.value)} placeholder={t("containers.inv.identityPlaceholder")} /><span className="text-xs font-normal text-fg3">{t("containers.inv.identityHint")}</span></label>
        {/* Datei: eigener Knopf statt nativem Feld (das zeigt Browsersprache und eigenen Stil); das Feld bleibt unsichtbar. */}
        <div className="flex flex-col gap-1 text-sm">
          <span className="font-semibold">{t("containers.inv.file")}</span>
          <div className="flex min-w-0 items-center gap-2">
            <input ref={fileRef} type="file" accept="application/json,.json" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={(event) => {
              const file = event.target.files?.[0];
              if (!file) return;
              if (file.size > 8 * 1024 * 1024) { setError(t("containers.inv.tooBig")); return; }
              setFileName(file.name);
              void file.text().then(setBom).catch(() => setError(t("containers.inv.fileFailed")));
            }} />
            <Button onClick={() => fileRef.current?.click()} aria-label={`${t("containers.inv.file")}: ${t("containers.inv.pickFile")}`}>{t("containers.inv.pickFile")}</Button>
            <span className="min-w-0 truncate text-fg2" title={fileName ?? undefined}>{fileName ?? t("containers.inv.noFile")}</span>
          </div>
          <span className="text-xs text-fg3">{t("containers.inv.fileHint")}</span>
        </div>
        <label className="flex flex-col gap-1 text-sm font-semibold">{t("containers.inv.json")}<textarea required rows={6} className={`${INPUT} mono w-full text-xs`} value={bom} onChange={(event) => setBom(event.target.value)} /></label>
        {error ? <ErrorNote message={error} /> : null}
        {replacing ? <p className="text-sm text-fg2">{t("containers.inv.replaceNote")}</p> : null}
        <div className="flex justify-end gap-2"><Button disabled={!!busy} onClick={() => setOpen(false)}>{t("containers.inv.cancel")}</Button><Button variant="primary" type="submit" busy={busy === "import"}>{t("containers.inv.importSubmit")}</Button></div>
      </form>
    </Dialog>
    <SbomEditDialog inventory={editing ? { host_id: editing.host_id, key: editing.inventory_key, label: editing.label, identity: editing.identity } : null} onClose={() => setEditing(null)} onChanged={() => void reload()} />
    <ConfirmDialog open={!!removing} title={t("containers.inv.removeTitle")} confirmLabel={t("containers.inv.remove")} danger onCancel={() => { if (!busy) setRemoving(null); }} onConfirm={() => { if (!busy) void remove(); }}>
      {t("containers.inv.removeText", { label: removing?.label ?? "" })}
    </ConfirmDialog>
  </>;
}
