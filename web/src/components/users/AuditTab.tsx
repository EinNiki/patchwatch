"use client";

import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { Button, Field, Select, TextInput } from "@/components/Controls";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { absTime } from "@/lib/format";
import { actionLabel, resultLabel } from "@/lib/roles";
import { useT } from "@/i18n";
import type { StatusInfo } from "@/lib/status";
import type { AuditEntry } from "@/lib/types";

const PAGE = 50;
/** Statusanzeige je Ergebnis; Beschriftung wird beim Rendern übersetzt (keine Modulkonstante mit Text). */
const resultInfo = (r: string): StatusInfo => {
  const known = r === "ok" || r === "denied" ? r : "failed";
  return { rank: 0, tone: known === "ok" ? "ok" : known === "denied" ? "warn" : "crit", icon: known === "ok" ? "ok" : known === "denied" ? "warn" : "crit", label: resultLabel(known) };
};

/** Aktivitätsprotokoll: Zeit (Europe/Berlin), Benutzer, Ereignis, Ziel, Ergebnis, gekürzte IP. Enthält nie Geheimnisse. */
export function AuditTab() {
  const t = useT();
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [result, setResult] = useState("");
  const [offset, setOffset] = useState(0);
  const qs = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (action.trim()) qs.set("action", action.trim());
  if (actor.trim()) qs.set("actor", actor.trim());
  if (result) qs.set("result", result);
  const q = useApi<{ entries: AuditEntry[]; total: number }>(`/audit?${qs}`, 30_000, [], undefined, { keepPrevious: true });
  const rows = q.data?.entries;
  const total = q.data?.total ?? 0;
  const reset = () => setOffset(0);

  return (
    <>
      <div className="mb-3 flex flex-wrap items-end gap-2">
        <Field label={t("auth.audit.event")}>
          <TextInput value={action} onChange={(e) => { setAction(e.target.value); reset(); }} placeholder={t("auth.audit.eventPh")} />
        </Field>
        <Field label={t("auth.audit.user")}>
          <TextInput value={actor} onChange={(e) => { setActor(e.target.value); reset(); }} />
        </Field>
        <Field label={t("auth.audit.result")}>
          <Select value={result} onChange={(e) => { setResult(e.target.value); reset(); }}>
            <option value="">{t("auth.audit.all")}</option>
            <option value="ok">{resultLabel("ok")}</option>
            <option value="denied">{resultLabel("denied")}</option>
            <option value="failed">{resultLabel("failed")}</option>
          </Select>
        </Field>
      </div>
      {q.error && !rows ? <ErrorNote message={q.error} /> : null}
      {!rows ? (
        q.error ? null : <Loading what={t("auth.audit.loading")} />
      ) : rows.length === 0 ? (
        <Empty title={t("auth.audit.emptyTitle")}>{t("auth.audit.emptyText")}</Empty>
      ) : (
        <div className="@container/tbl max-hd:overflow-x-auto">
          <table className="tbl stack-lg dist1024 lg:max-hd:[--col-pad:10px] lg:[--tbl-min:46.5rem] hd:[--tbl-min:61rem]">
            <caption>{t("auth.audit.caption")}</caption>
            <thead>
              <tr>
                <th scope="col" className="w-[17%] min-w-32"><span className="th-pad">{t("auth.audit.col.time")}</span></th>
                <th scope="col" className="w-[16%] min-w-24"><span className="th-pad">{t("auth.audit.col.user")}</span></th>
                <th scope="col" className="w-[25%] min-w-32"><span className="th-pad">{t("auth.audit.col.event")}</span></th>
                <th scope="col" className="w-[17%] min-w-24"><span className="th-pad">{t("auth.audit.col.target")}</span></th>
                <th scope="col" className="w-[13%] min-w-28"><span className="th-pad">{t("auth.audit.col.result")}</span></th>
                <th scope="col" className="w-[12%] min-w-24"><span className="th-pad">{t("auth.audit.col.ip")}</span></th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td className="cell-primary"><time dateTime={r.at}>{absTime(r.at)}</time></td>
                  <td data-label={t("auth.audit.col.user")} className="truncate">{r.actor_name}</td>
                  <td data-label={t("auth.audit.col.event")}>{actionLabel(r.action)}</td>
                  <td data-label={t("auth.audit.col.target")} className="truncate">{r.target ?? "–"}</td>
                  <td data-label={t("auth.audit.col.result")}><StatusBadge info={resultInfo(r.result)} /></td>
                  <td data-label={t("auth.audit.col.ip")} className="text-fg3">{r.ip || "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {rows && total > PAGE ? (
        <nav aria-label={t("auth.audit.pages")} className="mt-3 flex items-center gap-2">
          <Button onClick={() => setOffset(Math.max(0, offset - PAGE))} disabled={offset === 0}>{t("auth.audit.prev")}</Button>
          <span className="text-sm text-fg2">{t("auth.audit.range", { from: offset + 1, to: Math.min(offset + PAGE, total), total })}</span>
          <Button onClick={() => setOffset(offset + PAGE)} disabled={offset + PAGE >= total}>{t("auth.audit.next")}</Button>
        </nav>
      ) : null}
    </>
  );
}
