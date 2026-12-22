"use client";

import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { useDebounced } from "@/lib/useDebounced";
import { useOffset } from "@/lib/useOffset";
import { Field, Select, TextInput } from "@/components/Controls";
import { Paged } from "@/components/Paged";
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
  const actionQ = useDebounced(action.trim(), 250);
  const actorQ = useDebounced(actor.trim(), 250);
  const filters = new URLSearchParams({ limit: String(PAGE) });
  if (actionQ) filters.set("action", actionQ);
  if (actorQ) filters.set("actor", actorQ);
  if (result) filters.set("result", result);
  const [offset, setOffset] = useOffset(filters.toString());
  const q = useApi<{ entries: AuditEntry[]; total: number }>(`/audit?${filters}&offset=${offset}`, 30_000, [], undefined, { keepPrevious: true });
  const rows = q.data?.entries;

  return (
    <>
      <div className="mb-3 flex flex-wrap items-end gap-2">
        <Field label={t("auth.audit.event")}>
          <TextInput value={action} onChange={(e) => setAction(e.target.value)} placeholder={t("auth.audit.eventPh")} />
        </Field>
        <Field label={t("auth.audit.user")}>
          <TextInput value={actor} onChange={(e) => setActor(e.target.value)} />
        </Field>
        <Field label={t("auth.audit.result")}>
          <Select value={result} onChange={(e) => setResult(e.target.value)}>
            <option value="">{t("auth.audit.all")}</option>
            <option value="ok">{resultLabel("ok")}</option>
            <option value="denied">{resultLabel("denied")}</option>
            <option value="failed">{resultLabel("failed")}</option>
          </Select>
        </Field>
      </div>
      {q.error && (q.stale || !rows) ? <ErrorNote message={q.error} /> : null}
      {!rows ? (
        q.error ? null : <Loading what={t("auth.audit.loading")} />
      ) : (
        <Paged what={t("auth.audit.caption")} offset={offset} size={PAGE} total={q.data?.total} updating={q.stale} onChange={setOffset}>
          {rows.length === 0 ? <Empty title={t("auth.audit.emptyTitle")}>{t("auth.audit.emptyText")}</Empty> : <div className="@container/tbl max-xl:overflow-x-auto">
            <table className="tbl stack-lg dist1024 lg:max-xl:[--col-pad:10px] lg:[--tbl-min:45rem] xl:[--tbl-min:61rem]">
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
          </div>}
        </Paged>
      )}
    </>
  );
}
