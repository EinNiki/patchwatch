"use client";

import Link from "next/link";
import { useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Button, TextInput } from "@/components/Controls";
import { Select } from "@/components/Select";
import { PageHeader } from "@/components/PageHeader";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { RelTime } from "@/components/RelTime";
import { useApi } from "@/lib/useApi";
import { softwareStatus, type SoftwareItem, type SoftwareResponse } from "@/lib/software";
import { FindingsDialog } from "@/components/FindingsDialog";
import { SoftwareInventories } from "@/components/SoftwareInventories";
import { useT } from "@/i18n";

const LIVE = ["report_received", "host_cve_status", "feed_run", "software_inventory"] as const;

export default function SoftwarePage() {
  const t = useT();
  const params = useSearchParams();
  const router = useRouter();
  // Pop-out-Fenster (Knopf „+N“): alle CVEs einer Software.
  const [popout, setPopout] = useState<SoftwareItem | null>(null);
  const query = new URLSearchParams();
  for (const key of ["q", "host_id", "kind", "status", "offset"]) {
    const value = params.get(key);
    if (value) query.set(key, value);
  }
  const inventory = useApi<SoftwareResponse>(`/software?${query}`, 60_000, LIVE);
  // Host und Art: App-eigene Auswahl (gleich aussehend wie überall, kein nativer Pfeil-Kasten); folgt der Adresse.
  const urlHost = params.get("host_id") ?? "";
  const urlKind = params.get("kind") ?? "";
  const [host, setHost] = useState(urlHost);
  const [kind, setKind] = useState(urlKind);
  const [seen, setSeen] = useState(`${urlHost}|${urlKind}`);
  if (seen !== `${urlHost}|${urlKind}`) {
    setSeen(`${urlHost}|${urlKind}`);
    setHost(urlHost);
    setKind(urlKind);
  }
  const data = inventory.data;
  const missingHosts = (data?.hosts ?? []).filter((host) =>
    (!params.get("kind") || params.get("kind") === "system") &&
    (!params.get("host_id") || String(host.id) === params.get("host_id")) &&
    (!host.packages_reported_at || host.packages_reported_at !== host.last_report_at));
  const c = data?.counts;
  function go(offset: number) {
    const next = new URLSearchParams(params.toString());
    if (offset) next.set("offset", String(offset)); else next.delete("offset");
    router.replace(`/software?${next}`, { scroll: false });
  }

  return (
    <>
      <PageHeader title={t("containers.sw.title")} count={c ? `${t(c.hosts_vulnerable === 1 ? "containers.sw.countOne" : "containers.sw.countOther", { vulnerable: c.vulnerable, hosts: c.hosts_vulnerable, unknown: c.unknown, all: c.all, comp: t(c.all === 1 ? "containers.sw.componentOne" : "containers.sw.componentMany") })}${data?.capped ? t("containers.sw.capped") : ""}` : undefined} />
      <FindingsDialog item={popout} onClose={() => setPopout(null)} />
      <div className="mb-4 flex flex-wrap items-end gap-2">
      <form className="contents" onSubmit={(event) => {
        event.preventDefault();
        const values = new FormData(event.currentTarget);
        const next = new URLSearchParams();
        for (const key of ["q", "host_id", "kind", "status"]) {
          const value = String(values.get(key) ?? "").trim();
          if (value) next.set(key, value);
        }
        router.replace(`/software?${next}`, { scroll: false });
      }}>
        <label className="flex min-w-[min(100%,16rem)] flex-1 flex-col gap-1 text-sm font-semibold max-md:basis-full">
          {t("containers.sw.search")}
          <TextInput key={params.get("q")} name="q" type="search" maxLength={200} defaultValue={params.get("q") ?? ""} placeholder={t("containers.sw.searchPlaceholder")} />
        </label>
        <div className="flex max-w-full flex-col gap-1">
          <span className="text-sm font-semibold" aria-hidden="true">{t("containers.sw.host")}</span>
          <input type="hidden" name="host_id" value={host} />
          <Select aria-label={t("containers.sw.host")} value={host} onChange={(e) => setHost(e.target.value)} disabled={!data} className="min-w-36">
            <option value="">{t("containers.sw.allHosts")}</option>
            {data?.hosts.map((h) => <option key={h.id} value={String(h.id)}>{h.name}</option>)}
          </Select>
        </div>
        <div className="flex max-w-full flex-col gap-1">
          <span className="text-sm font-semibold" aria-hidden="true">{t("containers.sw.kind")}</span>
          <input type="hidden" name="kind" value={kind} />
          <Select aria-label={t("containers.sw.kind")} value={kind} onChange={(e) => setKind(e.target.value)} className="min-w-44">
            <option value="">{t("containers.sw.allKinds")}</option>
            <option value="system">{t("containers.sw.kindSystem")}</option>
            <option value="application">{t("containers.sw.kindApplication")}</option>
            <option value="container">{t("containers.sw.kindContainer")}</option>
            <option value="manual">{t("containers.sw.kindManual")}</option>
          </Select>
        </div>
        <Button type="submit">{t("containers.sw.apply")}</Button>
        {query.size > 0 ? <Button onClick={() => router.replace("/software", { scroll: false })}>{t("containers.sw.reset")}</Button> : null}
      </form>
      <SoftwareInventories hosts={data?.hosts ?? []} hostFilter={params.get("host_id")} onChanged={inventory.reload} />
      </div>
      {inventory.error ? <ErrorNote message={inventory.error} /> : null}
      {!data && !inventory.error ? <Loading what={t("containers.sw.loading")} /> : null}
      {data ? <>
        {missingHosts.length > 0 ? (
          <details className="mb-4 border-l-2 border-unknown bg-sunk px-3 py-2 text-sm">
            <summary className="min-h-8 cursor-pointer font-semibold max-md:min-h-11">{t("containers.sw.missingTitle")}</summary>
            <p className="mt-1 max-w-prose text-fg2">{t("containers.sw.missingPre")} <code>include_packages = true</code> {t("containers.sw.missingMid")} <code>/etc/patchwatch/agent.toml</code> {t("containers.sw.missingPost")}</p>
            <ul className="mt-2 list-inside list-disc">
              {missingHosts.map((h) => <li key={h.id}><Link href={`/hosts/${h.id}`}>{h.name}</Link></li>)}
            </ul>
          </details>
        ) : null}
        {data.items.length === 0 ? <Empty title={data.total > 0 ? t("containers.sw.emptyPageTitle") : t("containers.sw.emptyTitle")}>
          {data.total > 0 ? <Button onClick={() => go(0)}>{t("containers.sw.firstPage")}</Button> : t("containers.sw.emptyHint")}
        </Empty> : <div className="@container/tbl overflow-x-auto">
          <table className="tbl stack">
            <caption>{t("containers.sw.caption")}</caption>
            <thead><tr>
              <th scope="col"><span className="th-pad">{t("containers.sw.colSoftware")}</span></th>
              <th scope="col"><span className="th-pad">{t("containers.sw.colHost")}</span></th>
              <th scope="col"><span className="th-pad">{t("containers.sw.colVersion")}</span></th>
              <th scope="col" className="@max-[62rem]/tbl:hidden"><span className="th-pad">{t("containers.sw.colUpdate")}</span></th>
              <th scope="col"><span className="th-pad">{t("containers.sw.colSecurity")}</span></th>
            </tr></thead>
            {/* Unter 62 rem Behälterbreite (Tablet bis ca. 1280 px) kompakt: das Update steht unter der Version statt in eigener Spalte.
                Gestapelt (Handy): Name als Kopfzeile, Host und Version nebeneinander, Sicherheitslage in eigener Zeile. */}
            <tbody>{data.items.map((item) => <tr key={item.id}>
              <td data-label={t("containers.sw.colSoftware")} className="cell-primary">
                {/* Zwei Zeilen je Zelle, nie mehr: Name und Art; Kennungen (Image, Ort, PURL) stehen als Tooltip am Namen. */}
                <span className="mono block max-w-[34ch] truncate font-semibold @max-[62rem]/tbl:max-w-[20ch]" title={[item.name, item.identity, item.location, item.purl].filter(Boolean).join("\n")}>{item.name}</span>
                <span className="block max-w-[34ch] truncate text-xs text-fg3 @max-[62rem]/tbl:max-w-[24ch]">{item.context_label ? `${item.ecosystem === "unknown" ? t("containers.sw.noPurl") : item.ecosystem} · ${item.context_label}` : t("containers.sw.systemPackage", { source: item.source_name ?? t("containers.sw.notDetermined") })}</span>
              </td>
              <td data-label={t("containers.sw.colHost")} className="whitespace-nowrap stacked:basis-[calc(50%-6px)]"><Link href={`/hosts/${item.host_id}`}>{item.host_name}</Link><span className="block text-xs text-fg3">{item.stale ? <span className="font-semibold text-warn">{t("containers.sw.stale")}</span> : <>{t("containers.sw.seen")} <RelTime iso={item.last_seen} /></>}</span></td>
              <td data-label={t("containers.sw.colVersion")} className="whitespace-nowrap stacked:basis-[calc(50%-6px)]"><span className="mono block max-w-[22ch] truncate @max-[62rem]/tbl:max-w-[16ch]" title={item.version ?? undefined}>{item.version ?? t("containers.sw.notDetermined")}</span><span className="block max-w-[22ch] truncate text-xs text-fg3 @max-[62rem]/tbl:max-w-[16ch]" title={item.source_version ?? undefined}>{item.source_version && item.source_version !== item.version ? <>{t("containers.sw.source")} <span className="mono">{item.source_version}</span></> : "\u00a0"}</span>{item.candidate ? <span className={`hidden max-w-[22ch] truncate text-xs @max-[62rem]/tbl:block ${item.security_update ? "font-semibold text-crit" : "text-fg2"}`} title={item.candidate}>{item.security_update ? t("containers.sw.securityUpdate") : t("containers.sw.colUpdate")} <span className="mono">{item.candidate}</span></span> : null}</td>
              <td data-label={t("containers.sw.colUpdate")} className="whitespace-nowrap @max-[62rem]/tbl:hidden!">{item.candidate ? <><span className="mono block max-w-[22ch] truncate" title={item.candidate}>{item.candidate}</span><span className={`block text-xs ${item.security_update ? "font-semibold text-crit" : "text-fg3"}`}>{item.security_update ? t("containers.sw.securityUpdate") : "\u00a0"}</span></> : <span className="text-fg3" title={t("containers.sw.noCandidate")}>–</span>}</td>
              <td data-label={t("containers.sw.colSecurity")} className="stacked:flex-[1_0_100%]">
                {/* Chip und Knopf in einer Zeile; in schmalen Tabellen (unter 44 rem) einheitlich untereinander statt je nach Knopfbreite
                    mal so, mal so. Die Begründung steht am Chip, die Meldungen im Fenster. */}
                <div className="flex flex-wrap items-center gap-2 whitespace-nowrap tabular:@max-[44rem]/tbl:flex-col tabular:@max-[44rem]/tbl:items-start" title={item.findings.length ? undefined : item.reason}>
                  <StatusBadge info={softwareStatus(item.status)} />
                  {item.findings.length ? <Button size="icon" className="w-auto! min-w-10 px-2!" aria-haspopup="dialog" aria-label={t("containers.sw.showCves", { n: item.findings.length, unit: t(item.findings.length === 1 ? "containers.sec.cveOne" : "containers.sec.cveMany"), name: item.name })} onClick={() => setPopout(item)}>{item.findings.length} {t(item.findings.length === 1 ? "containers.sec.cveOne" : "containers.sec.cveMany")}</Button> : null}
                </div>
              </td>
            </tr>)}</tbody>
          </table>
        </div>}
        <p className="mt-3 text-xs text-fg3">{t("containers.sw.note")}</p>
        <nav aria-label={t("containers.sw.pages")} className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <span className="text-sm text-fg3" aria-live="polite">{data.items.length ? t("containers.sw.range", { from: data.offset + 1, to: data.offset + data.items.length, total: data.total }) : t("containers.sw.rangeNone", { total: data.total })}</span>
          <div className="flex gap-2"><Button disabled={data.offset === 0} onClick={() => go(Math.max(0, data.offset - data.limit))}>{t("containers.sw.prev")}</Button><Button disabled={data.offset + data.limit >= data.total} onClick={() => go(data.offset + data.limit)}>{t("containers.sw.next")}</Button></div>
        </nav>
      </> : null}
    </>
  );
}
