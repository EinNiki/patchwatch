"use client";

import { kernelVariant } from "@/lib/variant";
import { use } from "react";
import { Link } from "@/components/Link";
import { prefetchApi, useApi } from "@/lib/useApi";
import { absTime } from "@/lib/format";
import { CVE_STATUS } from "@/lib/status";
import type { CveDetail } from "@/lib/types";
import { distroName, DistroChip, Marker } from "@/components/DistroChip";
import { NavIcon } from "@/components/Icons";
import { PageHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

const CVE_RE = /^CVE-\d{4}-\d{4,7}$/;

export default function CveDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const t = useT();
  const { id } = use(params);
  const valid = CVE_RE.test(id);
  const d = useApi<CveDetail>(valid ? `/cves/${id}` : null, 60_000, ["host_cve_status", "report_received"]);

  if (!valid) return <ErrorNote message={t("cves.detail.invalid")} />;
  if (d.error && !d.data) {
    if (d.error !== t("api.404")) return <><Back /><ErrorNote message={d.error} /></>;
    return (
      <>
        <Back />
        <Empty title={t("cves.detail.notFound")}>
          {t("cves.detail.notFoundA")} <Link href="/cves">{t("cves.list.listH")}</Link>{t("cves.detail.notFoundB")}
        </Empty>
      </>
    );
  }
  if (!d.data) return <Loading what={t("cves.detail.loading")} />;

  const { cve, distros, links, sources, hosts, last_change_at, last_synced_at } = d.data;
  const mine = distros.filter((x) => x.mine);
  const other = distros.filter((x) => !x.mine);
  return (
    <>
      <Back />
      <PageHeader title={cve.id} badge={cve.watched ? <Marker>{t("cves.detail.watchlist")}</Marker> : undefined} />
      <p className="mb-3 max-w-[45rem] text-fg2">{cve.description ?? t("cves.detail.noDesc")}</p>
      {cve.exploited ? <p className="mb-2 font-semibold text-crit">{t("cves.detail.exploited")}</p> : null}
      {cve.note ? <p className="mb-2 text-accent">{t("cves.list.noteLabel", { note: cve.note })}</p> : null}
      <div className="wide:hidden">
        <CveMeta cve={cve} lastChange={last_change_at} lastSynced={last_synced_at} links={links} />
      </div>
      <div className="wide:grid wide:grid-cols-[minmax(0,1fr)_22rem] wide:gap-x-8">
      <div className="min-w-0">
      <section aria-labelledby="dist-h" className="mb-6">
        <h2 id="dist-h" className="mb-2 text-lg font-semibold">
          {t("cves.list.colDistros")}
        </h2>
        {distros.length === 0 ? (
          <Empty title={t("cves.detail.noSourceTitle")}>{t("cves.detail.noSourceText")}</Empty>
        ) : (
          <>
            <p className="mb-1 text-xs font-semibold text-fg2">{t("cves.detail.myReleases")}</p>
            <div className="mb-3 flex flex-wrap gap-2">
              {mine.length === 0 ? <span className="text-fg3">{t("cves.detail.noneRunning")}</span> : mine.map((x) => <DistroChip key={`${x.source}/${x.release}`} d={x} />)}
            </div>
            {other.length > 0 ? (
              <details className="mb-2">
                <summary className="cursor-pointer font-semibold text-fg2">{t("cves.detail.otherReleases", { n: other.length })}</summary>
                <div className="mt-2 flex flex-wrap gap-2">
                  {other.map((x) => (
                    <DistroChip key={`${x.source}/${x.release}`} d={x} />
                  ))}
                </div>
              </details>
            ) : null}
          </>
        )}
      </section>

      <section aria-labelledby="hosts-h" className="mb-6">
        <h2 id="hosts-h" className="mb-2 text-lg font-semibold">
          {t("cves.detail.kernelH")}
        </h2>
        <p className="mb-2 text-sm text-fg2">{t("cves.detail.appsA")} <Link href="/software">{t("cves.detail.appsLink")}</Link>{t("cves.detail.appsB")}</p>
        {hosts.length === 0 ? (
          <Empty title={t("cves.detail.noKernelTitle")}>{t("cves.detail.noKernelText")}</Empty>
        ) : (
          <div className="@container/tbl max-xl:overflow-x-auto">
            <table className="tbl stack">
              <caption>{t("cves.detail.hostsCaption", { id: cve.id })}</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">{t("hosts.list.colHost")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colRelease")}</span></th>
                  <th scope="col"><span className="th-pad">{t("hosts.list.colStatus")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colReason")}</span></th>
                </tr>
              </thead>
              <tbody>
                {hosts.map((h) => (
                  <tr key={h.id}>
                    <td className="cell-primary">
                      <Link href={`/hosts/${h.id}`} className="font-semibold" onPointerEnter={() => prefetchApi(`/hosts/${h.id}`)} onFocus={() => prefetchApi(`/hosts/${h.id}`)}>
                        {h.name}
                      </Link>
                    </td>
                    <td data-label={t("cves.detail.colRelease")}>{h.os_codename ? <Mono>{h.os_codename}</Mono> : <span className="text-fg3">–</span>}</td>
                    <td className="cell-status lead">
                      <StatusBadge info={CVE_STATUS[h.status] ?? CVE_STATUS.unknown} />
                    </td>
                    <td data-label={t("cves.detail.colReason")} className="max-w-[40rem] text-fg2">
                      {translateServer(h.reason)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section aria-labelledby="src-h">
        <h2 id="src-h" className="mb-2 text-lg font-semibold">
          {t("cves.detail.sourcesH")}
        </h2>
        {sources.length === 0 ? (
          <p className="text-fg3">{t("cves.detail.none")}</p>
        ) : (
          <div className="@container/tbl max-xl:overflow-x-auto">
            <table className="tbl stack">
              <caption>{t("cves.detail.sourcesCaption")}</caption>
              <thead>
                <tr>
                  <th scope="col"><span className="th-pad">{t("cves.src.colSource")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colRelease")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colPackage")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colVariant")}</span></th>
                  <th scope="col"><span className="th-pad">{t("hosts.list.colStatus")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colFix")}</span></th>
                  <th scope="col"><span className="th-pad">{t("cves.detail.colChanged")}</span></th>
                </tr>
              </thead>
              <tbody>
                {sources.map((s) => {
                  const info = CVE_STATUS[s.status as keyof typeof CVE_STATUS] ?? CVE_STATUS.unknown;
                  return (
                    <tr key={`${s.source}/${s.release}/${s.package}`}>
                      <td className="cell-primary">{distroName(s.source)}</td>
                      <td data-label={t("cves.detail.colRelease")} className="whitespace-nowrap"><Mono>{s.release}</Mono></td>
                      <td data-label={t("cves.detail.colPackage")}><Mono>{s.package}</Mono></td>
                      <td data-label={t("cves.detail.colVariant")} className="text-fg2">{kernelVariant(s.package) ?? <span className="text-fg3">–</span>}</td>
                      <td className="cell-status lead"><StatusBadge info={info} /></td>
                      <td data-label={t("cves.detail.colFix")}>{s.fix_version ? <Mono>{s.fix_version}</Mono> : <span className="text-fg3">–</span>}</td>
                      <td data-label={t("cves.detail.colChanged")} className="whitespace-nowrap"><RelTime iso={s.updated_at} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
      </div>
      <aside aria-label={t("cves.detail.meta")} className="hidden wide:block">
        <div className="sticky top-4">
          <CveMeta cve={cve} lastChange={last_change_at} lastSynced={last_synced_at} links={links} />
        </div>
      </aside>
      </div>
    </>
  );
}

/** Metadaten der CVE; unter 1600 px unter der Beschreibung, darüber in der rechten Spalte. */
function CveMeta({ cve, lastChange, lastSynced, links }: { cve: CveDetail["cve"]; lastChange: string | null; lastSynced: string | null; links: CveDetail["links"] }) {
  const t = useT();
  return (
    <>
      <dl className="mb-4 flex flex-wrap gap-x-8 gap-y-1 text-sm wide:flex-col wide:gap-y-2 wide:border-y wide:border-line wide:py-3">
        {cve.priority ? (
          <div>
            <dt className="inline text-fg3 wide:block">{t("cves.detail.priority")} </dt>
            <dd className="mono inline font-semibold">{cve.priority}</dd>
          </div>
        ) : null}
        <div>
          <dt className="inline text-fg3 wide:block">{t("cves.detail.lastChange")} </dt>
          <dd className="inline">
            {lastChange ? (
              <>
                <RelTime iso={lastChange} /> <span className="text-fg3">({absTime(lastChange)})</span>
              </>
            ) : (
              <span className="text-fg3" title={t("cves.detail.noChangeDate")}>{t("cves.list.unknown")}</span>
            )}
          </dd>
        </div>
        <div>
          <dt className="inline text-fg3 wide:block">{t("cves.detail.lastSynced")} </dt>
          <dd className="inline">
            {lastSynced ? (
              <>
                <RelTime iso={lastSynced} /> <span className="text-fg3">({absTime(lastSynced)})</span>
              </>
            ) : (
              <span className="text-fg3">{t("cves.detail.never")}</span>
            )}
          </dd>
        </div>
        {cve.published_at ? (
          <div>
            <dt className="inline text-fg3 wide:block">{t("cves.detail.published")} </dt>
            <dd className="inline">{absTime(cve.published_at)}</dd>
          </div>
        ) : null}
      </dl>
      {links.length > 0 ? (
        <ul className="mb-4 flex flex-wrap gap-x-5 gap-y-1 wide:flex-col">
          {links.map((l) => (
            <li key={l.source}>
              <a href={l.url} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-8 items-center gap-1 max-md:min-h-11">
                {t("cves.detail.sourceLink", { name: distroName(l.source) })}
                <NavIcon name="external" />
                <span className="sr-only"> {t("cves.detail.newTab")}</span>
              </a>
            </li>
          ))}
        </ul>
      ) : null}
    </>
  );
}

function Back() {
  const t = useT();
  return (
    <p className="mb-3">
      <Link href="/cves" className="inline-flex items-center gap-1 max-md:min-h-11">
        <span aria-hidden="true">←</span>
        {t("cves.detail.back")}
      </Link>
    </p>
  );
}
