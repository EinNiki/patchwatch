"use client";

import { useState } from "react";
import { useApi } from "@/lib/useApi";
import { can } from "@/lib/roles";
import { useAuth } from "@/components/AuthProvider";
import { ContainerCheck } from "./ContainerCheck";
import { ContainerTable } from "@/components/ContainerTable";
import { FilterGroup } from "@/components/FilterGroup";
import { Icon } from "@/components/Icons";
import { SectionHeader } from "@/components/PageHeader";
import { Empty, ErrorNote, Loading } from "@/components/States";
import { RelTime } from "@/components/RelTime";
import { filterOptions, dockerNotice, matchesFilter, type ContainerFilter } from "@/lib/containers";
import type { HostContainersResponse } from "@/lib/types";
import { useT } from "@/i18n";

/** Reiter „Container“ der Host-Seite: Container mit Image, Status und der Bewertung gegen die Registry. Nur Anzeige. */
export function HostContainers({ hostId }: { hostId: number }) {
  const t = useT();
  const { me } = useAuth();
  const canCheck = can(me.permissions, "containers.check");
  const [filter, setFilter] = useState<ContainerFilter>("all");
  const list = useApi<HostContainersResponse>(`/hosts/${hostId}/containers`, 0, ["report_received", "software_inventory", "sbom_job"], undefined, { keepPrevious: true });
  const data = list.data;
  const notice = data ? dockerNotice(data.docker) : null;
  const rows = (data?.items ?? []).filter((c) => matchesFilter(c.verdict, filter));

  return (
    <section aria-labelledby="ctr-h" className="min-w-0">
      <SectionHeader
        id="ctr-h"
        title={t("containers.host.title")}
        actions={
          canCheck && data?.docker?.state === "ok" ? (
            <ContainerCheck hostId={hostId} reload={list.reload} items={data?.items} title={t("containers.host.checkTitle")} />
          ) : null
        }
      />
      {list.error && !data ? <ErrorNote message={list.error} /> : null}
      {!data ? (
        list.error ? null : <Loading what={t("containers.host.loading")} />
      ) : notice ? (
        <Empty title={notice.title}>{notice.text}</Empty>
      ) : (
        <>
          <dl className="mb-3 flex flex-wrap gap-x-6 gap-y-1 text-sm" aria-label={t("containers.host.summary")}>
            <div className="flex items-center gap-1.5">
              <dt className="text-fg3">{t("containers.host.count")}</dt>
              <dd className="tabular-nums">{data.items.length}</dd>
            </div>
            <div className="flex items-center gap-1.5">
              <dt className="text-fg3">{t("containers.host.outdated")}</dt>
              <dd className="tabular-nums">
                <span className={`inline-flex items-center gap-1 ${data.outdated > 0 ? "font-semibold text-warn" : ""}`}>
                  {data.outdated > 0 ? <Icon name="warn" size={14} /> : null}{data.outdated}
                </span>
              </dd>
            </div>
            {data.docker?.checked_at ? (
              <div className="flex items-center gap-1.5">
                <dt className="text-fg3">{t("containers.host.reported")}</dt>
                <dd>
                  <RelTime iso={data.docker.checked_at} />
                </dd>
              </div>
            ) : null}
          </dl>
          <div className="mb-2">
            <FilterGroup label={t("containers.host.filter")} options={filterOptions()} value={filter} onChange={setFilter} />
          </div>
          {data.items.length === 0 ? (
            <Empty title={t("containers.host.emptyTitle")}>{t("containers.host.emptyText")}</Empty>
          ) : rows.length === 0 ? (
            <Empty title={t("containers.host.noMatchTitle")}>{t("containers.host.noMatchText")}</Empty>
          ) : (
            <ContainerTable items={rows} caption={t("containers.host.caption", { n: rows.length, total: data.items.length })} showHost={false} worker={data.sbom_worker} onChanged={() => void list.reload()} />
          )}
        </>
      )}
    </section>
  );
}
