"use client";

import { Link } from "@/components/Link";
import { useApi } from "@/lib/useApi";
import { CHANNELS, EVENTS } from "@/lib/channels";
import type { NotificationsResponse } from "@/lib/types";
import { PageHeader } from "@/components/PageHeader";
import { RelTime } from "@/components/RelTime";
import { ErrorNote, Loading } from "@/components/States";
import { StatusBadge } from "@/components/StatusBadge";
import { Mono } from "@/components/Version";
import { useT } from "@/i18n";
import { translateServer } from "@/i18n/serverMessages";

export default function NotificationsPage() {
  const t = useT();
  const n = useApi<NotificationsResponse>("/notifications", 60_000);
  return (
    <>
      <PageHeader title={t("monitoring.notif.title")} />
      <p className="mb-4 max-w-prose text-fg2">
        {t("monitoring.notif.intro")}
      </p>
      {n.data && !n.data.secret_storage ? (
        <p className="mb-4 max-w-prose border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">
          {t("monitoring.notif.noKeyPre")} <Mono>PATCHWATCH_SECRET_KEY</Mono> {t("monitoring.notif.noKeyPost")}
        </p>
      ) : null}
      {n.error && !n.data ? <ErrorNote message={n.error} /> : null}
      {!n.data ? (
        n.error ? null : <Loading what={t("monitoring.notif.loading")} />
      ) : (
        <>
        <div className="@container/tbl">
          <table className="tbl stack">
            <caption>{t("monitoring.notif.caption")}</caption>
            <thead>
              <tr>
                <th scope="col"><span className="th-pad">{t("monitoring.notif.colChannel")}</span></th>
                <th scope="col"><span className="th-pad">{t("monitoring.notif.colState")}</span></th>
                <th scope="col"><span className="th-pad">{t("monitoring.notif.colEvents")}</span></th>
                <th scope="col"><span className="th-pad">{t("monitoring.notif.colLast")}</span></th>
              </tr>
            </thead>
            <tbody>
              {CHANNELS.map((c) => {
                const ch = n.data!.channels.find((x) => x.kind === c.kind);
                return (
                  <tr key={c.kind}>
                    <td className="cell-primary">
                      <Link href={`/notifications/${c.kind}`} className="font-semibold">
                        {c.label}
                      </Link>
                      {ch?.from_env ? <div className="text-xs text-fg3">{t("monitoring.notif.fromEnv")}</div> : null}
                    </td>
                    <td className="cell-status lead">
                      {ch?.enabled ? (
                        <StatusBadge info={{ label: "", tone: "ok", icon: "ok", rank: 0 }} label={t("monitoring.notif.active")} />
                      ) : (
                        <StatusBadge info={{ label: "", tone: "unknown", icon: "pending", rank: 0 }} label={t("monitoring.notif.off")} />
                      )}
                    </td>
                    <td data-label={t("monitoring.notif.colEvents")} className="max-w-[28rem] text-fg2">
                      {ch && ch.events.length > 0 ? ch.events.map((e) => EVENTS.find((x) => x.id === e)?.label ?? e).join(", ") : <span className="text-fg3">{t("monitoring.notif.none")}</span>}
                    </td>
                    <td data-label={t("monitoring.notif.lastResult")}>
                      {ch?.last_error ? (
                        <span className="text-warn">{t("monitoring.notif.error", { error: translateServer(ch.last_error) })}</span>
                      ) : ch?.last_ok_at ? (
                        <span>
                          {t("monitoring.notif.sent")} <RelTime iso={ch.last_ok_at} />
                        </span>
                      ) : (
                        <span className="text-fg3">{t("monitoring.notif.nothingSent")}</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        </>
      )}
    </>
  );
}
