"use client";

import { useContainerCheck, lastChecked } from "@/lib/useContainerCheck";
import { useT } from "@/i18n";
import { Button } from "./Controls";
import { NavIcon } from "./Icons";
import { RelTime } from "./RelTime";

/**
 * „Jetzt prüfen“ mit sichtbarem Zustand daneben: während der Prüfung „Wird geprüft…“ und wie viele Images abgefragt
 * werden (role=status, wird vorgelesen), sonst wann zuletzt geprüft wurde.
 */
export function ContainerCheck({ hostId, reload, items, title, className = "" }: { hostId?: number; reload: () => Promise<void>; items: readonly { checked_at: string | null }[] | undefined; title: string; className?: string }) {
  const t = useT();
  const { start, busy, running } = useContainerCheck(hostId, reload);
  const last = lastChecked(items);
  return (
    <div className={`flex flex-wrap items-center justify-end gap-x-3 gap-y-1 ${className}`}>
      <p role="status" className="m-0 text-xs text-fg2">
        {running !== null ? (
          <span className="inline-flex items-center gap-1.5">
            <span aria-hidden="true" className="inline-block size-2 animate-pulse rounded-full bg-accent motion-reduce:animate-none" />
            {running === 1 ? t("containers.check.runningOne") : t("containers.check.runningMany", { n: running })}
          </span>
        ) : last ? (
          <>
            {t("containers.check.last")} <RelTime iso={last} />
          </>
        ) : null}
      </p>
      <Button onClick={() => void start()} busy={busy || running !== null} title={title}>
        {busy || running !== null ? null : <NavIcon name="refresh" />}
        {running !== null ? t("containers.check.running") : t("containers.page.checkNow")}
      </Button>
    </div>
  );
}
