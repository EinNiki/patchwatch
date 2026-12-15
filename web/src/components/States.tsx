import { Skeleton } from "./Skeleton";
import { useT } from "@/i18n";

/** Leerzustände: knapp und sachlich, sagen was fehlt und was als Nächstes zu tun ist. */
export function Empty({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="border-y border-line px-4 py-3 text-center">
      <p className="font-semibold">{title}</p>
      {children ? <div className="mx-auto mt-1 max-w-prose text-fg2">{children}</div> : null}
    </div>
  );
}

export function ErrorNote({ message }: { message: string }) {
  const t = useT();
  return (
    <p role="alert" className="border-l-2 border-crit bg-crit-soft px-3 py-2 text-crit">
      <strong className="font-semibold">{t("common.error")}</strong> {message}
    </p>
  );
}

/** Ladezustand als Skeleton (kein Spinner); `what` benennt, was lädt. */
export function Loading({ what }: { what: string }) {
  const t = useT();
  return (
    <div role="status" aria-busy="true" aria-label={t("common.loading", { what })} className="flex flex-col gap-3 py-2">
      <Skeleton className="h-4 w-40" />
      <Skeleton className="h-9" />
      <Skeleton className="h-9" />
      <Skeleton className="h-9 w-2/3" />
    </div>
  );
}
