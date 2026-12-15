"use client";

import { Button } from "@/components/Controls";
import { CodeField } from "@/components/CopyButton";
import { Dialog } from "@/components/Dialog";
import { useT } from "@/i18n";

/** Einmalpasswort: nur jetzt sichtbar (der Server speichert nur den Hash), muss beim ersten Anmelden geändert werden. */
export function OneTimePassword({ name, password, onDone }: { name: string; password: string | null; onDone: () => void }) {
  const t = useT();
  return (
    <Dialog open={password !== null} title={t("auth.otp.title", { name })} onClose={onDone} dismissible={false}>
      <p className="mb-3 border-l-4 border-warn bg-warn-soft px-3 py-2 text-warn">{t("auth.otp.warn", { name })}</p>
      <p className="mb-1 text-xs font-semibold text-fg2">{t("auth.otp.copy")}</p>
      <CodeField className="mb-4" text={password ?? ""} label={t("auth.otp.copy")} />
      <div className="flex justify-end">
        <Button variant="primary" onClick={onDone}>
          {t("auth.otp.done")}
        </Button>
      </div>
    </Dialog>
  );
}
