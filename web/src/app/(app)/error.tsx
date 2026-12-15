"use client";

import { useEffect } from "react";
import { ErrorScreen } from "@/components/ErrorScreen";
import { useT } from "@/i18n";

/** Render-Fehler einer Seite: bleibt im App-Rahmen (Navigation nutzbar), „Erneut versuchen“ rendert die Seite neu. */
export default function AppError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const t = useT();
  useEffect(() => {
    // Nur in die Browser-Konsole, nie in die Oberfläche.
    console.error(error);
  }, [error]);
  return (
    <ErrorScreen
      title={t("err.page.title")}
      message={t("err.page.message")}
      onRetry={reset}
    />
  );
}
