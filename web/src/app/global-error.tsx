"use client";

import "./globals.css";
import { ErrorScreen } from "@/components/ErrorScreen";
import { I18nProvider } from "@/i18n";
import { DICT } from "@/i18n/dict";
import { parseLang } from "@/i18n/lang";

/** Letzte Auffangstelle (Fehler im Seitenrahmen selbst): ersetzt das Root-Layout, daher eigenes `html`/`body`. */
export default function GlobalError({ reset }: { error: Error & { digest?: string }; reset: () => void }) {
  // Ersetzt das Wurzel-Layout (kein Provider): Sprache direkt aus dem Cookie lesen.
  const lang = parseLang(typeof document === "undefined" ? null : /(?:^|; )pw-lang=(\w+)/.exec(document.cookie)?.[1]) ?? "de";
  const dict = DICT[lang];
  return (
    <html lang={lang}>
      <head>
        <title>{dict["err.global.doc"]}</title>
      </head>
      <body>
        <I18nProvider initial={lang}>
          <ErrorScreen page title={dict["err.global.title"]} message={dict["err.page.message"]} onRetry={reset} />
        </I18nProvider>
      </body>
    </html>
  );
}
