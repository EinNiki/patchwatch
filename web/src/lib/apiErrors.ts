import { tr } from "@/i18n/dict";
import { translateServer } from "@/i18n/serverMessages";

/** Fehlertexte für API-Antworten in der aktuellen Sprache. Der Server-Text wird nur bei Eingabe-/Konfliktfehlern übernommen (er enthält nie Geheimnisse). */
export function describeApiError(status: number, serverMessage?: string, retryAfter?: number): string {
  const msg = serverMessage?.trim() ? translateServer(serverMessage.trim()) : undefined;
  switch (status) {
    case 0:
      return tr("api.0");
    case 400:
    case 422:
      return msg || tr("api.400");
    case 401:
      return tr("api.401");
    case 403:
      return msg || tr("api.403");
    case 404:
      return tr("api.404");
    case 409:
      return msg || tr("api.409");
    case 413:
      return tr("api.413");
    case 429:
      return tr("api.429", { sec: retryAfter ?? 60 });
    // 502/504: der Reverse-Proxy erreicht den Server nicht. 503: Server oder Datenbank vorübergehend nicht verfügbar.
    case 502:
    case 504:
      return tr("api.502");
    case 503:
      return tr("api.503");
    default:
      return status >= 500 ? tr("api.5xx", { status }) : msg || tr("api.other", { status });
  }
}

/** Meldung für einen fehlgeschlagenen Schreibzugriff: optional mit Kontext ("Token konnte nicht erneuert werden: …"). */
export function writeFailure(what: string | undefined, status: number, serverMessage?: string, retryAfter?: number): string {
  const reason = describeApiError(status, serverMessage, retryAfter);
  return what ? `${what}: ${reason}` : reason;
}
