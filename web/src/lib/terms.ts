import { tr } from "@/i18n/dict";

/**
 * Sichtbare Begriffe für die Meldungen der Agents. Intern (API, Felder, Routen, Logs) heißen sie weiter "Report" und
 * "Check-in"; die Oberfläche sagt, was passiert.
 */
export const terms = {
  get dataLabel() { return tr("terms.dataLabel"); },
  get dataTip() { return tr("terms.dataTip"); },
  get activeLabel() { return tr("terms.activeLabel"); },
  get activeTip() { return tr("terms.activeTip"); },
  get fetchAction() { return tr("terms.fetchAction"); },
  get fetchAll() { return tr("terms.fetchAll"); },
};
