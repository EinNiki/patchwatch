import type { ChangeEvent, KeyboardEvent, PointerEvent } from "react";

/**
 * Props für native `<select>`: Nach einer Auswahl mit der Maus bleibt sonst der blaue Fokusrahmen stehen. Der Fokus wird
 * deshalb nach einer Mausauswahl abgegeben; bei Bedienung per Tastatur bleibt er (Pfeiltasten lösen je ein `change` aus).
 */
export const blurAfterPointerPick = {
  onKeyDown: (e: KeyboardEvent<HTMLSelectElement>) => {
    e.currentTarget.dataset.kb = "1";
  },
  onPointerDown: (e: PointerEvent<HTMLSelectElement>) => {
    delete e.currentTarget.dataset.kb;
  },
  onChange: (e: ChangeEvent<HTMLSelectElement>) => {
    if (!e.currentTarget.dataset.kb) e.currentTarget.blur();
  },
};
