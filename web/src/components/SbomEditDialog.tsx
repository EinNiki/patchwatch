"use client";

import { useState, type FormEvent } from "react";
import { api } from "@/lib/api";
import { Button, TextInput } from "@/components/Controls";
import { ConfirmDialog } from "@/components/ConfirmDialog";
import { Dialog } from "@/components/Dialog";
import { ErrorNote } from "@/components/States";
import { useT } from "@/i18n";

export interface EditableInventory {
  host_id: number;
  key: string;
  label: string;
  identity: string | null;
}

/**
 * SBOM bearbeiten: Bezeichnung und Zuordnung (Image oder Ort) ändern oder das SBOM entfernen. Die Komponenten bleiben
 * unberührt; für neuen Inhalt wird das SBOM ersetzt (Software) oder neu erzeugt (Container).
 */
export function SbomEditDialog({ inventory, onClose, onChanged }: { inventory: EditableInventory | null; onClose: () => void; onChanged: () => void }) {
  // Eingaben gehören zum geöffneten Inventar; beim Wechsel (key) beginnt der Zustand neu.
  return inventory ? <Form key={`${inventory.host_id}/${inventory.key}`} inventory={inventory} onClose={onClose} onChanged={onChanged} /> : null;
}

function Form({ inventory, onClose, onChanged }: { inventory: EditableInventory; onClose: () => void; onChanged: () => void }) {
  const t = useT();
  const [label, setLabel] = useState(inventory.label);
  const [identity, setIdentity] = useState(inventory.identity ?? "");
  const [busy, setBusy] = useState<"save" | "remove" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const path = `/hosts/${inventory.host_id}/inventories/${encodeURIComponent(inventory.key)}`;
  const changed = label.trim() !== inventory.label || identity.trim() !== (inventory.identity ?? "");

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy("save");
    setError(null);
    try {
      await api.patch(path, { label: label.trim(), identity: identity.trim() || null }, { silent: true });
      onChanged();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("containers.sbomEdit.saveFailed"));
    } finally {
      setBusy(null);
    }
  }
  async function remove() {
    setBusy("remove");
    setError(null);
    try {
      await api.del(path, { silent: true });
      onChanged();
      setConfirm(false);
      onClose();
    } catch (err) {
      setConfirm(false);
      setError(err instanceof Error ? err.message : t("containers.sbomEdit.removeFailed"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <Dialog open={!confirm} sizeKey="sbom-edit" title={t("containers.sbomEdit.title")} onClose={() => { if (!busy) onClose(); }} dismissible={!busy}>
        <form onSubmit={(e) => void save(e)} className="flex flex-col gap-3">
          <label className="flex flex-col gap-1 text-sm font-semibold">
            {t("containers.sbomEdit.label")}
            <TextInput required maxLength={200} value={label} onChange={(e) => setLabel(e.target.value)} />
          </label>
          <label className="flex flex-col gap-1 text-sm font-semibold">
            {t("containers.sbomEdit.identity")}
            <TextInput maxLength={512} value={identity} onChange={(e) => setIdentity(e.target.value)} placeholder={t("containers.sbomEdit.identityPlaceholder")} />
            <span className="text-xs font-normal text-fg3">{t("containers.sbomEdit.identityHint")}</span>
          </label>
          {error ? <ErrorNote message={error} /> : null}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Button variant="danger" disabled={!!busy} onClick={() => setConfirm(true)}>{t("containers.sbomEdit.remove")}</Button>
            <div className="flex gap-2">
              <Button disabled={!!busy} onClick={onClose}>{t("containers.sbomEdit.cancel")}</Button>
              <Button variant="primary" type="submit" busy={busy === "save"} disabled={!changed || !label.trim()}>{t("containers.sbomEdit.save")}</Button>
            </div>
          </div>
        </form>
      </Dialog>
      <ConfirmDialog open={confirm} title={t("containers.sbomEdit.confirmTitle")} confirmLabel={t("containers.sbomEdit.remove")} danger onCancel={() => { if (!busy) setConfirm(false); }} onConfirm={() => { if (!busy) void remove(); }}>
        {t("containers.sbomEdit.confirmText", { label: inventory.label })}
      </ConfirmDialog>
    </>
  );
}
