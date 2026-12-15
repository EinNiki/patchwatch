"use client";

import { useEffect, useId, useRef, useState } from "react";
import { api, ApiError } from "@/lib/api";
import { useAuth } from "@/components/AuthProvider";
import { Avatar } from "@/components/Avatar";
import { Button } from "@/components/Controls";
import { ErrorNote } from "@/components/States";
import { AVATAR_SIZE, MAX_AVATAR_BYTES, cropRect, precheck } from "@/lib/avatar";
import { toast } from "@/lib/toastStore";
import { tr, useT } from "@/i18n";

/** Kodiert den gewählten Ausschnitt neu: 128×128, WebP (sonst PNG), ohne Metadaten; Qualität sinkt, bis es ≤ 64 KB sind. */
async function encode(canvas: HTMLCanvasElement): Promise<Blob> {
  const blob = (type: string, q?: number) => new Promise<Blob | null>((res) => canvas.toBlob(res, type, q));
  for (const q of [0.9, 0.8, 0.65, 0.5]) {
    const b = await blob("image/webp", q);
    // Manche Browser kennen kein WebP-Kodieren und liefern stattdessen PNG: dann gilt der Typ, den sie wirklich lieferten.
    if (b && (b.type === "image/webp" || b.type === "image/png") && b.size <= MAX_AVATAR_BYTES) return b;
    if (b && b.type === "image/png") break;
  }
  const png = await blob("image/png");
  if (png && png.size <= MAX_AVATAR_BYTES) return png;
  throw new Error(tr("auth.av.tooBig"));
}

/** Konto: Profilbild ändern (Zuschneiden im Browser) oder entfernen. */
export function AvatarForm() {
  const t = useT();
  const { me, setAvatar } = useAuth();
  const input = useRef<HTMLInputElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [bmp, setBmp] = useState<ImageBitmap | null>(null);
  const [zoom, setZoom] = useState(1);
  const [px, setPx] = useState(0);
  const [py, setPy] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const id = useId();

  // Vorschau zeichnen: dieselbe Zeichenfläche wird später kodiert.
  useEffect(() => {
    const c = canvas.current;
    if (!c || !bmp) return;
    const ctx = c.getContext("2d");
    if (!ctx) return;
    const { sx, sy, side } = cropRect(bmp.width, bmp.height, zoom, px, py);
    ctx.clearRect(0, 0, AVATAR_SIZE, AVATAR_SIZE);
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bmp, sx, sy, side, side, 0, 0, AVATAR_SIZE, AVATAR_SIZE);
  }, [bmp, zoom, px, py]);

  async function choose(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setError(null);
    // Typ nur an den Bytes prüfen (nicht an Endung oder angegebenem Typ).
    const head = new Uint8Array(await file.slice(0, 16).arrayBuffer());
    const bad = precheck(file.size, head);
    if (bad) return setError(bad);
    try {
      const b = await createImageBitmap(file);
      setZoom(1);
      setPx(0);
      setPy(0);
      setBmp((old) => {
        old?.close();
        return b;
      });
    } catch {
      setError(t("auth.av.unreadable"));
    }
  }

  function cancel() {
    setBmp((old) => {
      old?.close();
      return null;
    });
    setError(null);
  }

  async function save() {
    if (!canvas.current || busy) return;
    setBusy(true);
    setError(null);
    try {
      const blob = await encode(canvas.current);
      await api.put("/auth/avatar", blob, { silent: true });
      const m = await api.get<{ avatar: number | null }>("/auth/me");
      setAvatar(m.avatar ?? null);
      cancel();
      toast.success(t("auth.av.saved"));
    } catch (e) {
      setError(e instanceof ApiError ? (e.status === 429 ? t("auth.tooMany", { s: e.retryAfter ?? 60 }) : e.message) : e instanceof Error ? e.message : t("auth.av.saveFailed"));
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    setBusy(true);
    try {
      await api.del("/auth/avatar", { what: t("auth.av.removeFailed") });
      setAvatar(null);
      toast.success(t("auth.av.removed"));
    } catch {
      /* Der API-Client hat den Fehler als Toast gemeldet. */
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex max-w-sm flex-col gap-3" role="group" aria-labelledby={`${id}-h`}>
      <h3 id={`${id}-h`} className="font-semibold">
        {t("auth.av.title")}
      </h3>
      <div className="flex items-center gap-3">
        <Avatar name={me.username} version={me.avatar} size={48} />
        <div className="flex flex-wrap gap-2">
          <Button onClick={() => input.current?.click()} disabled={busy}>
            {t("auth.av.change")}
          </Button>
          {me.avatar ? (
            <Button variant="danger" onClick={() => void remove()} disabled={busy}>
              {t("auth.remove")}
            </Button>
          ) : null}
        </div>
        <input ref={input} type="file" accept="image/png,image/jpeg,image/webp" className="sr-only" tabIndex={-1} aria-label={t("auth.av.chooseFile")} onChange={(e) => void choose(e)} />
      </div>
      <p className="text-xs text-fg3">{t("auth.av.note")}</p>
      {bmp ? (
        <div className="flex flex-col gap-2 rounded-xs border border-line bg-sunk p-3">
          <canvas ref={canvas} width={AVATAR_SIZE} height={AVATAR_SIZE} className="size-32 self-start rounded-full border border-line" role="img" aria-label={t("auth.av.preview")} />
          <label className="flex items-center gap-2 text-xs font-semibold text-fg2">
            {t("auth.av.zoom")}
            <input type="range" min={1} max={3} step={0.05} value={zoom} onChange={(e) => setZoom(Number(e.target.value))} className="min-w-0 flex-1 accent-(--accent) max-md:min-h-11" />
          </label>
          <label className="flex items-center gap-2 text-xs font-semibold text-fg2">
            {t("auth.av.horizontal")}
            <input type="range" min={-1} max={1} step={0.05} value={px} onChange={(e) => setPx(Number(e.target.value))} className="min-w-0 flex-1 accent-(--accent) max-md:min-h-11" />
          </label>
          <label className="flex items-center gap-2 text-xs font-semibold text-fg2">
            {t("auth.av.vertical")}
            <input type="range" min={-1} max={1} step={0.05} value={py} onChange={(e) => setPy(Number(e.target.value))} className="min-w-0 flex-1 accent-(--accent) max-md:min-h-11" />
          </label>
          <div className="flex gap-2">
            <Button variant="primary" busy={busy} onClick={() => void save()}>
              {t("auth.save")}
            </Button>
            <Button onClick={cancel} disabled={busy}>
              {t("auth.cancel")}
            </Button>
          </div>
        </div>
      ) : null}
      {error ? <ErrorNote message={error} /> : null}
    </div>
  );
}
