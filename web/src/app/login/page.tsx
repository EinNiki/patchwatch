"use client";

import { useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { useRouter } from "next/navigation";
import { api, ApiError, setCsrf } from "@/lib/api";
import type { Me } from "@/lib/types";
import { Button, Field, TextInput } from "@/components/Controls";
import { ThemeToggle } from "@/components/ThemeToggle";
import { LOGIN_BG } from "@/lib/loginBg";
import { getLoginPhase, setLoginPhase } from "@/lib/loginTransition";
import { DISTRO_ICONS } from "@/lib/distroIcons";
import { useT } from "@/i18n";
import type { Key } from "@/i18n/de";
import { LangSegment } from "@/components/Switches";
import { getPasskey, passkeyErrorText, webauthnSupported } from "@/lib/webauthn";

// true erst nach der Hydration: vorher darf nichts abgeschickt werden.
const subscribe = () => () => {};

/** Bahnen (Kreise im Bild): Anteil (k) am größtmöglichen Radius = Hälfte der kleineren Fensterseite minus Rand, Umlaufzeit in s (negativ = gegen den Uhrzeigersinn). */
const RINGS: { k: number; period: number; icons: string[] }[] = [
  { k: 0.7, period: 60, icons: ["Ubuntu", "Fedora", "Linux Mint"] },
  { k: 0.85, period: -80, icons: ["Debian", "Arch", "Proxmox", "NixOS"] },
  { k: 1, period: 105, icons: ["RHEL", "Kali", "openSUSE", "Manjaro", "Raspberry Pi"] },
];

const ICON = 40; // Durchmesser in px

/** Startwinkel eines Logos auf seiner Bahn. */
const baseAngle = (ri: number, i: number) => (i / RINGS[ri]!.icons.length) * Math.PI * 2 + ri;

/**
 * Logos kreisen auf unsichtbaren Kreisbahnen um die Anmeldekarte. Sie lassen sich anfassen und werfen: ein
 * losgelassenes Logo fliegt mit seinem Schwung weiter, prallt an den Fensterrändern ab, wird von einer weichen Feder
 * zur Kreisbahn gezogen und reiht sich dort am nächstgelegenen Punkt wieder ein (nicht an seiner alten Stelle).
 * Die Bahn-Mitte folgt dem Mauszeiger ein paar Pixel. Die Startpositionen stehen schon im Server-HTML (CSS), damit
 * nichts erst nach dem Laden des Skripts erscheint. „Weniger Bewegung“: Logos stehen still und lassen sich nicht werfen.
 * Reine Dekoration (aria-hidden).
 */
/** Schreibmaschine für einen Text: er bleibt als Ganzes im DOM (Screenreader lesen ihn normal) und wird nur schrittweise aufgedeckt (CSS `.tw`). */
function Tw({ text, at, block }: { text: string; at: number; block?: boolean }) {
  const n = [...text].length;
  return (
    <span
      className={`tw${block ? " block" : ""}`}
      style={{ "--n": n, animationDuration: `${n * 28}ms`, animationDelay: `calc(var(--base, 0ms) + ${at}ms)` } as React.CSSProperties}
    >
      {text}
    </span>
  );
}

/**
 * Hinweise unter der Karte: zwei Zeilen (oben klein, unten größer) werden getippt, stehen kurz, werden gelöscht, dann folgt das nächste Paar.
 * Die Sätze stehen vollständig (unsichtbar) für Screenreader im Text; bei „weniger Bewegung“ zeigt die Seite das erste Paar statisch.
 */
function Typer({ pairs, startDelay }: { pairs: [string, string][]; startDelay: number }) {
  const [view, setView] = useState({ a: "", b: "" });
  useEffect(() => {
    let i = 0;
    let pos = 0; // Zeichen insgesamt (erst obere, dann untere Zeile)
    let typing = true;
    let t: ReturnType<typeof setTimeout>;
    const step = () => {
      const [a, b] = pairs[i % pairs.length]!;
      const total = a.length + b.length;
      pos += typing ? 1 : -1;
      setView({ a: a.slice(0, Math.min(pos, a.length)), b: pos > a.length ? b.slice(0, pos - a.length) : "" });
      if (typing && pos >= total) {
        typing = false;
        t = setTimeout(step, 2800); // fertig getippt: stehen lassen
      } else if (!typing && pos <= 0) {
        typing = true;
        i += 1;
        t = setTimeout(step, 500);
      } else if (typing && pos === a.length) {
        t = setTimeout(step, 280); // kurze Atempause zwischen den Zeilen
      } else {
        t = setTimeout(step, typing ? 32 : 14);
      }
    };
    t = setTimeout(step, startDelay);
    return () => clearTimeout(t);
  }, [pairs, startDelay]);
  const onB = view.b.length > 0;
  return (
    <>
      <span className="block min-h-4 text-xs leading-4">
        {view.a}
        {onB ? null : <span className="type-caret" />}
      </span>
      <span className="mt-1 block min-h-7 text-lg leading-7 text-fg2">
        {view.b}
        {onB ? <span className="type-caret" /> : null}
      </span>
    </>
  );
}

/** Text, dessen Buchstaben sich nacheinander einblenden (CSS `.wave-ch`). Nur Dekoration: der Titel trägt das aria-label. */
function WaveText({ text }: { text: string }) {
  let n = 0;
  return (
    <span aria-hidden="true">
      {/* Der Text steckt im Schlüssel: Nach einem Sprachwechsel läuft die ganze Welle neu. Sonst blieben die gleichen
          Positionen stehen und nur neue Buchstaben blendeten verzögert ein („Willkom… zurü“). */}
      {text.split(" ").map((w, wi) => (
        <span key={`${text}:${wi}`}>
          {wi > 0 ? " " : null}
          <span className="inline-block whitespace-nowrap">
            {[...w].map((ch, ci) => (
              <span key={ci} className="wave-ch" style={{ animationDelay: `calc(var(--base, 0ms) + ${150 + n++ * 38}ms)` }}>
                {ch}
              </span>
            ))}
          </span>
        </span>
      ))}
    </span>
  );
}

function Orbits({ converge }: { converge: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const conv = useRef(converge);
  useEffect(() => {
    conv.current = converge;
  }, [converge]);
  useEffect(() => {
    const el = box.current;
    if (!el || window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const icons = Array.from(el.querySelectorAll<HTMLElement>("[data-orbit]"));
    // theta: Winkel auf der Bahn (nur im Umlauf); x/y: Position zur Mitte; free: fliegt gerade frei (geworfen/gezogen)
    const st = icons.map((c) => ({ theta: baseAngle(Number(c.dataset.ring), Number(c.dataset.i)), x: 0, y: 0, vx: 0, vy: 0, free: false, ox: 0, oy: 0 }));
    let target = { x: 0, y: 0 };
    const cur = { x: 0, y: 0 };
    const size = { w: 0, h: 0 };
    let drag: { i: number; id: number; gx: number; gy: number; px: number; py: number } | null = null;

    // Halbachsen der Bahn (Kreis im Bild). Auf dem Handy sind die Logos ausgeblendet.
    const axes = (ri: number) => {
      const r = RINGS[ri]!.k * (Math.min(size.w, size.h) / 2 - 30);
      return { rx: r, ry: r };
    };

    const rel = (e: PointerEvent, gx: number, gy: number) => {
      const r = el.getBoundingClientRect();
      return { x: e.clientX - r.left - r.width / 2 - cur.x - gx, y: e.clientY - r.top - r.height / 2 - cur.y - gy };
    };
    const move = (e: PointerEvent) => {
      if (e.pointerType === "mouse") {
        const r = el.getBoundingClientRect();
        target = { x: ((e.clientX - r.left) / r.width - 0.5) * 36, y: ((e.clientY - r.top) / r.height - 0.5) * 36 };
      }
      if (drag && e.pointerId === drag.id) {
        const q = rel(e, drag.gx, drag.gy);
        drag.px = q.x;
        drag.py = q.y;
      }
    };
    const up = (e: PointerEvent) => {
      if (drag && e.pointerId === drag.id) {
        icons[drag.i]!.style.cursor = "grab";
        drag = null; // free bleibt gesetzt: das Logo fliegt mit dem zuletzt gemessenen Schwung weiter
      }
    };
    const downs = icons.map((c, i) => {
      const f = (e: PointerEvent) => {
        if (e.button > 0) return;
        const cr = c.getBoundingClientRect();
        const gx = e.clientX - (cr.left + cr.width / 2);
        const gy = e.clientY - (cr.top + cr.height / 2);
        const q = rel(e, gx, gy);
        drag = { i, id: e.pointerId, gx, gy, px: q.x, py: q.y };
        const s = st[i]!;
        s.free = true;
        s.vx = 0;
        s.vy = 0;
        c.style.cursor = "grabbing";
        c.setPointerCapture(e.pointerId);
        e.preventDefault();
      };
      c.addEventListener("pointerdown", f);
      return f;
    });
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    window.addEventListener("pointercancel", up);

    let raf = 0;
    let last = 0;
    let convStart = 0;
    const tick = (t: number) => {
      const dt = Math.min((t - (last || t)) / 1000, 0.04) || 0.016;
      last = t;
      // Logos stoßen einander an: ein geworfenes (oder gezogenes) Logo schießt andere aus ihrer Bahn (elastischer Stoß).
      if (!conv.current) {
        for (let i = 0; i < st.length; i++) {
          for (let j = i + 1; j < st.length; j++) {
            const a = st[i]!;
            const b = st[j]!;
            const da = drag?.i === i;
            const db = drag?.i === j;
            if (!a.free && !b.free) continue;
            const dx = b.x - a.x;
            const dy = b.y - a.y;
            const dist = Math.hypot(dx, dy);
            if (dist >= ICON || dist < 0.01) continue;
            const nx = dx / dist;
            const ny = dy / dist;
            // Ein Logo im Umlauf wird mit seiner Bahngeschwindigkeit aus der Bahn gelöst.
            for (const [s2, k] of [[a, i], [b, j]] as const) {
              if (s2.free) continue;
              const rg = RINGS[Number(icons[k]!.dataset.ring)]!;
              const w = (Math.PI * 2) / rg.period;
              const ax = axes(Number(icons[k]!.dataset.ring));
              s2.vx = -Math.sin(s2.theta) * ax.rx * w;
              s2.vy = Math.cos(s2.theta) * ax.ry * w;
              s2.free = true;
            }
            const rel = (a.vx - b.vx) * nx + (a.vy - b.vy) * ny;
            if (rel > 0) {
              const imp = rel * 1.0;
              if (!da) {
                a.vx -= imp * nx;
                a.vy -= imp * ny;
              }
              if (!db) {
                b.vx += imp * nx;
                b.vy += imp * ny;
              }
            }
            const ov = ICON - dist;
            const ma = da ? 0 : db ? 1 : 0.5;
            a.x -= nx * ov * ma;
            a.y -= ny * ov * ma;
            b.x += nx * ov * (1 - ma);
            b.y += ny * ov * (1 - ma);
          }
        }
      }
      size.w = el.clientWidth;
      size.h = el.clientHeight;
      cur.x += (target.x - cur.x) * 0.05;
      cur.y += (target.y - cur.y) * 0.05;
      el.style.setProperty("--ox", `${cur.x.toFixed(1)}px`);
      el.style.setProperty("--oy", `${cur.y.toFixed(1)}px`);
      // Kartenrechteck relativ zum Ursprung der Logos (einmal je Bild).
      const cardEl = document.querySelector("[data-login-card]");
      let box2: { l: number; r: number; t: number; b: number } | null = null;
      if (cardEl) {
        const er = el.getBoundingClientRect();
        const cr = cardEl.getBoundingClientRect();
        const ox = er.left + er.width / 2 + cur.x;
        const oy = er.top + er.height / 2 + cur.y;
        box2 = { l: cr.left - ox, r: cr.right - ox, t: cr.top - oy, b: cr.bottom - oy };
      }
      // Hinter der Karte blenden Logos weich aus statt abrupt abgeschnitten zu werden.
      const fade = (c: HTMLElement, x: number, y: number) => {
        if (!box2) return;
        const dx = Math.max(box2.l - x, 0, x - box2.r);
        const dy = Math.max(box2.t - y, 0, y - box2.b);
        c.style.opacity = String(Math.max(0, Math.min(1, (Math.hypot(dx, dy) - ICON / 2) / 16)));
      };
      const hx = size.w / 2 - ICON / 2 - 4;
      const hy = size.h / 2 - ICON / 2 - 4;
      icons.forEach((c, i) => {
        const s = st[i]!;
        const ri = Number(c.dataset.ring);
        const { rx, ry } = axes(ri);
        if (conv.current) {
          // Anmeldung gelungen: alles zieht sich weich in die Mitte zusammen.
          if (!convStart) convStart = t;
          const p = Math.min(1, (t - convStart) / 700);
          const f = 1 - Math.exp(-dt * 6);
          s.x -= s.x * f;
          s.y -= s.y * f;
          s.free = true;
          // Auf dem Weg zur Mitte schrumpfen und verblassen: am Ende bleibt nichts zurück.
          c.style.opacity = String(1 - p * p);
          c.style.transform = `translate3d(${s.x.toFixed(1)}px, ${s.y.toFixed(1)}px, 0) scale(${(1 - 0.85 * p).toFixed(3)})`;
          return;
        }
        if (drag && drag.i === i) {
          // Folgt dem Zeiger; Geschwindigkeit weich mitschreiben, damit der Wurf Schwung hat.
          s.vx += ((drag.px - s.x) / dt - s.vx) * 0.35;
          s.vy += ((drag.py - s.y) / dt - s.vy) * 0.35;
          s.x = drag.px;
          s.y = drag.py;
        } else if (s.free) {
          // Frei: Feder zur Kreisbahn (nur radial) plus Reibung; der Schwung bleibt zunächst erhalten.
          const r = Math.hypot(s.x, s.y);
          const ux = r > 1 ? s.x / r : 1;
          const uy = r > 1 ? s.y / r : 0;
          // Sollradius der Bahn in dieser Richtung (bei Kreis = Radius, bei Ellipse der Schnittpunkt).
          const R = 1 / Math.sqrt((ux / rx) ** 2 + (uy / ry) ** 2);
          const K = 7;
          const C = 2.2;
          s.vx += (-K * (r - R) * ux - C * s.vx) * dt;
          s.vy += (-K * (r - R) * uy - C * s.vy) * dt;
          const v = Math.hypot(s.vx, s.vy);
          if (v > 3000) {
            s.vx *= 3000 / v;
            s.vy *= 3000 / v;
          }
          s.x += s.vx * dt;
          s.y += s.vy * dt;
          // Eingereiht, sobald das Logo nahe an der Bahn und langsam ist: Umlauf startet am aktuellen Winkel.
          if (Math.abs(Math.hypot(s.x, s.y) - R) < 8 && Math.hypot(s.vx, s.vy) < 90) {
            s.free = false;
            s.theta = Math.atan2(s.y / ry, s.x / rx);
            // Kein Sprung auf die Bahn: der Abstand zur Bahn wird als Versatz mitgenommen und weich abgebaut.
            s.ox = s.x - Math.cos(s.theta) * rx;
            s.oy = s.y - Math.sin(s.theta) * ry;
          }
        } else {
          s.theta += ((Math.PI * 2) / RINGS[ri]!.period) * dt;
          const dec = Math.exp(-dt * 5);
          s.ox *= dec;
          s.oy *= dec;
          s.x = Math.cos(s.theta) * rx + s.ox;
          s.y = Math.sin(s.theta) * ry + s.oy;
        }
        // Abprallen an den Fensterrändern (nur beim Ziehen/Fliegen; im Umlauf dürfen Logos seitlich aus dem Bild laufen).
        if (!drag && !s.free) {
          c.style.transform = `translate3d(${s.x.toFixed(1)}px, ${s.y.toFixed(1)}px, 0)`;
          fade(c, s.x, s.y);
          return;
        }
        if (s.x > hx || s.x < -hx) {
          s.x = Math.max(-hx, Math.min(hx, s.x));
          if (!(drag && drag.i === i)) s.vx *= -0.75;
        }
        if (s.y > hy || s.y < -hy) {
          s.y = Math.max(-hy, Math.min(hy, s.y));
          if (!(drag && drag.i === i)) s.vy *= -0.75;
        }
        // Die Anmeldekarte ist ein Hindernis: geworfene oder gezogene Logos prallen ab und fliegen nicht hindurch.
        if (box2) {
          const pad = ICON / 2 + 6;
          const l = box2.l - pad;
          const r = box2.r + pad;
          const tp = box2.t - pad;
          const b = box2.b + pad;
          if (s.x > l && s.x < r && s.y > tp && s.y < b) {
            // Kürzester Weg aus dem Rechteck heraus.
            const d = [s.x - l, r - s.x, s.y - tp, b - s.y];
            const m = Math.min(...d);
            const mine = !(drag && drag.i === i);
            if (m === d[0]) {
              s.x = l;
              if (mine) s.vx = -Math.abs(s.vx) * 0.75;
            } else if (m === d[1]) {
              s.x = r;
              if (mine) s.vx = Math.abs(s.vx) * 0.75;
            } else if (m === d[2]) {
              s.y = tp;
              if (mine) s.vy = -Math.abs(s.vy) * 0.75;
            } else {
              s.y = b;
              if (mine) s.vy = Math.abs(s.vy) * 0.75;
            }
          }
        }
        c.style.transform = `translate3d(${s.x.toFixed(1)}px, ${s.y.toFixed(1)}px, 0)`;
        fade(c, s.x, s.y);
      });
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    icons.forEach((c) => {
      c.style.cursor = "grab";
      c.style.pointerEvents = "auto";
    });
    return () => {
      cancelAnimationFrame(raf);
      icons.forEach((c, i) => c.removeEventListener("pointerdown", downs[i]!));
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      window.removeEventListener("pointercancel", up);
    };
  }, []);
  return (
    <div ref={box} aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden max-md:hidden">
      <div className="absolute left-1/2 top-1/2" style={{ transform: "translate(var(--ox, 0px), var(--oy, 0px))" }}>
        {RINGS.map((ring, ri) =>
          ring.icons.map((name, i) => {
            const a = baseAngle(ri, i);
            return (
              <span
                key={name}
                data-orbit
                data-ring={ri}
                data-i={i}
                className="orbit-icon absolute touch-none select-none will-change-transform"
                // Startposition schon im HTML (siehe .orbit-icon in globals.css): das Skript übernimmt nahtlos.
                style={
                  {
                    left: -ICON / 2,
                    top: -ICON / 2,
                    "--c": Math.cos(a).toFixed(3),
                    "--s": Math.sin(a).toFixed(3),
                    "--k": ring.k,
                  } as React.CSSProperties
                }
              >
                <span className="flex size-10 items-center justify-center rounded-full border border-line bg-surface">
                  <svg viewBox="0 0 24 24" className="size-5" fill={DISTRO_ICONS[name]!.hex}>
                    <path d={DISTRO_ICONS[name]!.path} />
                  </svg>
                </span>
              </span>
            );
          }),
        )}
      </div>
    </div>
  );
}

export default function LoginPage() {
  const t = useT();
  const router = useRouter();
  const hydrated = useSyncExternalStore(subscribe, () => true, () => false);
  const [formError, setError] = useState<string | null>(null);
  // Rückkehr von einer abgelehnten SSO-Anmeldung (?error=oidc).
  const ssoDenied = useSyncExternalStore(subscribe, () => window.location.search.includes("error=oidc"), () => false);
  const error = formError ?? (ssoDenied ? t("auth.login.ssoDenied") : null);
  const [busy, setBusy] = useState(false);
  // Meldung blendet nach ein paar Sekunden nach oben aus (`closing` merkt sich, für welchen Text).
  const [closing, setClosing] = useState<string | null>(null);
  const [leaving, setLeaving] = useState(false);
  // Zweiter Schritt: Token vom Server; `swapping` blendet die aktuelle Karte aus, bevor die neue erscheint.
  const [mfa, setMfa] = useState<string | null>(null);
  const [swapping, setSwapping] = useState(false);
  const [recovery, setRecovery] = useState(false);
  // Nach dem Abmelden liegt noch das Überblenden über der Seite: die Schrift wartet, bis sie sichtbar wird.
  const afterLogout = getLoginPhase() === "away" || getLoginPhase() === "fade";
  const [show, setShow] = useState(false);
  const [oidc, setOidc] = useState<{ enabled: boolean; name: string } | null>(null);
  const [passkey, setPasskey] = useState(false);
  const hints = useMemo<[string, string][]>(() => {
    // Schlüsselpaare (oben klein, unten größer); beim Sprachwechsel werden sie neu aufgelöst.
    const keys: [Key, Key][] = [
      ["auth.login.hint.1.a", "auth.login.hint.1.b"],
      ["auth.login.hint.2.a", "auth.login.hint.2.b"],
      ["auth.login.hint.3.a", "auth.login.hint.3.b"],
      ["auth.login.hint.4.a", "auth.login.hint.4.b"],
      ["auth.login.hint.5.a", "auth.login.hint.5.b"],
      ["auth.login.hint.6.a", "auth.login.hint.6.b"],
      ["auth.login.hint.7.a", "auth.login.hint.7.b"],
      ["auth.login.hint.8.a", "auth.login.hint.8.b"],
      ["auth.login.hint.9.a", "auth.login.hint.9.b"],
      ["auth.login.hint.10.a", "auth.login.hint.10.b"],
      ["auth.login.hint.11.a", "auth.login.hint.11.b"],
      ["auth.login.hint.12.a", "auth.login.hint.12.b"],
      ["auth.login.hint.13.a", "auth.login.hint.13.b"],
      ["auth.login.hint.14.a", "auth.login.hint.14.b"],
      ["auth.login.hint.15.a", "auth.login.hint.15.b"],
      ["auth.login.hint.16.a", "auth.login.hint.16.b"],
      ...(passkey ? ([["auth.login.hint.pk.a", "auth.login.hint.pk.b"]] as [Key, Key][]) : []),
    ];
    return keys.map(([a, b]) => [t(a), t(b)]);
  }, [passkey, t]);

  useEffect(() => {
    if (!error) return;
    const t1 = setTimeout(() => setClosing(error), 5000);
    const t2 = setTimeout(() => {
      setError(null);
      setClosing(null);
    }, 5400);
    return () => {
      clearTimeout(t1);
      clearTimeout(t2);
    };
  }, [error]);

  useEffect(() => {
    api.get<{ oidc: { enabled: boolean; name: string }; passkey?: boolean }>("/auth/providers").then(
      (p) => {
        setOidc(p.oidc);
        setPasskey(Boolean(p.passkey));
      },
      () => undefined,
    );
  }, []);

  // Nach der Anmeldung: Logos und Karte ziehen sich zusammen, dann öffnet sich das Dashboard von der Mitte aus.
  async function enter() {
    try {
      window.localStorage.removeItem("pw-nav:notifications");
    } catch {
      /* Speicher gesperrt: egal */
    }
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      router.replace("/");
      return;
    }
    setLeaving(true);
    await new Promise((r) => setTimeout(r, 750));
    setLoginPhase("cover");
    router.replace("/");
  }

  // Karte ausblenden, kurz warten, dann den Zustand wechseln: die neue Karte öffnet mit denselben Animationen.
  async function swapCard(change: () => void) {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      change();
      return;
    }
    setSwapping(true);
    await new Promise((r) => setTimeout(r, 500));
    change();
    setSwapping(false);
  }

  async function submitMfa(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const code = String(new FormData(e.currentTarget).get("code") ?? "").trim();
    setBusy(true);
    setError(null);
    try {
      const me = await api.post<Me>("/auth/login/mfa", { mfa_token: mfa, code }, { silent: true });
      setCsrf(me.csrf_token);
      await enter();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setError(t("auth.login.badCode"));
      else if (err instanceof ApiError && err.status === 429) setError(t("auth.login.tooMany"));
      else setError(t("auth.login.unreachable"));
    } finally {
      setBusy(false);
    }
  }

  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const me = await api.post<Me & { mfa_required?: boolean; mfa_token?: string }>("/auth/login", {
        username: String(form.get("username") ?? ""),
        password: String(form.get("password") ?? ""),
      });
      if (me.mfa_required && me.mfa_token) {
        const token = me.mfa_token;
        await swapCard(() => {
          setRecovery(false);
          setMfa(token);
        });
        return;
      }
      setCsrf(me.csrf_token);
      // Die Seitenleiste startet danach mit eingeklappten Benachrichtigungen (siehe enter).
      await enter();
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) setError(t("auth.login.wrong"));
      else if (err instanceof ApiError && err.status === 429) setError(t("auth.login.tooManyLogin"));
      else setError(t("auth.login.unreachable"));
    } finally {
      setBusy(false);
    }
  }

  // Anmeldung mit Passkey: Name aus dem Feld, Gerät bestätigt (PIN, Fingerabdruck …); danach wie bei der Passwort-Anmeldung.
  // Ohne Namen: das Gerät zeigt seine Passkeys für diese Seite zur Auswahl.
  async function passkeyLogin() {
    setBusy(true);
    setError(null);
    try {
      const start = await api.post<{ ceremony: string; options: { publicKey: Record<string, unknown> } }>("/auth/passkey/login/start", {}, { silent: true });
      const credential = await getPasskey(start.options);
      const me = await api.post<Me>("/auth/passkey/login/finish", { ceremony: start.ceremony, credential }, { silent: true });
      setCsrf(me.csrf_token);
      await enter();
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) setError(t("auth.login.tooMany"));
      else if (err instanceof ApiError && err.status === 401) setError(t("auth.login.passkeyDenied"));
      else setError(passkeyErrorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main
      id="main"
      tabIndex={-1}
      // Hintergrund: kräftige Akzent-Glows oben links und unten rechts plus Punktraster (aus den Design-Token, hell und dunkel passend).
      // Oben 80 px Abstand: Platz für Sprache und Farbschema, damit die Karte auf kleinen oder quer gehaltenen Handys nicht darunter liegt.
      className="relative flex min-h-dvh flex-col items-center justify-center overflow-hidden px-4 pb-10 pt-20"
      style={{ ...LOGIN_BG, "--base": afterLogout ? "450ms" : "0ms" } as React.CSSProperties}
    >
      <Orbits converge={leaving} />
      {/* Oben rechts: Sprache und Farbschema. */}
      <div className="absolute right-4 top-4 z-10 flex items-center gap-2">
        <LangSegment />
        <ThemeToggle className="text-fg2" />
      </div>
      {/* Fehlermeldung oben rechts unter Sprache und Farbschema, mit Schließen-Kreuz (verschwindet auch bei der nächsten Anmeldung). */}
      {error ? (
        <div
          role="alert"
          data-closing={closing === error ? "" : undefined}
          className="login-toast absolute left-4 right-4 top-[4.5rem] z-10 flex items-center gap-2 rounded-xl border border-line bg-surface py-0 pl-3 pr-1 text-sm text-fg shadow-(--shadow-float) sm:left-auto sm:max-w-sm"
        >
          {/* Roter Kreis wie die Zähler in der Seitenleiste. */}
          <span aria-hidden="true" className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-crit text-[0.75rem] font-semibold leading-none text-surface">!</span>
          <span className="flex-1 leading-snug">{error}</span>
          <Button
            variant="ghost"
            data-hit="none"
            aria-label={t("auth.login.closeMsg")}
            onClick={() => setError(null)}
            className="h-11! min-h-0! w-11! min-w-0! shrink-0 border-0! px-0! text-fg3 hover:text-fg"
          >
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true" focusable="false">
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </Button>
        </div>
      ) : null}
      <div key={mfa ? "mfa" : "login"} data-login-card className={`login-card relative w-full max-w-[30rem] transition-[opacity,transform] duration-500 ease-in ${leaving || swapping ? "scale-90 opacity-0" : ""}`}>
        {/* Karte: großzügig wie bei modernen Anmeldedialogen (40 px Innenabstand, 24 px Rundung, 24 px Abstand der Blöcke). */}
        <div className="rounded-3xl border border-line bg-surface p-10 shadow-(--shadow-float) max-sm:rounded-2xl max-sm:p-6">
          {mfa ? (
            <>
          <div className="mb-8 flex select-none flex-col items-center text-center">
            <svg width="64" height="64" viewBox="0 0 32 32" aria-hidden="true" focusable="false" className="login-in mb-5 rounded-xl shadow-(--shadow-float)">
              <rect width="32" height="32" rx="6" fill="var(--accent)" />
              <path d="M16 7l8 3v6c0 5-3.4 8.3-8 9.5C11.4 24.3 8 21 8 16v-6l8-3z" fill="none" stroke="var(--bg)" strokeWidth="2.4" strokeLinejoin="round" />
            </svg>
            <h1 aria-label={t("auth.login.mfaTitle")} className="wave m-0 text-3xl font-semibold tracking-tight max-sm:text-2xl">
              <WaveText text={t("auth.login.mfaTitle")} />
            </h1>
            <p className="m-0 mt-2 text-base text-fg2">
              <Tw text={recovery ? t("auth.login.mfaRecoveryPrompt") : t("auth.login.mfaPrompt")} at={450} />
            </p>
          </div>
          <form method="post" action="/login" onSubmit={(e) => void submitMfa(e)} className="login-form flex flex-col gap-6 [&_label]:gap-2 [&_label]:text-sm">
            <Field label={<Tw text={recovery ? t("auth.login.recoveryCode") : t("auth.tf.sixDigit")} at={380} />}>
              <TextInput
                key={recovery ? "r" : "c"}
                name="code"
                autoFocus
                required
                autoComplete="one-time-code"
                inputMode={recovery ? "text" : "numeric"}
                autoCapitalize="none"
                spellCheck={false}
                maxLength={recovery ? 16 : 6}
                pattern={recovery ? undefined : "[0-9]{6}"}
                placeholder={recovery ? "xxxxx-xxxxx" : "123456"}
                className="h-12 rounded-xl! border-line! px-4 text-center font-mono text-lg! tracking-widest"
              />
            </Field>
            <Button type="submit" variant="primary" busy={busy} disabled={!hydrated} className="h-12! w-full rounded-xl! text-base!">
              <Tw text={t("auth.login.confirm")} at={560} />
            </Button>
            <div className="flex flex-col gap-3">
              <Button onClick={() => setRecovery(!recovery)} className="h-auto! min-h-12 w-full rounded-xl! whitespace-normal! border-accent! py-2 text-base! leading-tight text-accent!">
                <Tw text={recovery ? t("auth.login.useAuthenticator") : t("auth.login.useRecovery")} at={650} />
              </Button>
              <Button onClick={() => void swapCard(() => { setError(null); setMfa(null); })} className="h-12! w-full rounded-xl! border-line! text-base! text-fg2!">
                <Tw text={t("auth.login.back")} at={740} />
              </Button>
            </div>
          </form>
            </>
          ) : (
            <>
          <div className="mb-8 flex select-none flex-col items-center text-center">
            <svg width="64" height="64" viewBox="0 0 32 32" aria-hidden="true" focusable="false" className="login-in mb-5 rounded-xl shadow-(--shadow-float)">
              <rect width="32" height="32" rx="6" fill="var(--accent)" />
              <path d="M9 16.5l4.5 4.5L23 11" fill="none" stroke="var(--bg)" strokeWidth="3.2" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <h1 aria-label={t("auth.login.title")} className="wave m-0 text-3xl font-semibold tracking-tight max-sm:text-2xl">
              <WaveText text={t("auth.login.title")} />
            </h1>
            <p className="m-0 mt-2 text-base text-fg2">
              <Tw text={t("auth.login.intro.a")} at={450} /> <span className="font-mono"><Tw text="patchwatch" at={870} /></span> <Tw text={t("auth.login.intro.b")} at={1170} />
            </p>
          </div>
          {/* method="post": Selbst wenn JavaScript fehlt, landen Zugangsdaten nie in der URL. */}
          <form
            method="post"
            action="/login"
            onSubmit={(e) => void submit(e)}
            className="login-form flex flex-col gap-6 [&_label]:gap-2 [&_label]:text-sm"
          >
            <Field label={<Tw text={t("auth.login.username")} at={380} />}>
              <TextInput name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} required maxLength={64} className="h-12 rounded-xl! border-line! px-4 text-base!" />
            </Field>
            {/* Der Umschalter liegt außerhalb des <label>, damit der Name des Feldes „Passwort“ bleibt. */}
            <div className="relative">
              <Field label={<Tw text={t("auth.tf.password")} at={470} />}>
                <TextInput name="password" type={show ? "text" : "password"} autoComplete="current-password" required maxLength={256} className="h-12 w-full rounded-xl! border-line! px-4 pr-14 text-base!" />
              </Field>
              <Button
                variant="ghost"
                data-hit="none"
                aria-pressed={show}
                aria-label={show ? t("auth.login.hide") : t("auth.login.show")}
                onClick={() => setShow(!show)}
                className="absolute bottom-0.5 right-0.5 h-11! min-h-0! w-11! min-w-0! border-0! px-0! text-fg3 hover:text-fg"
              >
                <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
                  <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z" />
                  <circle cx="12" cy="12" r="3" />
                  {show ? <path d="M4 4l16 16" /> : null}
                </svg>
              </Button>
            </div>
            <Button type="submit" variant="primary" busy={busy} disabled={!hydrated} className="h-12! w-full rounded-xl! text-base!">
              <Tw text={t("auth.login.submit")} at={560} />
            </Button>
            {passkey || oidc?.enabled ? (
              <>
                <div className="flex items-center gap-4 text-sm text-fg3" role="separator">
                  <span className="h-px flex-1 bg-line" />
                  <Tw text={t("auth.login.or")} at={650} />
                  <span className="h-px flex-1 bg-line" />
                </div>
                {passkey ? (
                  <Button
                    disabled={!hydrated || !webauthnSupported()}
                    onClick={() => void passkeyLogin()}
                    title={webauthnSupported() ? undefined : t("auth.pk.unsupported")}
                    // Bei großer Schrift darf der Text umbrechen statt abgeschnitten zu werden.
                    className="h-auto! min-h-12 w-full rounded-xl! whitespace-normal! py-2 text-base! leading-tight"
                  >
                    <Tw text={t("auth.login.passkey")} at={740} />
                  </Button>
                ) : null}
                {oidc?.enabled ? (
                  <a
                    href="/api/v1/auth/oidc/login"
                    className="inline-flex min-h-12 items-center justify-center rounded-xl border border-control bg-surface px-4 py-2 text-center text-base font-semibold no-underline hover:border-accent"
                  >
                    <Tw text={t("auth.login.sso", { name: oidc.name })} at={830} />
                  </a>
                ) : null}
              </>
            ) : null}
          </form>
            </>
          )}
        </div>
        <p className="mt-6 select-none text-center text-sm text-fg3">
          <span className="sr-only">{hints.map((h) => h.join(" ")).join(" ")}</span>
          <span aria-hidden="true" className="block min-h-[5rem] motion-reduce:hidden">
            <Typer pairs={hints} startDelay={1700 + (afterLogout ? 450 : 0)} />
          </span>
          <span aria-hidden="true" className="hidden motion-reduce:block">
            <span className="block text-xs">{hints[0]![0]}</span>
            <span className="mt-1 block text-lg text-fg2">{hints[0]![1]}</span>          </span>
        </p>
      </div>
    </main>
  );
}
