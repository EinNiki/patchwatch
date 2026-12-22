import type { NextConfig } from "next";

// Die Web-UI hat kein eigenes Backend: Sie spricht ausschließlich mit der Rust-API unter /api/v1.
// In Produktion leitet der Reverse-Proxy /api an den Server (siehe deploy/Caddyfile); nur für die
// lokale Entwicklung (`next dev`) wird /api hier an den Server weitergereicht.
const apiUrl = process.env.PATCHWATCH_API_URL ?? "http://127.0.0.1:8080";

// Content-Security-Policy (nur Produktion; `next dev` braucht eval). Skripte und Stile nur von hier; 'unsafe-inline' ist
// nötig für die eingebetteten Start-Skripte von Next.js und das Farbschema-Skript (ohne Nonce-Infrastruktur). Trotzdem
// begrenzt sie: keine fremden Skripte/Verbindungen, keine Plugins, kein <base>-Umbiegen, Formulare nur hierher, nicht
// einbettbar (frame-ancestors), Einbettung nur eigener Seiten (Grafana unter /grafana).
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self'",
  "frame-src 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
].join("; ");

const config: NextConfig = {
  output: "standalone",
  // Nur für `next dev`: erlaubt den Zugriff über 127.0.0.1 (sonst blockiert Next.js die Dev-Ressourcen
  // und den HMR-WebSocket). Weitere Hostnamen/IPs: PATCHWATCH_DEV_ORIGINS="10.0.4.90,dev.lan".
  allowedDevOrigins: ["127.0.0.1", ...(process.env.PATCHWATCH_DEV_ORIGINS?.split(",").map((o) => o.trim()).filter(Boolean) ?? [])],
  poweredByHeader: false,
  // The UI has no images for Next.js to scale. Without its image service there is no public address that makes the server
  // compute, and the image library (47 MB) stays out of the container.
  images: { unoptimized: true },
  // "next-server" is the name under which Next.js looks up the files of its own server ("/*" only covers the pages).
  outputFileTracingExcludes: { "next-server": ["**/node_modules/sharp/**", "**/node_modules/@img/**"] },
  async rewrites() {
    return process.env.NODE_ENV === "development"
      ? [{ source: "/api/:path*", destination: `${apiUrl}/api/:path*` }]
      : [];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
          ...(process.env.NODE_ENV === "production" ? [{ key: "Content-Security-Policy", value: CSP }] : []),
        ],
      },
    ];
  },
};

export default config;
