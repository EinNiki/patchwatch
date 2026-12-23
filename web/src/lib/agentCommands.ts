import type { AgentMode } from "./patch";

/** Befehle, die die Agents-Seite anzeigt. Keiner enthält den Token (er stünde sonst in `ps` und der Shell-History). */
export const SET_TOKEN_COMMAND = "sudo patchwatch-agent set-token";

/** Without `--mode` the installer sets up the read-only agent; that also keeps the command valid for older installers. */
export function installCommand(origin: string, releaseBase: string, mode: AgentMode = "read-only"): string {
  return `curl -fsSL -o install.sh ${releaseBase}/install.sh && sudo sh install.sh --server-url ${origin}${mode === "write" ? " --mode write" : ""}`;
}

/** Switches an installed agent; token, history and settings stay. */
export const modeCommand = (mode: AgentMode): string => `sudo patchwatch-agent-update --mode ${mode}`;

/**
 * For an elevated PowerShell: fetches the installer of the latest release and runs it. Without options it updates.
 * TLS 1.2 is named explicitly because Windows Server 2016 does not offer it by itself.
 */
export function windowsCommand(releaseBase: string, opts: { server?: string; newToken?: boolean; mode?: AgentMode } = {}): string {
  const file = "$env:TEMP\\install.ps1";
  return (
    `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; Invoke-WebRequest -UseBasicParsing ${releaseBase}/install.ps1 -OutFile ${file}; ` +
    `powershell -ExecutionPolicy Bypass -File ${file}${opts.server ? ` -ServerUrl ${opts.server}` : ""}${opts.newToken ? " -NewToken" : ""}${opts.mode ? ` -Mode ${opts.mode}` : ""}`
  );
}

const RELEASE_BASE = "https://github.com/EinNiki/patchwatch/releases/latest/download";

const origin = () => (typeof window === "undefined" ? "https://patchwatch.example.org" : window.location.origin);

/** The install command for the server this page comes from. */
export const installHere = (mode: AgentMode): string => installCommand(origin(), RELEASE_BASE, mode);

export const windowsInstallHere = (mode: AgentMode): string => windowsCommand(RELEASE_BASE, { server: origin(), mode: mode === "write" ? mode : undefined });
export const windowsModeCommand = (mode: AgentMode): string => windowsCommand(RELEASE_BASE, { mode });
export const WINDOWS_TOKEN_COMMAND = windowsCommand(RELEASE_BASE, { newToken: true });
export const WINDOWS_UPDATE_COMMAND = windowsCommand(RELEASE_BASE);
