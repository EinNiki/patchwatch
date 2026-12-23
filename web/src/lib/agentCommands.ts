/** Befehle, die die Agents-Seite anzeigt. Keiner enthält den Token (er stünde sonst in `ps` und der Shell-History). */
export const SET_TOKEN_COMMAND = "sudo patchwatch-agent set-token";

export function installCommand(origin: string, releaseBase: string): string {
  return `curl -fsSL -o install.sh ${releaseBase}/install.sh && sudo sh install.sh --server-url ${origin}`;
}

/** Adds the write agent, a program of its own, or removes it. The reading agent stays as it is. */
export type SwitchTo = "write" | "read";
export const switchCommand = (to: SwitchTo, windows: boolean): string =>
  windows ? `& "$env:ProgramFiles\\patchwatch\\switch.cmd" ${to}` : `sudo patchwatch-switch ${to}`;

/** For agents that were installed before the short command existed. */
export function switchDownloadCommand(releaseBase: string, windows: boolean): string {
  return windows ? powershell(releaseBase, "switch.ps1", " write") : `curl -fsSL -o switch.sh ${releaseBase}/switch.sh && sudo sh switch.sh write`;
}

/**
 * For an elevated PowerShell: fetches an installer of the latest release and runs it.
 * TLS 1.2 is named explicitly because Windows Server 2016 does not offer it by itself.
 */
function powershell(releaseBase: string, script: string, args = ""): string {
  const file = `$env:TEMP\\${script}`;
  return `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; Invoke-WebRequest -UseBasicParsing ${releaseBase}/${script} -OutFile ${file}; powershell -ExecutionPolicy Bypass -File ${file}${args}`;
}

/** Without options it updates. */
export function windowsCommand(releaseBase: string, opts: { server?: string; newToken?: boolean } = {}): string {
  return powershell(releaseBase, "install.ps1", `${opts.server ? ` -ServerUrl ${opts.server}` : ""}${opts.newToken ? " -NewToken" : ""}`);
}

const RELEASE_BASE = "https://github.com/EinNiki/patchwatch/releases/latest/download";

const origin = () => (typeof window === "undefined" ? "https://patchwatch.example.org" : window.location.origin);

/** The install command for the server this page comes from. */
export const installHere = (): string => installCommand(origin(), RELEASE_BASE);
export const windowsInstallHere = (): string => windowsCommand(RELEASE_BASE, { server: origin() });
export const WINDOWS_TOKEN_COMMAND = windowsCommand(RELEASE_BASE, { newToken: true });
export const WINDOWS_UPDATE_COMMAND = windowsCommand(RELEASE_BASE);
export const switchDownloadHere = (windows: boolean): string => switchDownloadCommand(RELEASE_BASE, windows);
