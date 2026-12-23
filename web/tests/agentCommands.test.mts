import assert from "node:assert/strict";
import { test } from "node:test";
import { SET_TOKEN_COMMAND, installCommand, switchCommand, switchDownloadCommand, windowsCommand } from "../src/lib/agentCommands.ts";

test("set-token command never contains a token argument", () => {
  assert.equal(SET_TOKEN_COMMAND, "sudo patchwatch-agent set-token");
  assert.ok(!/--token(\s|=)/.test(SET_TOKEN_COMMAND) && !SET_TOKEN_COMMAND.includes("pw_"));
});

test("install command carries the server url but no token", () => {
  const c = installCommand("https://pw.example.org", "https://x/releases/latest/download");
  assert.ok(c.includes("--server-url https://pw.example.org"));
  assert.ok(!c.includes("pw_") && !/--token(\s|=)/.test(c));
});

test("switching is one short command in both directions", () => {
  assert.equal(switchCommand("write", false), "sudo patchwatch-switch write");
  assert.equal(switchCommand("read", false), "sudo patchwatch-switch read");
  assert.equal(switchCommand("write", true), '& "$env:ProgramFiles\\patchwatch\\switch.cmd" write');
  assert.ok(switchDownloadCommand("https://x", false).endsWith("sudo sh switch.sh write"));
  assert.ok(switchDownloadCommand("https://x", true).endsWith("switch.ps1 write"));
  // Installing the reading agent never brings the other one along.
  assert.ok(!/write/i.test(installCommand("https://pw.example.org", "https://x") + windowsCommand("https://x", { server: "https://y" })));
});

test("windows commands download the script of the latest release and never carry a token", () => {
  const install = windowsCommand("https://x/releases/latest/download", { server: "https://pw.example.org" });
  assert.ok(install.includes("https://x/releases/latest/download/install.ps1"));
  assert.ok(install.endsWith(" -ServerUrl https://pw.example.org"));
  // Server 2016 needs TLS 1.2 to be named before GitHub answers.
  assert.ok(install.startsWith("[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; "));
  const renew = windowsCommand("https://x", { newToken: true });
  assert.ok(renew.endsWith(" -NewToken"));
  const update = windowsCommand("https://x");
  assert.ok(update.endsWith("install.ps1"));
  for (const c of [install, renew, update]) assert.ok(!c.includes("-TokenFile") && !c.includes("pw_"));
});
