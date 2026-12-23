import assert from "node:assert/strict";
import { test } from "node:test";
import { SET_TOKEN_COMMAND, installCommand, modeCommand, windowsCommand } from "../src/lib/agentCommands.ts";

test("set-token command never contains a token argument", () => {
  assert.equal(SET_TOKEN_COMMAND, "sudo patchwatch-agent set-token");
  assert.ok(!/--token(\s|=)/.test(SET_TOKEN_COMMAND) && !SET_TOKEN_COMMAND.includes("pw_"));
});

test("install command carries the server url but no token", () => {
  const c = installCommand("https://pw.example.org", "https://x/releases/latest/download");
  assert.ok(c.includes("--server-url https://pw.example.org"));
  assert.ok(!c.includes("pw_") && !/--token(\s|=)/.test(c));
});

test("install command names the write agent; without it the installer takes read-only", () => {
  const base = ["https://pw.example.org", "https://x/releases/latest/download"] as const;
  assert.ok(installCommand(...base, "write").endsWith(" --mode write"));
  assert.ok(!installCommand(...base, "read-only").includes("--mode"));
  assert.equal(installCommand(...base), installCommand(...base, "read-only"));
});

test("switching an installed agent works in both directions", () => {
  assert.equal(modeCommand("write"), "sudo patchwatch-agent-update --mode write");
  assert.equal(modeCommand("read-only"), "sudo patchwatch-agent-update --mode read-only");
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
  const write = windowsCommand("https://x", { server: "https://pw.example.org", mode: "write" });
  assert.ok(write.endsWith(" -ServerUrl https://pw.example.org -Mode write"));
  assert.ok(windowsCommand("https://x", { mode: "read-only" }).endsWith("install.ps1 -Mode read-only"));
  for (const c of [install, renew, update, write]) assert.ok(!c.includes("-TokenFile") && !c.includes("pw_"));
});
