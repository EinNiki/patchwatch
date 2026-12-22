import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { setActiveLang } from "../src/i18n/dict.ts";
import { JOB_STATUS, PATCH_ACTIONS, actionLabel, agentMode, isOpen, parsePackages, reasonText } from "../src/lib/patch.ts";

test("agent mode: only a host that accepts actions has the write agent", () => {
  assert.equal(agentMode({ patch_actions: ["refresh"] }), "write");
  assert.equal(agentMode({ patch_actions: null }), "read-only");
  assert.equal(agentMode({}), "read-only");
});

test("package names: split at spaces, commas and lines, without duplicates", () => {
  assert.deepEqual(parsePackages(" htop, jq\nhtop  libstdc++6 "), { packages: ["htop", "jq", "libstdc++6"], invalid: [] });
  assert.deepEqual(parsePackages("  "), { packages: [], invalid: [] });
});

test("package names: options, versions and capitals are not names", () => {
  assert.deepEqual(parsePackages("jq -y curl=8 Htop a vim-").invalid, ["-y", "curl=8", "Htop", "a", "vim-"]);
});

test("open jobs are the ones that may still change something", () => {
  assert.deepEqual((["queued", "running", "done", "failed", "lost", "canceled"] as const).filter((s) => isOpen({ status: s })), ["queued", "running"]);
  // Nobody knows how a lost job ended: it must never look like a success.
  assert.notEqual(JOB_STATUS.lost.tone, "ok");
});

test("actions and reasons have a text of their own; an unknown reason is shown as it is", () => {
  setActiveLang("de");
  for (const a of PATCH_ACTIONS) assert.notEqual(actionLabel(a), a);
  assert.equal(actionLabel("reboot"), "reboot");
  assert.equal(reasonText("something_new"), "something_new");
  assert.equal(reasonText(null), null);
});

/** The keys as the write agent and the server send them; read from their sources so that a new one cannot go untranslated. */
test("every reason of agent and server is known to the UI", { skip: !existsSync("../agent-write/src") }, () => {
  // The agent sends the variants of its enum in snake_case, the server writes its own reasons as text.
  const body = readFileSync("../agent-write/src/apt.rs", "utf8").match(/pub enum Reason \{([^}]*)\}/)![1]!;
  const agent = [...body.matchAll(/^\s*([A-Z]\w+),/gm)].map((m) => m[1]!.replace(/(?!^)[A-Z]/g, "_$&").toLowerCase());
  assert.ok(agent.length >= 5, "enum Reason not found");
  const server = readFileSync("../server/src/routes/patch.rs", "utf8");
  const own = ["expired", "no_result", "write_mode_off"];
  for (const k of own) assert.ok(server.includes(k), `${k} is sent by nobody`);
  for (const k of [...agent, ...own]) assert.notEqual(reasonText(k), k, k);
});
