import assert from "node:assert/strict";
import { test } from "node:test";
import { findingsOf, shownStatus } from "../src/lib/hostFindings.ts";
import { HOST_STATUS } from "../src/lib/status.ts";

const f = { host_id: 1, system: 39, components: 65 };

test("a host with known CVEs is never shown as up to date", () => {
  assert.notEqual(shownStatus("ok", f).tone, "ok");
  assert.equal(shownStatus("ok", null), HOST_STATUS.ok);
});

test("what is more urgent stays", () => {
  for (const s of ["cve_vulnerable", "security_updates", "stale", "reboot_required", "pending"] as const) assert.equal(shownStatus(s, f), HOST_STATUS[s]);
});

test("findings belong to their host", () => {
  assert.equal(findingsOf([f], 1), f);
  assert.equal(findingsOf([f], 2), null);
  assert.equal(findingsOf(undefined, 1), null);
});
