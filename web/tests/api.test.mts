import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { setActiveLang } from "../src/i18n/dict.ts";
import { translateServer } from "../src/i18n/serverMessages.ts";
import { SERVER_TEXTS } from "../src/i18n/serverTexts.ts";
import { ApiError, api } from "../src/lib/api.ts";

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
  setActiveLang("de");
});

/** Error the client throws when the server answers with this status and text. */
async function failure(status: number, error: string): Promise<ApiError> {
  globalThis.fetch = async () => Response.json({ error }, { status });
  try {
    await api.post("/x", {}, { silent: true });
  } catch (e) {
    assert.ok(e instanceof ApiError);
    return e;
  }
  throw new Error("no error thrown");
}

test("forms show the reason of the server in the language of the UI", async () => {
  assert.equal((await failure(403, "Passwort ist falsch")).message, "Passwort ist falsch");
  setActiveLang("en");
  assert.equal((await failure(403, "Passwort ist falsch")).message, SERVER_TEXTS["Passwort ist falsch"]);
  assert.equal((await failure(400, "Unbekannter Text")).message, "Unbekannter Text");
});

test("translating a translated text again changes nothing", () => {
  setActiveLang("en");
  const changed = Object.values(SERVER_TEXTS).filter((en) => translateServer(en) !== en);
  assert.deepEqual(changed, []);
});
