/**
 * A record of the passkey evidence models is keyed on a fingerprint of the model text (`fingerprint` in
 * `src/typescript/harbour/models/spec.mts`), and the walks of `logV200` on the text of `alone`. Git on Windows may
 * check the model files out with CRLF line endings; neither key may change with them.
 */

import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

import { describe, expect, it } from "vitest";

import { alone, fingerprint, here } from "../../../src/typescript/harbour/models/spec.mts";

describe("the model text a record is keyed on", () => {
  it("is the same for a copy of the model file with CRLF line endings", async () => {
    const dir = await mkdtemp(join(tmpdir(), "model-spec-"));
    try {
      const lf = await readFile(here("keylog.qnt"), "utf8");
      expect(lf).not.toContain("\r");
      const copy = join(dir, "keylog.qnt");
      await writeFile(copy, lf.replace(/\n/g, "\r\n"));
      const crlf = pathToFileURL(copy).href;
      expect(alone(crlf, "logV200")).toBe(alone("keylog.qnt", "logV200"));
      expect(fingerprint(crlf, "logV200", ["acceptedLogIsHonest"])).toBe(fingerprint("keylog.qnt", "logV200", ["acceptedLogIsHonest"]));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
