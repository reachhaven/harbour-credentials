/**
 * Replays walks of the key log model (`src/typescript/harbour/models/keylog.qnt`,
 * module `logV200`) against `replayTrustAnchorKeyLog` and `keysAt`
 * (docs/specs/passkey-evidence.md §4.5): after every step, whether the served
 * log replays and which admin passkeys it lists as active must equal the model.
 */

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { coverage, replay, storedWalks, type Driver } from "@reachhaven/mves-check";
import { describe, expect, it } from "vitest";

import {
  KeyLogError,
  replayTrustAnchorKeyLog,
  staticResolver,
} from "../../../src/typescript/harbour/evidence.js";
import {
  chainKeyLog,
  softPasskey,
  trustAnchorEvidence,
  trustAnchorMemberCredential,
  type SoftPasskey,
} from "./evidence-builders.js";
import { alone } from "../../../src/typescript/harbour/models/spec.mts";
import vectors from "../../fixtures/evidence/evidence-vectors.json";

const MODELS = resolve(__dirname, "../../../src/typescript/harbour/models");
const WALKS = resolve(MODELS, "logV200.walks.json.gz");

const TA = vectors.trustAnchorDid;
const DOCS = vectors.didDocuments as Record<string, Record<string, any>>;
const KID = DOCS[TA].assertionMethod[0] as string;
const { rpId, origins } = DOCS[TA].service[0].serviceEndpoint;
const RP = { rpId, origin: origins[0] as string };
const BASE = 1_800_000_000;
const STEP = 1000;
const VALIDITY = 1;
const T = (t: number) => BASE + t * STEP;

type Key = { who: string; gen: number };
type Entry = { at: number; material: Record<string, unknown> };

function driver(): Driver {
  const passkeys = new Map<string, SoftPasskey>();
  const owners = new Map<string, Key>();
  const passkey = (k: Key) => {
    const name = `${k.who}.${k.gen}`;
    if (!passkeys.has(name)) {
      const p = softPasskey();
      passkeys.set(name, p);
      owners.set(p.credentialId, k);
    }
    return passkeys.get(name)!;
  };
  const subOf = (who: string) =>
    `urn:uuid:00000000-0000-4000-8000-${Buffer.from(who.padEnd(6, "_")).toString("hex").slice(0, 12)}`;
  const gen = new Map<string, number>([["A1", 0], ["A2", 0]]);
  const cur = (who: string): Key => ({ who, gen: gen.get(who) ?? 0 });
  const seatJti = new Map<string, string>();
  let log: Entry[] = [];
  let now = 0;

  async function credential(sub: string, role: "admin" | "member", key: Key, approver: Key, iat: number) {
    const jti = `urn:uuid:${crypto.randomUUID()}`;
    const jwt = await trustAnchorMemberCredential({
      ta: TA, kid: KID, sub: subOf(sub), role, iat: T(iat), exp: T(iat + VALIDITY), passkeys: [passkey(key)],
      approver: { sub: subOf(approver.who), passkey: passkey(approver) }, rp: RP, jti,
    });
    return { jti, material: { kind: "credential", jwt } };
  }
  async function seat(sub: string, key: Key, approver: Key, iat = now, at = now) {
    const { jti, material } = await credential(sub, "admin", key, approver, iat);
    log.push({ at: T(at), material });
    return jti;
  }
  async function honestSeat(sub: string, key: Key, approver: Key) {
    seatJti.set(sub, await seat(sub, key, approver));
  }
  const pkRevoked = (k: Key, at = now): Entry => ({
    at: T(at),
    material: { kind: "passkey_revoked", sub: subOf(k.who), credentialId: passkey(k).credentialId },
  });

  return {
    actions: {
      genesis: () => honestSeat("A1", { who: "A1", gen: 0 }, { who: "A1", gen: 0 }),
      seat: ({ a, p }: { a: string; p: string }) => honestSeat(p, cur(p), cur(a)),
      rotate: async ({ p }: { p: string }) => {
        const old = cur(p);
        gen.set(p, 1);
        await honestSeat(p, cur(p), old);
      },
      demote: async ({ a, p }: { a: string; p: string }) => {
        const { material } = await credential(p, "member", cur(p), cur(a), now);
        log.push({ at: T(now), material });
      },
      revoke: ({ a, p }: { a: string; p: string }) => {
        const instruction = {
          "@context": "https://schema.reachhaven.com/instructions/v1",
          type: "haven:RevokeCredential",
          tenant: "model",
          credential: seatJti.get(p)!,
          entry: `0x${"0".repeat(64)}`,
          actor: subOf(a),
          issuedAt: T(now),
          nonce: crypto.randomUUID(),
        };
        const evidence = trustAnchorEvidence(instruction, { sub: subOf(a), passkey: passkey(cur(a)) }, TA, RP);
        log.push({ at: T(now), material: { kind: "revocation", instruction, evidence } });
      },
      removeOwnPasskey: ({ p }: { p: string }) => void log.push(pkRevoked(cur(p))),
      rebootstrap: ({ p }: { p: string }) => honestSeat(p, cur(p), cur(p)),
      tick: () => void (now += 1),
      verify: () => undefined,
      operatorSelfSeats: async ({ iat, at }: { iat: number; at: number }) => {
        await seat("X", { who: "X", gen: 0 }, { who: "X", gen: 0 }, iat, at);
      },
      operatorRemovesPasskey: ({ k }: { k: Key }) => void log.push(pkRevoked(k)),
      operatorDrops: ({ i }: { i: number }) => void log.splice(i, 1),
      operatorForks: async () => {
        log = [];
        await seat("X", { who: "X", gen: 0 }, { who: "X", gen: 0 }, 0, 0);
      },
      formerAdminColludes: async ({ p, iat, at }: { p: string; iat: number; at: number }) => {
        await seat("X", { who: "X", gen: 0 }, cur(p), iat, at);
      },
    },
    async observe() {
      try {
        const keys = await replayTrustAnchorKeyLog(chainKeyLog(log), { trustAnchorDid: TA, resolveDid: staticResolver(DOCS) });
        if (log.length === 0) return { shown: { accepts: false, keys: new Set() } };
        return { shown: { accepts: true, keys: new Set([...keys.keysAt(T(now)).keys()].map((id) => owners.get(id))) } };
      } catch (err) {
        if (!(err instanceof KeyLogError)) throw err;
        return { shown: { accepts: false, keys: new Set() } };
      }
    },
  };
}

describe("the key log model (logV200) against replayTrustAnchorKeyLog", () => {
  it("agrees with the code after every step of the stored walks", { timeout: 1_200_000 }, async () => {
    // The walks are keyed on the model text they come from. The key log model file holds some forty modules, so the
    // walks get the shared module and `logV200` alone: a change to another module leaves them valid.
    const dir = await mkdtemp(join(tmpdir(), "keylog-model-"));
    const spec = join(dir, "keylog.qnt");
    await writeFile(spec, alone("keylog.qnt", "logV200"));
    const walks = await storedWalks(spec, WALKS, {
      main: "logV200",
      traces: 2000,
      maxSteps: 14,
      seeds: [1, 2],
      backend: "rust",
      check: !process.env.MVES_UPDATE,
    }).finally(() => rm(dir, { recursive: true, force: true }));
    const covered = coverage(walks);
    expect(covered.states).toBeGreaterThan(0);
    const result = await replay(walks, driver, { expected: ({ shown }) => ({ shown }) });
    expect(result.traces).toBe(walks.length);
    console.log(`replayed ${result.traces} walks, ${result.steps} steps, ${covered.states} states, ${covered.transitions} transitions`);
  });
});
