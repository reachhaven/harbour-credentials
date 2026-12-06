/**
 * Signed artifacts for passkey evidence tests: soft passkeys, trust anchor
 * issuer JWTs and key log entries (docs/specs/passkey-evidence.md §4).
 */

import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { CompactSign, importJWK } from "jose";

import {
  buildWebAuthnEvidence,
  keyLogEntryHash,
  payloadDigest,
  type HavenWebAuthnEvidence,
} from "../../../src/typescript/harbour/evidence.js";
import { b64urlEncode } from "../../../src/typescript/harbour/merkle.js";

const b64 = (bytes: Uint8Array | Buffer) => b64urlEncode(new Uint8Array(bytes));
const sha256 = (data: Uint8Array | string) => createHash("sha256").update(data).digest();

export type SoftPasskey = ReturnType<typeof softPasskey>;

/** A P-256 passkey that answers WebAuthn assertions with UP and UV set. */
export function softPasskey() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" }) as Record<string, string>;
  const credentialId = b64(randomBytes(16));
  return {
    credentialId,
    jwk: { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
    assert(challenge: string, rpId: string, origin: string) {
      const clientData = Buffer.from(JSON.stringify({ type: "webauthn.get", challenge, origin }));
      const authData = Buffer.concat([sha256(rpId), Buffer.from([0x05, 0, 0, 0, 1])]);
      const signature = sign("sha256", Buffer.concat([authData, sha256(clientData)]), {
        key: privateKey,
        dsaEncoding: "der",
      });
      return {
        credentialId,
        authenticatorData: b64(authData),
        clientDataJSON: b64(clientData),
        signature: b64(signature),
      };
    },
  };
}

export const TRUST_ANCHOR_KEY = JSON.parse(
  readFileSync(resolve(__dirname, "../../fixtures/keys/trust-anchor.p256.json"), "utf-8"),
);

/** `payload` signed by the trust anchor fixture key as an issuer JWT with a trailing `~`. */
export async function signTrustAnchorJwt(payload: Record<string, unknown>, kid: string): Promise<string> {
  const { _comment, ...jwk } = TRUST_ANCHOR_KEY;
  const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: "ES256", typ: "dc+sd-jwt", kid })
    .sign(await importJWK(jwk, "ES256"));
  return `${jws}~`;
}

/** Evidence by `approver`'s passkey over `payload` (§4.1), as a trust anchor admin of `ta`. */
export function trustAnchorEvidence(
  payload: Record<string, unknown>,
  approver: { sub: string; passkey: SoftPasskey },
  ta: string,
  rp: { rpId: string; origin: string },
): HavenWebAuthnEvidence {
  return buildWebAuthnEvidence(approver.passkey.assert(payloadDigest(payload), rp.rpId, rp.origin), {
    approver: { sub: approver.sub, memberOf: ta, role: "admin" },
  });
}

/**
 * A trust anchor member credential for `sub` listing `passkeys`, approved by
 * `approver` (the subject itself for a bootstrap), as the issuer JWT with a
 * trailing `~`.
 */
export async function trustAnchorMemberCredential(options: {
  ta: string;
  kid: string;
  sub: string;
  role: "admin" | "member";
  iat: number;
  exp: number;
  passkeys: SoftPasskey[];
  approver: { sub: string; passkey: SoftPasskey };
  rp: { rpId: string; origin: string };
  jti?: string;
}): Promise<string> {
  const payload = {
    iss: options.ta,
    sub: options.sub,
    iat: options.iat,
    exp: options.exp,
    jti: options.jti ?? `urn:uuid:${crypto.randomUUID()}`,
    vct: "haven:MemberCredential",
    memberOf: options.ta,
    role: options.role,
    authenticators: options.passkeys.map((p) => ({ credentialId: p.credentialId, jwk: p.jwk })),
  };
  const evidence = trustAnchorEvidence(payload, options.approver, options.ta, options.rp);
  return signTrustAnchorJwt({ ...payload, evidence: [evidence] }, options.kid);
}

/** `entries` chained afresh (§4.5 chain check 1): `seq`, `prev` and `hash` recomputed. */
export function chainKeyLog(entries: { at: number; material: Record<string, unknown> }[]) {
  const log: Record<string, unknown>[] = [];
  for (const { at, material } of entries) {
    const entry: Record<string, unknown> = {
      seq: log.length + 1,
      kind: material.kind,
      at,
      prev: log.length ? log[log.length - 1].hash : null,
      material,
    };
    log.push({ ...entry, hash: keyLogEntryHash(entry) });
  }
  return log;
}

/** `log` with a `credential` entry for `jwt` appended at `at`. */
export function appendCredential(log: Record<string, unknown>[], jwt: string, at: number) {
  return chainKeyLog([
    ...log.map((e) => ({ at: e.at as number, material: e.material as Record<string, unknown> })),
    { at, material: { kind: "credential", jwt } },
  ]);
}
