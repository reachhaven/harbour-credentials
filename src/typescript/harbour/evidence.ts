/**
 * Passkey evidence: verify who approved a credential, up to the trust anchor.
 *
 * Mirrors the Python `harbour.evidence` module and implements
 * `docs/specs/passkey-evidence.md`. Every member and organisation credential
 * carries one `HavenWebAuthnEvidence` object: a WebAuthn assertion by the
 * approver's passkey over the payload digest, or, for a batch approved with a
 * single tap, over the Merkle root of the batch (`merklePath`, see `merkle.ts`).
 *
 * A trust anchor admin approves with a passkey taken from the trust anchor
 * key log (§4.5) as of the payload's `iat`, never from the trust anchor DID
 * document: the log is replayed once per verification and a broken log fails
 * it (`key-log-invalid`, `key-log-unavailable`). The log is self-certifying:
 * every entry that seats or unseats an admin carries an approval by a passkey
 * the entries before it seated.
 *
 * Both runtimes run the same checks in the same order and report the same
 * failure reasons. DID and key log resolution are injected.
 */

import { createHash, timingSafeEqual } from "node:crypto";
import canonicalize from "canonicalize";
import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import {
  b64urlDecode,
  b64urlEncode,
  DEFAULT_MAX_PATH_LENGTH,
  foldPath,
  MerklePathError,
  payloadDigestBytes,
  type MerklePathElement,
} from "./merkle.js";

export const CREDENTIAL_JWT_TYP = "dc+sd-jwt";
export const EVIDENCE_TYPE = "HavenWebAuthnEvidence";
export const RELYING_PARTY_SERVICE_TYPE = "HavenWebAuthnRelyingParty";
export const KEY_LOG_SERVICE_TYPE = "HavenTrustAnchorKeyLog";
export const INSTRUCTION_CONTEXT = "https://schema.reachhaven.com/instructions/v1";
export const DEFAULT_MAX_EVIDENCE_DEPTH = 8;
/** Seconds an instruction stays acceptable after its `issuedAt` (spec §4.3). */
export const DEFAULT_INSTRUCTION_MAX_AGE = 600;

/** Credentials held by a person that carry memberOf, role and authenticators. */
export const MEMBER_VCTS: readonly string[] = [
  "haven:MemberCredential",
  "simpulseid:UserCredential",
  "simpulseid:AdministratorCredential",
];
/** Organisation-level credentials: issued by the trust anchor, published. */
export const ORGANISATION_VCTS: readonly string[] = [
  "haven:OrganisationCredential",
  "simpulseid:ParticipantCredential",
  "simpulseid:AscsBaseMembershipCredential",
  "simpulseid:AscsEnvitedMembershipCredential",
];

const INSTRUCTION_TYPES = ["haven:RevokeCredential"];
const CLOCK_SKEW_SECONDS = 60;
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const SUPPORTED_JWS_ALGS = new Set(["ES256", "EdDSA", "Ed25519"]);
const B64URL_NONEMPTY = /^[A-Za-z0-9_-]+$/;
const URN_UUID =
  /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CRSET_ENTRY_ID = /^0x[0-9a-f]{64}$/;
const KEY_LOG_KINDS = ["credential", "revocation", "passkey_revoked"];

// --- types ------------------------------------------------------------------

export type Jwk = Record<string, unknown> & { kty?: unknown; crv?: unknown };
export type DidDocument = Record<string, unknown> & { id?: unknown };
/** Resolves a DID to its document; must reject when it cannot be resolved. */
export type ResolveDid = (did: string) => Promise<DidDocument>;
/** Fetches the key log entries of a trust anchor; must reject when it cannot. */
export type ResolveKeyLog = (trustAnchorDid: string) => Promise<unknown>;

/** One trust anchor key log entry (spec §4.5). */
export interface TrustAnchorKeyLogEntry {
  seq: number;
  kind: "credential" | "revocation" | "passkey_revoked";
  at: number;
  prev: string | null;
  hash: string;
  material:
    | { kind: "credential"; jwt: string }
    | { kind: "revocation"; instruction: Record<string, unknown>; evidence: Record<string, unknown> }
    | { kind: "passkey_revoked"; sub: string; credentialId: string };
}

export interface EvidenceApprover {
  sub: string;
  memberOf: string;
  via: "trust-anchor" | "credential";
}

export type EvidenceChainResult =
  | { ok: true; approvers: EvidenceApprover[] }
  | { ok: false; reason: string; depth: number; detail?: string };

export interface HavenWebAuthnEvidence {
  type: "HavenWebAuthnEvidence";
  version: 1;
  kind: "approval" | "endorsement";
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
  approver: { sub: string; memberOf: string; role: "admin" | "member" };
  approverCredential?: string;
  merklePath?: MerklePathElement[];
}

export interface EvidenceOptions {
  resolveDid: ResolveDid;
  /** The trust anchor key log; see `staticKeyLogs`. */
  resolveKeyLog: ResolveKeyLog;
  trustAnchorDid: string;
  /** Verification time, epoch seconds. Default: the system clock. */
  now?: number;
  /** Approver credentials followed below the credential itself. Default 8. */
  maxDepth?: number;
  memberVcts?: readonly string[];
  organisationVcts?: readonly string[];
  /**
   * DIDs a member credential may name in `memberOf` after its organisation
   * (spec §4.3 step 7); the trust anchor DID never counts as one. Default none.
   */
  programmeDids?: readonly string[];
  /** Bound on every `merklePath` (spec §5.2): at most 2^maxPathLength payloads per assertion. Default 10. */
  maxPathLength?: number;
}

/** Answers whether an instruction nonce was seen before (spec §4.3). */
export type NonceSeen = (nonce: string) => boolean | Promise<boolean>;

export interface InstructionEvidenceOptions extends EvidenceOptions {
  /** Issuer JWT (or SD-JWT) of the credential the instruction names. */
  targetCredential: string;
  /** Seconds `issuedAt` may lie before `now`. Default 600. */
  maxAge?: number;
  /** Called last, once every other check passed; `true` fails with `nonce-replayed`. Without it, replay is not checked. */
  nonceSeen?: NonceSeen;
}

interface Ctx {
  resolveDid: ResolveDid;
  ta: string;
  taDoc: DidDocument;
  keys: TrustAnchorKeys;
  now: number;
  maxDepth: number;
  memberVcts: readonly string[];
  organisationVcts: readonly string[];
  programmeDids: ReadonlySet<string>;
  maxPathLength: number;
}

type Payload = Record<string, unknown>;
type Approver = {
  sub: string;
  memberOf: string;
  role: "admin" | "member";
  via: EvidenceApprover["via"];
};

class Fail extends Error {
  constructor(
    readonly reason: string,
    readonly depth: number,
    readonly detail?: string,
  ) {
    super(reason);
  }
  result(): EvidenceChainResult {
    return {
      ok: false,
      reason: this.reason,
      depth: this.depth,
      ...(this.detail === undefined ? {} : { detail: this.detail }),
    };
  }
}

/** Thrown by `replayTrustAnchorKeyLog`; `reason` is `key-log-invalid`. */
export class KeyLogError extends Error {
  readonly reason = "key-log-invalid";
  constructor(readonly detail: string) {
    super(`key-log-invalid: ${detail}`);
    this.name = "KeyLogError";
  }
}

/** Thrown by `verifyDidSignedJwt`; `reason` is the failure reason. */
export class JwsVerificationError extends Error {
  constructor(
    readonly reason: string,
    readonly detail?: string,
  ) {
    super(detail ? `${reason}: ${detail}` : reason);
    this.name = "JwsVerificationError";
  }
}

// --- digests, identifiers, DID documents ------------------------------------

/** `base64url(SHA-256(UTF-8(JCS(payload without evidence/proof))))`. */
export function payloadDigest(payload: Payload): string {
  return b64urlEncode(payloadDigestBytes(payload));
}

/**
 * The challenge evidence for `payload` must carry: its digest folded up
 * `merklePath`, which has at most `options.maxPathLength` elements (spec §5.2).
 */
export function evidenceChallenge(
  payload: Payload,
  merklePath?: unknown,
  options: { maxPathLength?: number } = {},
): string {
  return b64urlEncode(foldPath(payloadDigestBytes(payload), merklePath, options.maxPathLength));
}

/** `<ta>#passkey-<b64url(SHA-256(rawId))>`: a trust anchor admin passkey. */
export function passkeyVmId(trustAnchorDid: string, credentialId: string): string {
  const digest = createHash("sha256").update(b64urlDecode(credentialId)).digest();
  return `${trustAnchorDid}#passkey-${b64urlEncode(digest)}`;
}

/** Wrap the four raw WebAuthn values as a `HavenWebAuthnEvidence`. */
export function buildWebAuthnEvidence(
  assertion: Pick<
    HavenWebAuthnEvidence,
    "credentialId" | "authenticatorData" | "clientDataJSON" | "signature"
  >,
  options: {
    approver: HavenWebAuthnEvidence["approver"];
    kind?: HavenWebAuthnEvidence["kind"];
    approverCredential?: string;
    merklePath?: MerklePathElement[];
  },
): HavenWebAuthnEvidence {
  return {
    type: "HavenWebAuthnEvidence",
    version: 1,
    kind: options.kind ?? "approval",
    credentialId: assertion.credentialId,
    authenticatorData: assertion.authenticatorData,
    clientDataJSON: assertion.clientDataJSON,
    signature: assertion.signature,
    approver: { ...options.approver },
    ...(options.approverCredential === undefined
      ? {}
      : { approverCredential: options.approverCredential }),
    ...(options.merklePath && options.merklePath.length > 0
      ? { merklePath: options.merklePath }
      : {}),
  };
}

/** A resolver over a fixed set of DID documents (keyed by DID, or a list). */
export function staticResolver(
  documents: Record<string, DidDocument> | DidDocument[],
): ResolveDid {
  const docs = new Map<string, DidDocument>(
    Array.isArray(documents)
      ? documents.map((d) => [d.id as string, d])
      : Object.entries(documents),
  );
  return async (did) => {
    const doc = docs.get(did);
    if (!doc) throw new Error(`unknown DID ${did}`);
    return structuredClone(doc);
  };
}

/** A key log resolver over a fixed `{ trust anchor DID: entries }` map. */
export function staticKeyLogs(logs: Record<string, unknown>): ResolveKeyLog {
  const map = new Map(Object.entries(logs));
  return async (did) => {
    if (!map.has(did)) throw new Error(`no key log for ${did}`);
    return structuredClone(map.get(did));
  };
}

const didOf = (didUrl: string): string => didUrl.split("#")[0];
const absolute = (doc: DidDocument, id: string): string =>
  id.startsWith("#") ? `${String(doc.id)}${id}` : id;

function findVerificationMethod(
  doc: DidDocument,
  id: string,
  relationship: "assertionMethod" | "authentication",
): Record<string, unknown> | undefined {
  const wanted = absolute(doc, id);
  const refs = Array.isArray(doc[relationship]) ? (doc[relationship] as unknown[]) : [];
  const methods = Array.isArray(doc.verificationMethod)
    ? (doc.verificationMethod as Record<string, unknown>[])
    : [];
  const usable = (m: unknown): m is Record<string, unknown> =>
    !!m &&
    typeof m === "object" &&
    typeof (m as Record<string, unknown>).id === "string" &&
    absolute(doc, (m as Record<string, string>).id) === wanted &&
    !!(m as Record<string, unknown>).publicKeyJwk &&
    typeof (m as Record<string, unknown>).publicKeyJwk === "object" &&
    !Array.isArray((m as Record<string, unknown>).publicKeyJwk);
  for (const ref of refs) {
    if (typeof ref === "string") {
      if (absolute(doc, ref) !== wanted) continue;
      const vm = methods.find(usable);
      if (vm) return vm;
    } else if (usable(ref)) {
      return ref;
    }
  }
  return undefined;
}

async function resolveExact(resolveDid: ResolveDid, did: string): Promise<DidDocument> {
  const doc = await resolveDid(did);
  if (!doc || doc.id !== did) {
    throw new Error(`resolved document id does not match ${did}`);
  }
  return doc;
}

function readRelyingParty(taDoc: DidDocument): { rpId: string; origins: string[] } | undefined {
  const services = Array.isArray(taDoc.service) ? (taDoc.service as Record<string, unknown>[]) : [];
  const service = services.find((s) => s && s.type === RELYING_PARTY_SERVICE_TYPE);
  const endpoint = service?.serviceEndpoint as Record<string, unknown> | undefined;
  if (!endpoint || typeof endpoint !== "object" || Array.isArray(endpoint)) return undefined;
  const { rpId, origins } = endpoint;
  if (typeof rpId !== "string" || !rpId) return undefined;
  if (!Array.isArray(origins) || !origins.every((o) => typeof o === "string")) return undefined;
  return { rpId, origins: origins as string[] };
}

// --- keys and signatures ----------------------------------------------------

function jwsAlgFits(alg: string, jwk: Jwk): boolean {
  if (alg === "ES256") return jwk.kty === "EC" && jwk.crv === "P-256";
  if (alg === "EdDSA" || alg === "Ed25519") return jwk.kty === "OKP" && jwk.crv === "Ed25519";
  return false;
}

/** DER → raw `r ‖ s` (32 bytes each). Tolerates redundant leading zeros, rejects trailing bytes. */
export function derToRaw(der: Uint8Array, size = 32): Uint8Array {
  const length = (at: number): [number, number] => {
    const first = der[at];
    if (first === undefined) throw new TypeError("truncated DER");
    if (first < 0x80) return [first, at + 1];
    const n = der[at + 1];
    if (first !== 0x81 || n === undefined || n < 0x80) {
      throw new TypeError("unsupported DER length");
    }
    return [n, at + 2];
  };
  const integer = (at: number): [Uint8Array, number] => {
    if (der[at] !== 0x02) throw new TypeError("expected DER INTEGER");
    const [n, start] = length(at + 1);
    const end = start + n;
    if (n === 0 || end > der.length) throw new TypeError("truncated DER INTEGER");
    let value = der.subarray(start, end);
    while (value.length > 1 && value[0] === 0) value = value.subarray(1);
    if (value.length > size) throw new TypeError("DER INTEGER too large");
    const out = new Uint8Array(size);
    out.set(value, size - value.length);
    return [out, end];
  };
  if (der[0] !== 0x30) throw new TypeError("expected DER SEQUENCE");
  const [n, start] = length(1);
  if (start + n !== der.length) throw new TypeError("DER SEQUENCE length mismatch");
  const [r, afterR] = integer(start);
  const [s, afterS] = integer(afterR);
  if (afterS !== der.length) throw new TypeError("trailing bytes after DER signature");
  const raw = new Uint8Array(2 * size);
  raw.set(r, 0);
  raw.set(s, size);
  return raw;
}

/**
 * Verify a compact JWS (or the issuer JWT of an SD-JWT) against the key its
 * `kid` names under `assertionMethod` in the `iss` DID document. Throws
 * `JwsVerificationError` with the failure reason.
 */
export async function verifyDidSignedJwt(
  token: string,
  options: { resolveDid: ResolveDid; typ?: string },
): Promise<{ header: Record<string, unknown>; payload: Payload }> {
  const typ = options.typ ?? CREDENTIAL_JWT_TYP;
  const jws = typeof token === "string" ? token.split("~")[0] : "";
  const parts = jws.split(".");
  let header: Record<string, unknown>;
  let payload: unknown;
  try {
    if (parts.length !== 3) throw new Error();
    header = decodeProtectedHeader(jws) as Record<string, unknown>;
    payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(b64urlDecode(parts[1])), jcsNumber);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error();
  } catch {
    throw new JwsVerificationError("malformed-credential", "not a compact JWS");
  }
  const claims = payload as Payload;
  if (header.typ !== typ) throw new JwsVerificationError("unexpected-typ", String(header.typ));
  const alg = header.alg;
  if (typeof alg !== "string" || !SUPPORTED_JWS_ALGS.has(alg)) {
    throw new JwsVerificationError("unsupported-alg", String(alg));
  }
  const iss = claims.iss;
  if (typeof iss !== "string" || !iss.startsWith("did:")) {
    throw new JwsVerificationError("malformed-credential");
  }
  const kid =
    typeof header.kid === "string"
      ? header.kid.startsWith("#")
        ? `${iss}${header.kid}`
        : header.kid
      : "";
  if (!kid || didOf(kid) !== iss) {
    throw new JwsVerificationError("issuer-key-not-found", "kid is not a key of iss");
  }
  let doc: DidDocument;
  try {
    doc = await resolveExact(options.resolveDid, iss);
  } catch (e) {
    throw new JwsVerificationError("did-resolution-failed", (e as Error).message);
  }
  const vm = findVerificationMethod(doc, kid, "assertionMethod");
  if (!vm) throw new JwsVerificationError("issuer-key-not-found", kid);
  const jwk = vm.publicKeyJwk as Jwk;
  if (!jwsAlgFits(alg, jwk)) throw new JwsVerificationError("unsupported-alg", alg);
  try {
    const key = await importJWK({ ...jwk } as Parameters<typeof importJWK>[0], alg);
    await compactVerify(jws, key, { algorithms: [alg] });
  } catch (e) {
    throw new JwsVerificationError("bad-issuer-signature", (e as Error).message);
  }
  return { header: { ...header, kid }, payload: claims };
}

// --- WebAuthn assertion checks (spec §4 steps 2, 3, 4, 6) -------------------

function sha256(bytes: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(bytes).digest());
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

function checkClientData(
  e: HavenWebAuthnEvidence,
  challenge: string,
  origins: string[],
  depth: number,
): void {
  let cd: Record<string, unknown>;
  try {
    cd = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(b64urlDecode(e.clientDataJSON)));
  } catch {
    throw new Fail("client-data-invalid", depth, "clientDataJSON is not JSON");
  }
  if (!cd || typeof cd !== "object") throw new Fail("client-data-invalid", depth);
  if (cd.type !== "webauthn.get") {
    throw new Fail("client-data-invalid", depth, `type ${String(cd.type)}`);
  }
  if (
    typeof cd.challenge !== "string" ||
    !sameBytes(Buffer.from(cd.challenge), Buffer.from(challenge))
  ) {
    throw new Fail("digest-mismatch", depth);
  }
  if (cd.crossOrigin === true) throw new Fail("cross-origin", depth);
  if (typeof cd.origin !== "string" || !origins.includes(cd.origin)) {
    throw new Fail("origin-not-allowed", depth, String(cd.origin));
  }
}

function checkAuthenticatorData(e: HavenWebAuthnEvidence, rpId: string, depth: number): void {
  let ad: Uint8Array;
  try {
    ad = b64urlDecode(e.authenticatorData);
  } catch {
    throw new Fail("authenticator-data-invalid", depth);
  }
  if (ad.length < 37) throw new Fail("authenticator-data-invalid", depth, "shorter than 37 bytes");
  if (!sameBytes(ad.subarray(0, 32), sha256(new TextEncoder().encode(rpId)))) {
    throw new Fail("rp-id-hash-mismatch", depth);
  }
  if (!(ad[32] & FLAG_UP)) throw new Fail("user-not-present", depth);
  if (!(ad[32] & FLAG_UV)) throw new Fail("user-not-verified", depth);
}

async function verifyAssertionSignature(
  e: HavenWebAuthnEvidence,
  jwk: Jwk,
  depth: number,
): Promise<void> {
  const subtle = globalThis.crypto.subtle;
  let data: Uint8Array;
  let signature: Uint8Array;
  try {
    const ad = b64urlDecode(e.authenticatorData);
    const cdHash = sha256(b64urlDecode(e.clientDataJSON));
    data = new Uint8Array(ad.length + cdHash.length);
    data.set(ad, 0);
    data.set(cdHash, ad.length);
    signature = b64urlDecode(e.signature);
  } catch {
    throw new Fail("malformed-evidence", depth);
  }
  const alg = jwk.alg;
  try {
    if (jwk.kty === "EC" && jwk.crv === "P-256" && (alg === undefined || alg === "ES256")) {
      let raw: Uint8Array;
      try {
        raw = derToRaw(signature, 32);
      } catch (err) {
        throw new Fail("bad-webauthn-signature", depth, (err as Error).message);
      }
      const key = await subtle.importKey(
        "jwk",
        { kty: "EC", crv: "P-256", x: jwk.x as string, y: jwk.y as string },
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["verify"],
      );
      const ok = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(raw), new Uint8Array(data));
      if (!ok) throw new Fail("bad-webauthn-signature", depth);
      return;
    }
    if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && (alg === undefined || alg === "EdDSA")) {
      const key = await subtle.importKey(
        "jwk",
        { kty: "OKP", crv: "Ed25519", x: jwk.x as string },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      const ok = await subtle.verify({ name: "Ed25519" }, key, new Uint8Array(signature), new Uint8Array(data));
      if (!ok) throw new Fail("bad-webauthn-signature", depth);
      return;
    }
  } catch (err) {
    if (err instanceof Fail) throw err;
    throw new Fail("bad-webauthn-signature", depth, (err as Error).message);
  }
  throw new Fail("unsupported-alg", depth, `${String(jwk.kty)}/${String(jwk.crv)}/${String(jwk.alg)}`);
}

/** `JSON.parse` reviver: refuse a number with no exact JCS form, as the Python
 * `json.loads` hooks do: an integer literal outside the safe range, which
 * `JSON.parse` would round, or a literal that overflows to infinity. */
function jcsNumber(_key: string, value: unknown, context?: { source?: string }): unknown {
  if (typeof value !== "number") return value;
  const source = context?.source;
  if (!Number.isFinite(value)) throw new RangeError(`number ${String(source)} overflows`);
  // An engine without JSON.parse source access cannot tell `1e300` from an
  // integer literal, so it refuses every integer value outside the safe range.
  const integer = source === undefined ? Number.isInteger(value) : /^-?\d+$/.test(source);
  if (integer && !Number.isSafeInteger(value)) {
    throw new RangeError(`integer ${String(source ?? value)} is outside the safe range`);
  }
  return value;
}

// --- the chain (spec §4) ----------------------------------------------------

const isStr = (v: unknown): v is string => typeof v === "string" && v.length > 0;
// A JSON integer: integral and inside the IEEE 754 safe range, so that both
// runtimes accept the same values (JSON.parse cannot tell 1 from 1.0 and loses
// precision beyond 2^53; JCS serialises both forms identically).
const isInt = (v: unknown): v is number => Number.isSafeInteger(v);
const isObject = (v: unknown): v is Record<string, unknown> =>
  !!v && typeof v === "object" && !Array.isArray(v);

function parseEvidence(e: unknown, depth: number): HavenWebAuthnEvidence {
  const o = e as Record<string, unknown>;
  const approver = o?.approver as Record<string, unknown> | undefined;
  const ok =
    !!o &&
    typeof o === "object" &&
    !Array.isArray(o) &&
    o.type === EVIDENCE_TYPE &&
    o.version === 1 &&
    (o.kind === "approval" || o.kind === "endorsement") &&
    ["credentialId", "authenticatorData", "clientDataJSON", "signature"].every(
      (k) => typeof o[k] === "string" && B64URL_NONEMPTY.test(o[k] as string),
    ) &&
    !!approver &&
    typeof approver === "object" &&
    isStr(approver.sub) &&
    isStr(approver.memberOf) &&
    (approver.role === "admin" || approver.role === "member") &&
    (!("approverCredential" in o) || isStr(o.approverCredential));
  if (!ok) throw new Fail("malformed-evidence", depth);
  return o as unknown as HavenWebAuthnEvidence;
}

function parseInstruction(instruction: unknown): Payload & { actor: string; issuedAt: number } {
  const i = instruction as Record<string, unknown>;
  const ok =
    !!i &&
    typeof i === "object" &&
    !Array.isArray(i) &&
    i["@context"] === INSTRUCTION_CONTEXT &&
    INSTRUCTION_TYPES.includes(i.type as string) &&
    isStr(i.tenant) &&
    typeof i.credential === "string" &&
    URN_UUID.test(i.credential) &&
    typeof i.entry === "string" &&
    CRSET_ENTRY_ID.test(i.entry) &&
    isStr(i.actor) &&
    isInt(i.issuedAt) &&
    isStr(i.nonce);
  if (!ok) throw new Fail("malformed-instruction", 0);
  return i as Payload & { actor: string; issuedAt: number };
}

function memberFields(p: Payload): { org: string; role: "admin" | "member" } | undefined {
  const memberOf = p.memberOf;
  const valid =
    isStr(memberOf) ||
    (Array.isArray(memberOf) && memberOf.length > 0 && memberOf.every((m) => isStr(m)));
  if (!valid || (p.role !== "admin" && p.role !== "member")) return undefined;
  return { org: typeof memberOf === "string" ? memberOf : (memberOf as string[])[0], role: p.role };
}

/** The first `memberOf` entry after the first that is neither `org` nor a programme DID (spec §4.3 step 7); the trust anchor DID is never one. */
function unvouchedMemberOf(p: Payload, org: string, ta: string, programmeDids: ReadonlySet<string>): string | undefined {
  const memberOf = p.memberOf;
  for (const entry of typeof memberOf === "string" ? [] : (memberOf as string[]).slice(1)) {
    if (entry !== org && (entry === ta || !programmeDids.has(entry))) return entry;
  }
  return undefined;
}

/** Options that bound verification are non-negative integers; throws `RangeError` otherwise. */
function checkBound(name: string, value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new RangeError(`${name} must be a non-negative integer, not ${String(value)}`);
  }
  return value as number;
}

// --- the trust anchor key log (spec §4.5) -----------------------------------

type KeyLogOp =
  | {
      at: number;
      kind: "credential";
      sub: string;
      role: "admin" | "member";
      jti: string;
      iat: number;
      exp: number;
      authenticators: Map<string, Jwk>;
    }
  | { at: number; kind: "revocation"; credential: string }
  | { at: number; kind: "passkey_revoked"; sub: string; credentialId: string };

/**
 * A replayed trust anchor key log. `bootstrapDigests` holds the `payloadDigest`
 * of each credential the replay accepted under the bootstrap rule (no admin key
 * was active when it was appended); `keysAt` gives the admin passkeys active at
 * an instant.
 */
export class TrustAnchorKeys {
  constructor(
    private readonly ops: readonly KeyLogOp[],
    readonly bootstrapDigests: ReadonlySet<string> = new Set(),
  ) {}

  /**
   * `credentialId -> { sub, jwk }` for every admin passkey active at `t`:
   * entries with `at <= t` applied in order, then admins whose credential does
   * not cover `t` (`iat <= t <= exp`) dropped.
   */
  keysAt(t: number): Map<string, { sub: string; jwk: Jwk }> {
    const admins = new Map<
      string,
      { jti: string; iat: number; exp: number; authenticators: Map<string, Jwk> }
    >();
    for (const op of this.ops) {
      if (op.at > t) break;
      if (op.kind === "credential") {
        admins.delete(op.sub);
        if (op.role === "admin") {
          admins.set(op.sub, {
            jti: op.jti,
            iat: op.iat,
            exp: op.exp,
            authenticators: new Map(op.authenticators),
          });
        }
      } else if (op.kind === "revocation") {
        for (const [sub, record] of [...admins]) {
          if (record.jti === op.credential) admins.delete(sub);
        }
      } else {
        admins.get(op.sub)?.authenticators.delete(op.credentialId);
      }
    }
    const keys = new Map<string, { sub: string; jwk: Jwk }>();
    for (const [sub, record] of admins) {
      if (!(record.iat <= t && t <= record.exp)) continue;
      for (const [credentialId, jwk] of record.authenticators) {
        // The admin whose credential entry came later wins.
        keys.delete(credentialId);
        keys.set(credentialId, { sub, jwk });
      }
    }
    return keys;
  }
}

/** `b64url(SHA-256(JCS({ seq, kind, at, prev, material })))`. */
export function keyLogEntryHash(entry: Record<string, unknown>): string {
  const pick = (k: string) => (entry[k] === undefined ? null : entry[k]);
  return payloadDigest({
    seq: pick("seq"),
    kind: pick("kind"),
    at: pick("at"),
    prev: pick("prev"),
    material: pick("material"),
  });
}

async function keyLogCredential(
  material: Record<string, unknown>,
  ta: string,
  resolveDid: ResolveDid,
  memberVcts: readonly string[],
  programmeDids: ReadonlySet<string>,
): Promise<{ op: Extract<KeyLogOp, { kind: "credential" }>; payload: Payload } | string> {
  const jwt = material.jwt;
  if (typeof jwt !== "string" || !jwt.endsWith("~") || jwt.split("~").length !== 2) {
    return "credential jwt is not an issuer JWT with a trailing ~";
  }
  let p: Payload;
  try {
    ({ payload: p } = await verifyDidSignedJwt(jwt, { resolveDid }));
  } catch (err) {
    if (err instanceof JwsVerificationError) return `credential ${err.reason}`;
    throw err;
  }
  const fields = memberFields(p);
  if (
    p.iss !== ta ||
    !memberVcts.includes(p.vct as string) ||
    !fields ||
    fields.org !== ta ||
    !isStr(p.sub) ||
    !isStr(p.jti) ||
    !isInt(p.iat) ||
    !isInt(p.exp) ||
    !Array.isArray(p.authenticators)
  ) {
    return "credential is not a trust anchor member credential";
  }
  const unvouched = unvouchedMemberOf(p, ta, ta, programmeDids);
  if (unvouched !== undefined) return `credential memberOf names ${unvouched}`;
  const authenticators = new Map<string, Jwk>();
  for (const a of p.authenticators as unknown[]) {
    if (!isObject(a) || !isStr(a.credentialId) || !isObject(a.jwk)) {
      return "credential has a malformed authenticator";
    }
    authenticators.set(a.credentialId, a.jwk as Jwk);
  }
  return {
    op: { at: 0, kind: "credential", sub: p.sub, role: fields.role, jti: p.jti, iat: p.iat, exp: p.exp, authenticators },
    payload: p,
  };
}

/**
 * Steps 2–6 for the evidence of a key log entry, against the admins the
 * entries before it seated. Returns the approver's sub and whether the
 * bootstrap rule applied; throws `Fail` with the §4.4 reason of the first
 * failing check. `subject` is the logged credential payload for a `credential`
 * entry and `undefined` for a `revocation`: only a credential may bootstrap
 * itself, and only while no admin key is active at its `iat` nor at the
 * entry's `at`.
 */
async function verifyLoggedAssertion(
  e: HavenWebAuthnEvidence,
  payload: Payload,
  anchorTime: number,
  options: {
    keys: TrustAnchorKeys;
    rp: { rpId: string; origins: string[] };
    ta: string;
    memberVcts: readonly string[];
    subject?: Payload;
    entryAt: number;
    maxPathLength: number;
  },
): Promise<{ sub: string; bootstrapped: boolean }> {
  const { keys, rp, ta, memberVcts, subject, entryAt, maxPathLength } = options;
  if (e.kind !== "approval" || e.approverCredential) {
    throw new Fail("malformed-evidence", 0, "a key log entry takes a trust anchor approval without approverCredential");
  }
  const challenge = challengeFor(payload, e, 0, maxPathLength);
  checkClientData(e, challenge, rp.origins, 0);
  checkAuthenticatorData(e, rp.rpId, 0);
  const active = keys.keysAt(anchorTime);
  const found = active.get(e.credentialId);
  let sub: string;
  let key: Jwk | undefined;
  let bootstrapped = false;
  if (found) {
    ({ sub, jwk: key } = found);
  } else {
    if (subject && active.size === 0 && keys.keysAt(entryAt).size === 0) {
      key = ownPasskey(e, subject, ta, memberVcts);
    }
    if (!key) throw new Fail("approver-key-not-found", 0, "not a trust anchor admin passkey at iat");
    sub = subject!.sub as string;
    bootstrapped = true;
  }
  if (e.approver.memberOf !== ta || e.approver.role !== "admin") {
    throw new Fail("approver-mismatch", 0, "key is a trust anchor passkey");
  }
  if (e.approver.sub !== sub) throw new Fail("approver-sub-mismatch", 0, "the key log seats another sub");
  await verifyAssertionSignature(e, key, 0);
  return { sub, bootstrapped };
}

/**
 * Check the chain of a trust anchor key log and replay it (spec §4.5).
 *
 * Every entry must hash and link correctly, and every entry that changes the
 * admin set must be approved by a passkey that the entries before it seated: a
 * `credential` entry carries the trust anchor admin approval of the logged
 * credential, or, while no admin key is active, the subject's own approval
 * (the bootstrap); a `revocation` entry carries an instruction approved by an
 * active trust anchor admin. The log is therefore self-certifying back to its
 * genesis: the trust anchor signing key alone cannot seat an admin. A `jti`
 * may be logged once and a `credentialId` belongs to one admin.
 *
 * `trustAnchorDocument` is the resolved trust anchor DID document; it is
 * resolved through `resolveDid` when absent and is the only document the
 * replay consults. A logged credential's `memberOf` entries are the trust
 * anchor DID or one of `programmeDids`. Throws `KeyLogError` on the first
 * violation.
 */
export async function replayTrustAnchorKeyLog(
  entries: unknown,
  options: {
    trustAnchorDid: string;
    resolveDid: ResolveDid;
    memberVcts?: readonly string[];
    trustAnchorDocument?: DidDocument;
    programmeDids?: readonly string[];
    maxPathLength?: number;
  },
): Promise<TrustAnchorKeys> {
  const maxPathLength =
    options.maxPathLength === undefined ? DEFAULT_MAX_PATH_LENGTH : checkBound("maxPathLength", options.maxPathLength);
  const memberVcts = options.memberVcts ?? MEMBER_VCTS;
  const programmeDids = new Set(options.programmeDids ?? []);
  const ta = options.trustAnchorDid;
  const taDoc = options.trustAnchorDocument ?? (await resolveExact(options.resolveDid, ta));
  const rp = readRelyingParty(taDoc);
  if (!rp) throw new KeyLogError("trust anchor document has no relying party service");
  // Every logged credential is issued by the trust anchor: one document.
  // Every logged credential is issued by the trust anchor: one document. Any
  // other DID comes from the untrusted log and is never resolved.
  const resolve: ResolveDid = async (did) => {
    if (did !== ta) throw new Error(`${did} is not the trust anchor`);
    return structuredClone(taDoc);
  };

  if (!Array.isArray(entries)) throw new KeyLogError("the key log is not an array");
  const ops: KeyLogOp[] = [];
  const jtis = new Set<string>();
  const bootstrapDigests = new Set<string>();
  const owner = new Map<string, string>(); // credentialId -> sub, over all credential entries
  let prevHash: string | null = null;
  let prevAt: number | undefined;
  for (const [i, entry] of entries.entries()) {
    const invalid = (detail: string) => new KeyLogError(`entry ${i + 1}: ${detail}`);
    if (
      !isObject(entry) ||
      !isInt(entry.seq) ||
      !KEY_LOG_KINDS.includes(entry.kind as string) ||
      !isInt(entry.at) ||
      !(entry.prev === null || isStr(entry.prev)) ||
      !isStr(entry.hash) ||
      !isObject(entry.material) ||
      entry.material.kind !== entry.kind
    ) {
      throw invalid("malformed entry");
    }
    if (entry.seq !== i + 1) throw invalid(`seq ${entry.seq}`);
    if (entry.prev !== prevHash) throw invalid("prev is not the hash of the previous entry");
    let computed: string;
    try {
      computed = keyLogEntryHash(entry);
    } catch (err) {
      throw invalid(`hash cannot be computed: ${(err as Error).message}`);
    }
    if (computed !== entry.hash) throw invalid("hash does not match");
    if (prevAt !== undefined && entry.at < prevAt) throw invalid("at decreases");
    const at = entry.at;
    const material = entry.material;
    // The admins seated by the entries before this one decide who may have approved it.
    const soFar = new TrustAnchorKeys([...ops], new Set(bootstrapDigests));
    if (entry.kind === "credential") {
      const checked = await keyLogCredential(material, ta, resolve, memberVcts, programmeDids);
      if (typeof checked === "string") throw invalid(checked);
      const { op, payload } = checked;
      if (jtis.has(op.jti)) throw invalid("credential jti already logged");
      for (const credentialId of op.authenticators.keys()) {
        if ((owner.get(credentialId) ?? op.sub) !== op.sub) {
          throw invalid("credentialId already belongs to another admin");
        }
      }
      if (op.iat > at) throw invalid("credential logged before its iat");
      const evidence = payload.evidence;
      if (!Array.isArray(evidence) || evidence.length !== 1) {
        throw invalid("credential must carry exactly one evidence object");
      }
      let bootstrapped: boolean;
      try {
        const e = parseEvidence(evidence[0], 0);
        ({ bootstrapped } = await verifyLoggedAssertion(e, payload, op.iat, {
          keys: soFar,
          rp,
          ta,
          memberVcts,
          subject: payload,
          entryAt: at,
          maxPathLength,
        }));
      } catch (err) {
        if (err instanceof Fail) throw invalid(`credential evidence: ${err.reason}`);
        throw err;
      }
      if (bootstrapped) bootstrapDigests.add(payloadDigest(payload));
      jtis.add(op.jti);
      for (const credentialId of op.authenticators.keys()) owner.set(credentialId, op.sub);
      ops.push({ ...op, at });
    } else if (entry.kind === "revocation") {
      let instr: ReturnType<typeof parseInstruction>;
      try {
        instr = parseInstruction(material.instruction);
        const e = parseEvidence(material.evidence, 0);
        if (e.approver.sub !== instr.actor) throw new Fail("approver-mismatch", 0, "approver is not the actor");
        await verifyLoggedAssertion(e, instr, instr.issuedAt, {
          keys: soFar,
          rp,
          ta,
          memberVcts,
          entryAt: at,
          maxPathLength,
        });
      } catch (err) {
        if (err instanceof Fail) throw invalid(`revocation evidence: ${err.reason}`);
        throw err;
      }
      if (instr.issuedAt > at) throw invalid("revocation logged before its issuedAt");
      ops.push({ at, kind: "revocation", credential: instr.credential as string });
    } else {
      // Operator-asserted (spec §4.5): removes a key, carries no evidence.
      if (!isStr(material.sub) || !isStr(material.credentialId)) {
        throw invalid("malformed passkey_revoked");
      }
      ops.push({ at, kind: "passkey_revoked", sub: material.sub, credentialId: material.credentialId });
    }
    prevHash = entry.hash;
    prevAt = at;
  }
  return new TrustAnchorKeys(ops, bootstrapDigests);
}

/** The passkey of `p` itself that `e` names, when `p` is a trust anchor admin
 * member credential approving itself; `undefined` otherwise. */
function ownPasskey(
  e: HavenWebAuthnEvidence,
  p: Payload,
  ta: string,
  memberVcts: readonly string[],
): Jwk | undefined {
  const fields = memberFields(p);
  if (
    p.iss !== ta ||
    !memberVcts.includes(p.vct as string) ||
    fields?.org !== ta ||
    fields.role !== "admin" ||
    e.approver.sub !== p.sub ||
    !Array.isArray(p.authenticators)
  ) {
    return undefined;
  }
  const match = (p.authenticators as unknown[]).find(
    (a): a is Record<string, unknown> => isObject(a) && a.credentialId === e.credentialId,
  );
  if (!match || !isObject(match.jwk)) return undefined;
  return match.jwk as Jwk;
}

/**
 * The bootstrap rule of step 5.1 for the credential being verified: a trust
 * anchor admin member credential approved by its own subject's passkey while
 * no admin key is active. A signed credential must be a bootstrap entry of the
 * log (the replay accepted it while no admin key was active), matched by payload
 * digest: the issuer picks the `jti`, so the signing key alone could reuse it.
 * The issuer's pre-signing check has no entry yet; it requires no admin key to
 * be active now either, which is what the entry it is about to append will
 * have to satisfy.
 */
function bootstrapKey(
  e: HavenWebAuthnEvidence,
  p: Payload | undefined,
  active: Map<string, unknown>,
  ctx: Ctx,
  unsigned: boolean,
): Jwk | undefined {
  if (!p || active.size > 0) return undefined;
  if (unsigned) {
    if (ctx.keys.keysAt(ctx.now).size > 0) return undefined;
  } else if (!ctx.keys.bootstrapDigests.has(payloadDigest(p))) {
    return undefined;
  }
  return ownPasskey(e, p, ctx.ta, ctx.memberVcts);
}

/** Step 1's issuer JWT check: the payload, or a `Fail` at `depth`. */
async function verifyIssuerJwt(token: string, resolveDid: ResolveDid, depth: number): Promise<Payload> {
  try {
    return (await verifyDidSignedJwt(token, { resolveDid })).payload;
  } catch (err) {
    if (err instanceof JwsVerificationError) throw new Fail(err.reason, depth, err.detail);
    throw err;
  }
}

/** A trust anchor admin: step 5.1, or an admin of the trust anchor (step 7). */
function isTaAdmin(approver: Approver, ctx: Ctx): boolean {
  return approver.role === "admin" && (approver.via === "trust-anchor" || approver.memberOf === ctx.ta);
}

function challengeFor(payload: Payload, e: HavenWebAuthnEvidence, depth: number, maxPathLength: number): string {
  try {
    return evidenceChallenge(payload, e.merklePath, { maxPathLength });
  } catch (err) {
    if (err instanceof MerklePathError) throw new Fail("malformed-evidence", depth, err.message);
    throw new Fail("malformed-credential", depth, "the payload cannot be canonicalised");
  }
}

async function verifyAssertion(
  e: HavenWebAuthnEvidence,
  challenge: string,
  anchorTime: number,
  ctx: Ctx,
  depth: number,
  subject?: Payload,
  unsigned = false,
): Promise<{ approver: Approver; approverCredential?: Payload }> {
  const rp = readRelyingParty(ctx.taDoc);
  if (!rp) throw new Fail("relying-party-missing", depth);
  checkClientData(e, challenge, rp.origins, depth);
  checkAuthenticatorData(e, rp.rpId, depth);

  let key: Jwk | undefined;
  let approver: Approver | undefined;
  let approverCredential: Payload | undefined;

  // 5.1 only for an approval without an approver credential. An endorsement
  // must prove who the subject is, and an approver who carries a member
  // credential acts for that credential's organisation, even when the passkey
  // is also a trust anchor admin passkey. The key comes from the key log as
  // of the anchor time, never from the trust anchor document.
  if (e.kind === "approval" && !e.approverCredential) {
    const active = ctx.keys.keysAt(anchorTime);
    const found = active.get(e.credentialId);
    let sub: string;
    if (found) {
      ({ sub, jwk: key } = found);
    } else {
      key = bootstrapKey(e, subject, active, ctx, unsigned);
      if (!key) throw new Fail("approver-key-not-found", depth, "not a trust anchor admin passkey at iat");
      sub = subject!.sub as string;
    }
    if (e.approver.memberOf !== ctx.ta || e.approver.role !== "admin") {
      throw new Fail("approver-mismatch", depth, "key is a trust anchor passkey");
    }
    if (e.approver.sub !== sub) throw new Fail("approver-sub-mismatch", depth, "the key log seats another sub");
    approver = { sub, memberOf: ctx.ta, role: "admin", via: "trust-anchor" };
  }

  // 5.2
  if (!key) {
    if (!e.approverCredential) throw new Fail("approver-credential-missing", depth);
    if (depth + 1 > ctx.maxDepth) throw new Fail("depth-exceeded", depth + 1);
    const ac = await verifyIssuerJwt(e.approverCredential, ctx.resolveDid, depth + 1);
    if (!ctx.memberVcts.includes(ac.vct as string)) {
      throw new Fail("approver-credential-not-member", depth + 1, String(ac.vct));
    }
    const fields = memberFields(ac);
    if (!fields || !isStr(ac.sub) || !isInt(ac.iat) || !isInt(ac.exp) || !Array.isArray(ac.authenticators)) {
      throw new Fail("malformed-credential", depth + 1);
    }
    if (!(ac.iat <= anchorTime && anchorTime <= ac.exp)) {
      throw new Fail("approver-credential-out-of-window", depth);
    }
    const match = (ac.authenticators as { credentialId?: unknown; jwk?: unknown }[]).find(
      (a) => a && a.credentialId === e.credentialId,
    );
    if (!match || !match.jwk || typeof match.jwk !== "object" || Array.isArray(match.jwk)) {
      throw new Fail("approver-key-not-found", depth);
    }
    approver = { sub: ac.sub, memberOf: fields.org, role: fields.role, via: "credential" };
    if (
      e.approver.sub !== approver.sub ||
      e.approver.memberOf !== approver.memberOf ||
      e.approver.role !== approver.role
    ) {
      throw new Fail("approver-mismatch", depth);
    }
    key = match.jwk as Jwk;
    approverCredential = ac;
  }

  await verifyAssertionSignature(e, key, depth);
  return { approver: approver as Approver, approverCredential };
}

/** Step 7: may this approver authorise this credential? */
function checkAuthority(p: Payload, e: HavenWebAuthnEvidence, approver: Approver, ctx: Ctx, depth: number): void {
  const taAdmin = isTaAdmin(approver, ctx);

  if (ctx.organisationVcts.includes(p.vct as string)) {
    if (p.iss !== ctx.ta) throw new Fail("issuer-not-trust-anchor", depth);
    if (e.kind === "endorsement") {
      throw new Fail("endorsement-subject-mismatch", depth, "organisation-level credential");
    }
    if (approver.role !== "admin") throw new Fail("approver-not-admin", depth);
    if (!taAdmin) throw new Fail("approver-not-trust-anchor", depth);
    return;
  }

  const fields = memberFields(p);
  if (!fields) throw new Fail("malformed-credential", depth);
  if (p.iss !== fields.org) throw new Fail("issuer-not-organisation", depth);
  const unvouched = unvouchedMemberOf(p, fields.org, ctx.ta, ctx.programmeDids);
  if (unvouched !== undefined) throw new Fail("member-of-not-vouched", depth, unvouched);

  if (e.kind === "endorsement") {
    if (approver.via !== "credential" || approver.sub !== p.sub || approver.memberOf !== fields.org) {
      throw new Fail("endorsement-subject-mismatch", depth);
    }
    if (approver.role !== fields.role) {
      throw new Fail("endorsement-subject-mismatch", depth, "role differs");
    }
    return;
  }

  if (approver.role !== "admin") throw new Fail("approver-not-admin", depth);
  if (fields.org === ctx.ta) {
    if (!taAdmin) throw new Fail("approver-not-trust-anchor", depth);
    return;
  }
  if (approver.memberOf === fields.org) return;
  // A trust anchor admin seats an organisation's admins, never its members.
  if (taAdmin && fields.role === "admin") return;
  throw new Fail(
    "approver-wrong-organisation",
    depth,
    taAdmin ? "trust anchor admin approving a member role" : undefined,
  );
}

/**
 * Spec §4.3 step 7: an endorsement keeps `AC.credentialStatus` or replaces it
 * with a non-empty array of well-formed CRSet entries of the operators `AC`'s
 * entries name.
 */
function statusCarried(ac: Payload, p: Payload): boolean {
  if (
    "credentialStatus" in ac === "credentialStatus" in p &&
    canonicalize(ac.credentialStatus ?? null) === canonicalize(p.credentialStatus ?? null)
  ) {
    return true;
  }
  const old = ac.credentialStatus;
  const next = p.credentialStatus;
  if (!Array.isArray(old) || !Array.isArray(next) || next.length === 0) return false;
  const kept = new Set(old.filter(isObject).map(statusKind));
  return next.every(
    (st) =>
      isObject(st) &&
      typeof st.id === "string" &&
      CRSET_ENTRY_ID.test(st.id) &&
      isStr(st.statusServiceOperator) &&
      kept.has(statusKind(st)),
  );
}

/** What a reissued status entry keeps of the entry it replaces. */
function statusKind(st: Record<string, unknown>): string | undefined {
  return canonicalize([st.type ?? null, st.statusPurpose ?? null, st.statusServiceOperator ?? null]);
}

async function verifyPayloadChain(
  p: Payload,
  ctx: Ctx,
  depth: number,
  unsigned = false,
): Promise<EvidenceApprover[]> {
  if (depth > ctx.maxDepth) throw new Fail("depth-exceeded", depth);
  if (!isStr(p.iss) || !isStr(p.sub) || !isInt(p.iat) || !isInt(p.exp) || !Array.isArray(p.evidence)) {
    throw new Fail("malformed-credential", depth);
  }
  if (p.iat > ctx.now + CLOCK_SKEW_SECONDS) throw new Fail("issued-in-future", depth);
  const vct = p.vct as string;
  if (!ctx.memberVcts.includes(vct) && !ctx.organisationVcts.includes(vct)) {
    throw new Fail("unknown-vct", depth, String(p.vct));
  }

  // The trust anchor's own organisation credential is the root.
  if (p.evidence.length === 0 && p.iss === ctx.ta && p.sub === ctx.ta && ctx.organisationVcts.includes(vct)) {
    return [];
  }
  if (p.evidence.length !== 1) throw new Fail("evidence-count", depth);

  const e = parseEvidence(p.evidence[0], depth);
  const { approver, approverCredential } = await verifyAssertion(
    e,
    challengeFor(p, e, depth, ctx.maxPathLength),
    p.iat,
    ctx,
    depth,
    p,
    unsigned,
  );
  checkAuthority(p, e, approver, ctx, depth);
  if (e.kind === "endorsement") {
    // §4.3 step 7.
    const mutable = new Set(["authenticators", "iat", "jti", "evidence", "credentialStatus"]);
    const fixed = (payload: Payload) =>
      Object.fromEntries(Object.entries(payload).filter(([key]) => !mutable.has(key)));
    if (
      canonicalize(fixed(approverCredential!)) !== canonicalize(fixed(p)) ||
      !statusCarried(approverCredential!, p)
    ) {
      throw new Fail("endorsement-payload-mismatch", depth);
    }
  }

  const approvers: EvidenceApprover[] = [
    { sub: approver.sub, memberOf: approver.memberOf, via: approver.via },
  ];
  if (approverCredential) {
    approvers.push(...(await verifyPayloadChain(approverCredential, ctx, depth + 1)));
  }
  return approvers;
}

/** Spec §4.3: a bad numeric option is a usage error, thrown before anything is verified. */
function checkOptions(options: EvidenceOptions): void {
  for (const name of ["maxDepth", "now", "maxPathLength"] as const) {
    if (options[name] !== undefined) checkBound(name, options[name]);
  }
}

async function context(options: EvidenceOptions): Promise<Ctx> {
  const maxDepth = options.maxDepth === undefined ? DEFAULT_MAX_EVIDENCE_DEPTH : checkBound("maxDepth", options.maxDepth);
  const now = options.now === undefined ? Math.floor(Date.now() / 1000) : checkBound("now", options.now);
  const maxPathLength =
    options.maxPathLength === undefined ? DEFAULT_MAX_PATH_LENGTH : checkBound("maxPathLength", options.maxPathLength);
  const programmeDids = new Set(options.programmeDids ?? []);
  let taDoc: DidDocument;
  try {
    taDoc = await resolveExact(options.resolveDid, options.trustAnchorDid);
  } catch (e) {
    throw new Fail("did-resolution-failed", 0, (e as Error).message);
  }
  if (!readRelyingParty(taDoc)) throw new Fail("relying-party-missing", 0);
  const memberVcts = options.memberVcts ?? MEMBER_VCTS;
  let entries: unknown;
  try {
    entries = await options.resolveKeyLog(options.trustAnchorDid);
  } catch (e) {
    throw new Fail("key-log-unavailable", 0, (e as Error).message);
  }
  let keys: TrustAnchorKeys;
  try {
    keys = await replayTrustAnchorKeyLog(entries, {
      trustAnchorDid: options.trustAnchorDid,
      resolveDid: options.resolveDid,
      memberVcts,
      trustAnchorDocument: taDoc,
      programmeDids: [...programmeDids],
      maxPathLength,
    });
  } catch (e) {
    // The log is untrusted input: never crash on it.
    if (e instanceof KeyLogError) throw new Fail(e.reason, 0, e.detail);
    throw new Fail("key-log-invalid", 0, `${(e as Error).name}: ${(e as Error).message}`);
  }
  // The replay checked that `at` never decreases. An entry dated later than
  // now could not have been appended yet, and would seat its own approver.
  const log = entries as { at: number }[];
  if (log.length > 0 && log[log.length - 1].at > now + CLOCK_SKEW_SECONDS) {
    throw new Fail("key-log-invalid", 0, "an entry is dated after now");
  }
  return {
    resolveDid: options.resolveDid,
    ta: options.trustAnchorDid,
    taDoc,
    keys,
    now,
    maxDepth,
    memberVcts,
    organisationVcts: options.organisationVcts ?? ORGANISATION_VCTS,
    programmeDids,
    maxPathLength,
  };
}

async function run(fn: () => Promise<EvidenceApprover[]>): Promise<EvidenceChainResult> {
  try {
    return { ok: true, approvers: await fn() };
  } catch (err) {
    if (err instanceof Fail) return err.result();
    throw err;
  }
}

/**
 * Verify a credential's evidence chain up to the trust anchor. `issuerJwt` is
 * the issuer JWT or the whole SD-JWT. Does not check expiry or revocation.
 * Throws `RangeError` when `maxDepth` or `now` is not a non-negative integer.
 */
export async function verifyEvidenceChain(
  issuerJwt: string,
  options: EvidenceOptions,
): Promise<EvidenceChainResult> {
  checkOptions(options);
  return run(async () => {
    const ctx = await context(options);
    return verifyPayloadChain(await verifyIssuerJwt(issuerJwt, options.resolveDid, 0), ctx, 0);
  });
}

/**
 * The issuer's check before it signs: `evidence` against the unsigned
 * `payload` (without an `evidence` member). Same result as
 * `verifyEvidenceChain` once signed with `evidence: [evidence]`.
 */
export async function verifyEvidenceForPayload(
  payload: Payload,
  evidence: unknown,
  options: EvidenceOptions,
): Promise<EvidenceChainResult> {
  checkOptions(options);
  if ("evidence" in payload) {
    return { ok: false, reason: "malformed-credential", depth: 0, detail: "the payload already carries evidence" };
  }
  return run(async () =>
    verifyPayloadChain({ ...payload, evidence: [evidence] }, await context(options), 0, true),
  );
}

/** Spec §4.3, for an instruction: a trust anchor admin, an admin of the target's issuer, or the target's holder acting in that issuer. */
function checkInstructionAuthority(target: Payload, approver: Approver, ctx: Ctx): void {
  if (isTaAdmin(approver, ctx)) return;
  if (approver.memberOf === target.iss && (approver.role === "admin" || approver.sub === target.sub)) return;
  throw new Fail("approver-not-authorised", 0);
}

/**
 * Evidence for an action that is not an issuance (`haven:RevokeCredential`),
 * spec §4.3 "For an instruction". `targetCredential`'s own evidence chain
 * must verify (`instruction-target-invalid`), and its `jti` and a
 * `credentialStatus` entry `id` must equal the instruction's `credential` and
 * `entry`; `issuedAt` must lie within `maxAge` seconds before `now` (and at
 * most 60 s after it). The approver must be the instruction's `actor` and a
 * trust anchor admin, an admin of the target's issuer, or the target's holder
 * in that issuer; the approver credential's chain is verified. `nonceSeen` is
 * called last; without it, replay is not checked. Throws `RangeError` when
 * `maxAge`, `maxDepth`, `now` or `maxPathLength` is not a non-negative integer.
 */
export async function verifyInstructionEvidence(
  instruction: unknown,
  evidence: unknown,
  options: InstructionEvidenceOptions,
): Promise<EvidenceChainResult> {
  const maxAge = options.maxAge === undefined ? DEFAULT_INSTRUCTION_MAX_AGE : checkBound("maxAge", options.maxAge);
  checkOptions(options);
  const now = options.now === undefined ? Math.floor(Date.now() / 1000) : checkBound("now", options.now);
  return run(async () => {
    const instr = parseInstruction(instruction);
    const e = parseEvidence(evidence, 0);
    if (e.kind !== "approval") throw new Fail("malformed-evidence", 0, "instructions take approval evidence");
    if (e.approver.sub !== instr.actor) throw new Fail("approver-mismatch", 0, "approver is not the actor");
    if (instr.issuedAt > now + CLOCK_SKEW_SECONDS) throw new Fail("issued-in-future", 0);
    if (instr.issuedAt < now - maxAge) throw new Fail("instruction-expired", 0);
    const ctx = await context({ ...options, now });
    let target: Payload;
    try {
      target = await verifyIssuerJwt(options.targetCredential, options.resolveDid, 0);
      await verifyPayloadChain(target, ctx, 0);
    } catch (err) {
      if (err instanceof Fail) throw new Fail("instruction-target-invalid", 0, `${err.reason} at depth ${err.depth}`);
      throw err;
    }
    const statuses = target.credentialStatus;
    if (
      target.jti !== instr.credential ||
      !(Array.isArray(statuses) && statuses.some((st) => isObject(st) && st.id === instr.entry))
    ) {
      throw new Fail("instruction-target-mismatch", 0);
    }
    const { approver, approverCredential } = await verifyAssertion(
      e,
      challengeFor(instr, e, 0, ctx.maxPathLength),
      instr.issuedAt,
      ctx,
      0,
    );
    checkInstructionAuthority(target, approver, ctx);
    const approvers: EvidenceApprover[] = [
      { sub: approver.sub, memberOf: approver.memberOf, via: approver.via },
    ];
    if (approverCredential) approvers.push(...(await verifyPayloadChain(approverCredential, ctx, 1)));
    if (options.nonceSeen && (await options.nonceSeen(instr.nonce as string))) {
      throw new Fail("nonce-replayed", 0);
    }
    return approvers;
  });
}
