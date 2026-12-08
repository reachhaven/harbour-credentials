/// Evidence chains and instructions of docs/specs/passkey-evidence.md §4.3: who may approve which credential, the
/// approver credential window (step 5.2), trust anchor authority (step 7), endorsements and revocation
/// instructions. Spec roles only: the issuer (which signs with the tenant keys and, when honest, performs its
/// duties), the operator (the same keys without the duties, §1), approvers and holders with passkeys, and the
/// verifier.
///
/// With `LogView = "Honest"` the trust anchor key log is taken as the honest timeline of its admin keys; with
/// `"Served"` the verifier sees what `keylog.qnt` shows a verifier of its kind can see (a current verifier every
/// removal, a fresh one none unless a witness cosigns the heads). A per-organisation key log (`OrgLogs`) is taken
/// the same way. Passkeys are names; a passkey assertion exists only when its holder made it, and `signedAt`
/// records when. The CRSet (`Crset`) is the operator-signed revocation set of the tenant, published as snapshots.
module chain {
  type Kind = OrgCred | MemberCred
  /// The evidence of a credential or instruction: a trust anchor key log passkey (step 5.1), an organisation key
  /// log passkey (`OrgLogs` only), a passkey of an embedded approver credential (step 5.2), an endorsement by the
  /// holder's own passkey under their previous credential, or no valid assertion.
  type Ev = ViaLog(str) | ViaOrgLog(str) | ViaAC({ ac: int, key: str }) | Endorse({ ac: int, key: str }) | NoEv
  type Cred = {
    kind: Kind, iss: str, sub: str, org: str, role: str, key: str, key2: str, entry: int, jti: int, iat: int, exp: int,
    ev: Ev, signedAt: int, forged: bool, byIssuer: bool,
  }
  /// An instruction; with a witness, `pos` is its position in the witnessed credential log and `seenRemovals` the
  /// number of removals the witness logged before it (both 0 without a witness, where no rule reads them).
  type Instr = { ev: Ev, target: int, jti: int, entry: int, issuedAt: int, pos: int, seenRemovals: int }
  type Approver = { sub: str, org: str, role: str, viaLog: bool, ok: bool }

  /// Whether an approver credential of the trust anchor with role admin gives trust anchor authority (2.0.0 step 7).
  const TaViaCredential: bool
  /// Instruction checks: `None` (82c4c76: the caller's policy), `AuthorityOnly` (2.0.0 authority without verifying
  /// the target), `Full` (2.0.0).
  const InstructionRules: str
  /// Whether organisation admins approve only through a key log of their organisation, as trust anchor admins do.
  const OrgLogs: bool
  /// The last instant of the clock.
  const MaxTime: int
  /// The validity the issuer gives every credential.
  const Validity: int
  /// The most credentials.
  const MaxCreds: int
  /// How many times the operator signs credentials without the issuer duties, forged or colluded.
  const MaxOperatorMoves: int
  /// What the verifier knows of the key logs: `Honest` (the honest timeline) or `Served` (see the module comment).
  const LogView: str
  /// The verifier's kind: `Current` holds the honest heads of every log as of now, `Fresh` holds none.
  const Verifier: str
  /// Whether the verifier checks that the approver credential's CRSet entry was not revoked at the anchor time: in
  /// no snapshot published at or before it.
  const Crset: bool
  /// Whether the verifier pins the CRSet head it accepted and walks `prev` links and versions, failing closed on a
  /// fork. Without it the operator serves any history it signs.
  const CrsetPinning: bool
  /// Whether a witness timestamps every credential and cosigns the key log and CRSet heads: the verifier checks an
  /// approval at the witnessed time (when it was really signed) as well as at `iat`, and sees the heads a witness
  /// cosigned, whatever it pinned.
  const Witness: bool
  /// Whether O1's admin holds a second passkey in independent storage, listed in their credential, which endorses
  /// a replacement passkey when the first is lost.
  const RecoveryPasskeys: bool
  /// Whether someone signs a revocation instruction.
  const Instructions: bool
  /// Whether member C replaces their passkey by endorsement.
  const MemberRotation: bool
  /// Whether the verifier verifies an embedded approver credential's own chain (§4.3 step 5.2) before it trusts it.
  const VerifyApproverChain: bool
  /// Rule (a): a witnessed successor retires its predecessor. The verifier rejects an approval or endorsement
  /// through approver credential AC that the witness logged after an endorsed successor of AC.
  const SuccessorRetires: bool
  /// Whether rule (a) counts only a successor whose own chain verifies.
  const SuccessorMustVerify: bool
  /// Rule (b): a witnessed removal retires the removed admin's credential. The verifier rejects an approval or
  /// endorsement through approver credential AC that the witness logged after a removal instruction for AC.
  const WitnessedRemovals: bool

  val TA = "TA"
  val Never = 99
  val ACA = 0
  val CREDD = 2
  val NoAuthority: Approver = { sub: "", org: "", role: "", viaLog: false, ok: false }

  /// The clock.
  var now: int
  /// Every credential the tenant keys signed, honest, colluded or forged.
  var creds: List[Cred]
  /// Every revocation instruction someone signed.
  var instrs: List[Instr]
  /// When each passkey started to speak for its holder's role, and when it stopped (removal, rotation).
  var seatedAt: str -> int
  var retiredAt: str -> int
  /// The next CRSet entry the issuer allocates.
  var nextEntry: int
  /// The CRSet entries the registry operator revoked.
  var revokedEntries: Set[int]
  /// How many times the operator signed without the issuer duties.
  var operatorMoves: int
  /// The CRSet snapshots the issuer published, each with the entries revoked so far and its publish time.
  var snapshots: List[{ revoked: Set[int], at: int }]
  /// The removal instructions for approver credentials, each with its position in the witnessed credential log.
  var removals: List[{ ac: int, pos: int }]

  def active(k: str, t: int): bool = seatedAt.get(k) <= t and t < retiredAt.get(k)
  val keyOrg = Map("A0" -> TA, "B0" -> "O1", "B1" -> "O1", "B2" -> "O1", "D0" -> "O2", "C0" -> "O1", "C1" -> "O1",
                   "X0" -> "OX")
  val keyOwner = Map("A0" -> "A", "B0" -> "B", "B1" -> "B", "B2" -> "B", "D0" -> "D", "C0" -> "C", "C1" -> "C",
                     "X0" -> "X")
  val orgAdminKeys = Set("B0", "B1", "B2", "D0")

  /// When the verifier sees passkey `k` leave its key log: at its removal if it can see the honest log, never if
  /// the operator can withhold the removal from it.
  def logRetired(k: str): int =
    if (LogView == "Honest" or Witness or Verifier == "Current") retiredAt.get(k) else Never
  def logActive(k: str, t: int): bool = seatedAt.get(k) <= t and t < logRetired(k)

  /// Whether the verifier sees the honest CRSet snapshots: through the witness, or through its own pin.
  val knowsCrset = Crset and (Witness or (Verifier == "Current" and CrsetPinning))
  /// The verifier's answer to "was `entry` revoked at `t`".
  def revokedFor(entry: int, t: int): bool =
    knowsCrset and snapshots.indices().exists(s => snapshots[s].at <= t and snapshots[s].revoked.contains(entry))
  /// The times the verifier checks an approval at: `iat`, and with a witness the witnessed signing time.
  def anchors(c: Cred): Set[int] = if (Witness) Set(c.iat, c.signedAt) else Set(c.iat)
  /// Whether rules (a) and (b) retire approver credential `j` for an approval at position `pos` of the witnessed
  /// credential log, after the first `nRem` removals: a successor of `j` before `pos` (verified, with
  /// `SuccessorMustVerify`, in `v`), or one of those removals of `j` at or before `pos`. Never without a witness,
  /// which leaves the log to the operator. The verifier reads the whole witnessed credential log.
  def retiredBefore(j: int, v: Set[int], pos: int, nRem: int): bool =
    Witness and (
      (SuccessorRetires and creds.indices().exists(s => s < pos and (v.contains(s) or not(SuccessorMustVerify)) and
        (match creds[s].ev { | Endorse(e) => e.ac == j | _ => false }))) or
      (WitnessedRemovals and removals.indices().exists(r => r < nRem and removals[r].ac == j and removals[r].pos <= pos))
    )

  // --- the verifier ----------------------------------------------------------------------------------------------

  /// The approver evidence `ev` names at anchor time `t`, given the credentials verified so far.
  def approverOf(ev: Ev, t: int, v: Set[int], pos: int, nRem: int): Approver = match ev {
    | ViaLog(k) => if (keyOrg.get(k) == TA and logActive(k, t)) { sub: keyOwner.get(k), org: TA, role: "admin", viaLog: true, ok: true } else NoAuthority
    | ViaOrgLog(k) =>
      if (OrgLogs and keyOrg.get(k) != TA and logActive(k, t) and orgAdminKeys.contains(k))
        { sub: keyOwner.get(k), org: keyOrg.get(k), role: "admin", viaLog: true, ok: true }
      else NoAuthority
    | ViaAC(a) => acApprover(a.ac, a.key, t, v, pos, nRem)
    | Endorse(a) => acApprover(a.ac, a.key, t, v, pos, nRem)
    | NoEv => NoAuthority
  }

  /// Step 5.2: a member credential, verified itself, whose window holds `t`, which lists `k`, whose CRSet entry the
  /// verifier does not know as revoked at `t`, and which rules (a) and (b) do not retire (`retiredBefore`).
  def acApprover(j: int, k: str, t: int, v: Set[int], pos: int, nRem: int): Approver =
    if ((v.contains(j) or not(VerifyApproverChain)) and j >= 0 and creds[j].kind == MemberCred and creds[j].iat <= t and t <= creds[j].exp and
        (creds[j].key == k or (k != "" and creds[j].key2 == k)) and not(revokedFor(creds[j].entry, t)) and not(retiredBefore(j, v, pos, nRem)))
      { sub: creds[j].sub, org: creds[j].org, role: creds[j].role, viaLog: false, ok: true }
    else NoAuthority

  /// Trust anchor admin, step 7.
  def taAdmin(a: Approver): bool = a.ok and a.role == "admin" and a.org == TA and (a.viaLog or TaViaCredential)

  /// Step 7 for credential `c` approved by `a` with evidence `ev`.
  def authorised(c: Cred, a: Approver, ev: Ev, v: Set[int]): bool = a.ok and match ev {
    | Endorse(e) => c.kind == MemberCred and sameButKeysAndStatus(creds[e.ac], c)
    | ViaAC(_) =>
      (not(OrgLogs) or a.org == TA) and memberRule(c, a)
    | _ => memberRule(c, a)
  }

  /// §4.3 step 7: an endorsed credential equals its approver credential in every field but the passkeys, `iat`,
  /// `jti`, the evidence and the CRSet entry.
  pure def sameButKeysAndStatus(ac: Cred, c: Cred): bool =
    ac.kind == c.kind and ac.iss == c.iss and ac.sub == c.sub and ac.org == c.org and ac.role == c.role and ac.exp == c.exp

  def memberRule(c: Cred, a: Approver): bool =
    if (c.kind == OrgCred) c.iss == TA and taAdmin(a)
    else c.iss == c.org and a.role == "admin" and
      (if (c.org == TA) taAdmin(a) else a.org == c.org or (taAdmin(a) and c.role == "admin"))

  def localOk(i: int, v: Set[int]): bool = {
    val c = creds[i]
    anchors(c).forall(t => authorised(c, approverOf(c.ev, t, v, i, removals.length()), c.ev, v))
  }

  /// The credentials whose chain verifies (steps 1 to 8), as a fixpoint over the chain depth.
  val verified: Set[int] = 1.to(MaxCreds).fold(Set(), (v, _) => creds.indices().filter(i => localOk(i, v)))

  /// §4.3 for an instruction under `InstructionRules`, at its witnessed position.
  def instrApprover(n: Instr): Approver = approverOf(n.ev, n.issuedAt, verified, n.pos, n.seenRemovals)
  def instrAccepted(n: Instr): bool = {
    val a = instrApprover(n)
    val t = creds[n.target]
    a.ok and (match n.ev { | Endorse(_) => false | _ => true }) and (
      if (InstructionRules == "None") true
      else t.jti == n.jti and t.entry == n.entry and
        (InstructionRules == "AuthorityOnly" or verified.contains(n.target)) and
        (taAdmin(a) or (a.org == t.iss and (a.role == "admin" or a.sub == t.sub)))
    )
  }

  // --- the honest issuer's duties ---------------------------------------------------------------------------------

  /// Issuer duty (§4.3 "Before signing"): every approver credential in the chain is unrevoked, so its passkey
  /// still speaks for its role.
  def issuerChecksApproverStatus(k: str): bool = active(k, now)
  /// Issuer duty (§4.3 step 7): a reissued credential gets a CRSet entry nobody holds.
  val issuerAllocatesFreshEntry = nextEntry
  /// Issuer duty: `iat` is the time of signing.
  val issuerStampsNow = now

  pure def member(iss: str, sub: str, role: str, key: str, entry: int, jti: int, t: int, v: int, ev: Ev): Cred =
    { kind: MemberCred, iss: iss, sub: sub, org: iss, role: role, key: key, key2: "", entry: entry, jti: jti, iat: t, exp: t + v,
      ev: ev, signedAt: t, forged: false, byIssuer: true }

  // --- actions ---------------------------------------------------------------------------------------------------

  action init = all {
    now' = 0,
    creds' = [
      member(TA, "A", "admin", "A0", 0, 0, 0, Validity, ViaLog("A0")),
      { kind: OrgCred, iss: TA, sub: "O2", org: "O2", role: "", key: "", key2: "", entry: 1, jti: 1, iat: 0, exp: Validity,
        ev: ViaLog("A0"), signedAt: 0, forged: false, byIssuer: true },
      member("O2", "D", "admin", "D0", 2, 2, 0, Validity, ViaLog("A0")),
    ],
    instrs' = [],
    seatedAt' = Map("A0" -> 0, "D0" -> 0, "B0" -> Never, "B1" -> Never, "B2" -> Never, "C0" -> Never, "C1" -> Never,
                    "X0" -> Never),
    retiredAt' = Map("A0" -> Never, "D0" -> Never, "B0" -> Never, "B1" -> Never, "B2" -> Never, "C0" -> Never,
                     "C1" -> Never, "X0" -> Never),
    nextEntry' = 3,
    revokedEntries' = Set(),
    operatorMoves' = 0,
    snapshots' = [],
    removals' = [],
  }

  def idx(sub: str, key: str): int = creds.indices().fold(-1, (r, i) =>
    if (not(creds[i].forged) and creds[i].sub == sub and creds[i].key == key and creds[i].kind == MemberCred) i else r)
  val onboarded = idx("B", "B0") >= 0
  /// O1's admin's passkey in use: B1 once B replaced B0.
  val bCur = if (seatedAt.get("B1") != Never) "B1" else "B0"
  /// The latest honest credential of `sub` that lists `k`, as passkey or recovery passkey.
  def listing(sub: str, k: str): int = creds.indices().fold(-1, (r, i) =>
    if (not(creds[i].forged) and creds[i].sub == sub and creds[i].kind == MemberCred and
        (creds[i].key == k or (k != "" and creds[i].key2 == k))) i else r)

  pure def byOperator(cs: List[Cred]): bool = cs.indices().exists(i => not(cs[i].byIssuer))

  /// Adds credentials, in the order the witness logs them, and applies a change of passkeys and revocations.
  action addCreds(cs: List[Cred], seat: str -> int, retire: str -> int, revoke: Set[int]): bool = all {
    creds.length() + cs.length() <= MaxCreds,
    not(byOperator(cs)) or operatorMoves < MaxOperatorMoves,
    creds' = creds.concat(cs), seatedAt' = seat, retiredAt' = retire, nextEntry' = nextEntry + cs.length(),
    revokedEntries' = revokedEntries.union(revoke), instrs' = instrs, now' = now, snapshots' = snapshots,
    removals' = removals, operatorMoves' = operatorMoves + (if (byOperator(cs)) 1 else 0),
  }

  /// The operator, which runs the issuer, publishes a CRSet snapshot with the revocations not yet published, when
  /// it chooses; it may delay a publish or skip it.
  action publish = all {
    Crset,
    revokedEntries != (if (snapshots.length() == 0) Set() else snapshots[snapshots.length() - 1].revoked),
    snapshots' = snapshots.append({ revoked: revokedEntries, at: now }),
    now' = now, creds' = creds, instrs' = instrs, seatedAt' = seatedAt, retiredAt' = retiredAt, nextEntry' = nextEntry,
    revokedEntries' = revokedEntries, operatorMoves' = operatorMoves, removals' = removals,
  }

  /// A trust anchor admin approves the organisation credential of O1 and the member credential of its first
  /// admin B (step 7: a trust anchor admin seats an organisation's admins); the issuer signs both.
  action onboard = all {
    not(onboarded), issuerChecksApproverStatus("A0"),
    val e = issuerAllocatesFreshEntry
    addCreds([
      { kind: OrgCred, iss: TA, sub: "O1", org: "O1", role: "", key: "", key2: "", entry: e, jti: e,
        iat: issuerStampsNow, exp: now + Validity, ev: ViaLog("A0"), signedAt: now, forged: false, byIssuer: true },
      { ...member("O1", "B", "admin", "B0", e + 1, e + 1, issuerStampsNow, Validity, ViaLog("A0")),
        key2: if (RecoveryPasskeys) "B2" else "" },
    ], if (RecoveryPasskeys) seatedAt.set("B0", now).set("B2", now) else seatedAt.set("B0", now), retiredAt, Set()),
  }

  /// O1's admin approves member C's credential, through B's approver credential, or with `OrgLogs` through O1's
  /// key log.
  action approveMember = all {
    onboarded, idx("C", "C0") < 0, issuerChecksApproverStatus(bCur),
    val e = issuerAllocatesFreshEntry
    addCreds([member("O1", "C", "member", "C0", e, e, issuerStampsNow, Validity,
                     if (OrgLogs) ViaOrgLog(bCur) else ViaAC({ ac: idx("B", bCur), key: bCur }))],
             seatedAt.set("C0", now), retiredAt, Set()),
  }

  /// C replaces passkey C0 by C1 with an endorsement (step 7): the issuer reissues the credential with a fresh
  /// CRSet entry and revokes the predecessor's entry.
  action rotate = all {
    MemberRotation, idx("C", "C0") >= 0, idx("C", "C1") < 0, issuerChecksApproverStatus("C0"),
    val j = idx("C", "C0")
    val e = issuerAllocatesFreshEntry
    addCreds([{ ...creds[j], key: "C1", entry: e, jti: e, iat: issuerStampsNow, signedAt: now,
                ev: Endorse({ ac: j, key: "C0" }) }],
             seatedAt.set("C1", now), retiredAt.set("C0", now), Set(creds[j].entry)),
  }

  /// O1's admin lost passkey B0: their recovery passkey B2 endorses a successor credential listing B1 and B2
  /// (step 7, the existing endorsement path; with `OrgLogs` the replacement is also logged). The issuer revokes the
  /// predecessor's entry.
  action rotateByRecovery = all {
    RecoveryPasskeys, onboarded, seatedAt.get("B1") == Never, retiredAt.get("B0") == Never,
    issuerChecksApproverStatus("B2"),
    val j = idx("B", "B0")
    val e = issuerAllocatesFreshEntry
    addCreds([{ ...creds[j], key: "B1", entry: e, jti: e, iat: issuerStampsNow, signedAt: now,
                ev: Endorse({ ac: j, key: "B2" }) }],
             seatedAt.set("B1", now), retiredAt.set("B0", now), Set(creds[j].entry)),
  }

  /// The trust anchor admin is removed (revoked or demoted in the key log).
  action removeTrustAnchorAdmin = all {
    retiredAt.get("A0") == Never, addCreds([], seatedAt, retiredAt.set("A0", now), Set(creds[ACA].entry)),
  }

  /// O1's admin is removed: their credential's entry is revoked (and, with `OrgLogs`, the removal logged).
  action removeOrgAdmin = all {
    onboarded, retiredAt.get(bCur) == Never,
    creds' = creds, nextEntry' = nextEntry, instrs' = instrs, now' = now, snapshots' = snapshots,
    operatorMoves' = operatorMoves, seatedAt' = seatedAt,
    retiredAt' = if (RecoveryPasskeys) retiredAt.set(bCur, now).set("B2", now) else retiredAt.set(bCur, now),
    revokedEntries' = revokedEntries.union(Set(creds[idx("B", bCur)].entry)),
    removals' = removals.append({ ac: idx("B", bCur), pos: creds.length() }),
  }

  /// Someone holding an active passkey signs an instruction to revoke the credential `target` shows.
  action instruct(n: Instr): bool = all {
    Instructions, instrs.length() < 1,
    instrs' = instrs.append(n),
    now' = now, creds' = creds, seatedAt' = seatedAt, retiredAt' = retiredAt, nextEntry' = nextEntry,
    revokedEntries' = revokedEntries, operatorMoves' = operatorMoves, snapshots' = snapshots, removals' = removals,
  }

  def evOf(k: str): Set[Ev] =
    if (k == "A0") Set(ViaLog("A0"), ViaAC({ ac: ACA, key: "A0" }))
    else if (orgAdminKeys.contains(k)) Set(ViaOrgLog(k), ViaAC({ ac: listing(keyOwner.get(k), k), key: k }))
    else Set(ViaAC({ ac: idx("C", k), key: k }))

  /// The instructions people with an active passkey can sign now, for every member credential shown as target.
  val instructionChoices: Set[Instr] =
    Set("A0", "B0", "B1", "B2", "C0", "C1", "D0").filter(k => active(k, now)).fold(Set(), (acc, k) =>
      acc.union(evOf(k).fold(Set(), (s, ev) => s.union(
        creds.indices().filter(t => creds[t].kind == MemberCred and t != ACA)
          .map(t => { ev: ev, target: t, jti: creds[t].jti, entry: creds[t].entry, issuedAt: now,
                      pos: if (Witness) creds.length() else 0, seenRemovals: if (Witness) removals.length() else 0 })
      )))
    )

  /// The clock advances.
  action tick = all {
    now < MaxTime, now' = now + 1,
    creds' = creds, instrs' = instrs, seatedAt' = seatedAt, retiredAt' = retiredAt, nextEntry' = nextEntry,
    revokedEntries' = revokedEntries, operatorMoves' = operatorMoves, snapshots' = snapshots, removals' = removals,
  }

  /// The operator signs a credential without any valid passkey assertion.
  action operatorForges(c: Cred): bool = addCreds([{ ...c, ev: NoEv, forged: true, byIssuer: false, signedAt: now }], seatedAt, retiredAt, Set())

  /// The operator forges a copy of a member credential that names D as holder, keeping its jti and entry.
  def forgedHolders: Set[Cred] = creds.indices().filter(t => creds[t].kind == MemberCred and not(creds[t].forged))
    .map(t => { ...creds[t], sub: "D", ev: NoEv, forged: true, byIssuer: false })

  /// The operator forges an admin credential of O1 for its own passkey and a member credential approved by it.
  action operatorForgesApprover = {
    val e = nextEntry
    val fake = { ...member("O1", "X", "admin", "X0", e, e, now, Validity, NoEv), forged: true, byIssuer: false }
    addCreds([fake, { ...member("O1", "X", "member", "X0", e + 1, e + 1, now, Validity,
                                ViaAC({ ac: creds.length(), key: "X0" })), byIssuer: false }], seatedAt, retiredAt, Set())
  }

  /// The operator forges a trust anchor admin credential for its own passkey and an organisation credential approved
  /// by it.
  action operatorForgesTaApprover = all {
    TaViaCredential,
    val e = nextEntry
    val fake = { ...member(TA, "X", "admin", "X0", e, e, now, Validity, NoEv), forged: true, byIssuer: false }
    addCreds([fake, { kind: OrgCred, iss: TA, sub: "OX", org: "OX", role: "", key: "", key2: "", entry: e + 1, jti: e + 1,
                      iat: now, exp: now + Validity, ev: ViaAC({ ac: creds.length(), key: "X0" }), signedAt: now,
                      forged: false, byIssuer: false }], seatedAt, retiredAt, Set()),
  }

  /// The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list,
  /// and the witness logs it.
  action operatorLogsJunkSuccessor = all {
    SuccessorRetires, onboarded,
    val j = idx("B", bCur)
    val e = nextEntry
    addCreds([{ ...creds[j], key: "X0", key2: "", entry: e, jti: e, iat: now, signedAt: now,
                ev: Endorse({ ac: j, key: "X0" }), forged: true, byIssuer: false }], seatedAt, retiredAt, Set()),
  }

  /// The credentials a passkey whose holder no longer speaks for its role can still be made to approve, with an
  /// `iat` of the operator's choice: the issuer duties are skipped.
  def colludedChoices(t: int): Set[Cred] = {
    val e = nextEntry
    val xMember = member("O1", "X", "member", "X0", e, e, t, Validity, NoEv)
    val xAdmin = member("O1", "X", "admin", "X0", e, e, t, Validity, NoEv)
    val xOrg = { kind: OrgCred, iss: TA, sub: "OX", org: "OX", role: "", key: "", key2: "", entry: e, jti: e, iat: t,
                 exp: t + Validity, ev: NoEv, signedAt: now, forged: false, byIssuer: false }
    val fromA = if (retiredAt.get("A0") <= now) evOf("A0").fold(Set(), (s, ev) => s.union(Set({ ...xOrg, ev: ev }, { ...xAdmin, ev: ev }))) else Set()
    val fromB = if (onboarded) Set("B0", "B1", "B2").filter(k => retiredAt.get(k) <= now)
      .fold(Set(), (s, k) => s.union(evOf(k).map(ev => { ...xMember, ev: ev }))) else Set()
    val jb = idx("B", "B0")
    val fromLostB = if (jb >= 0 and retiredAt.get("B0") <= now)
      Set({ ...creds[jb], key: "X0", key2: "", entry: e, jti: e, iat: t, ev: Endorse({ ac: jb, key: "B0" }) })
      else Set()
    val j = idx("C", "C0")
    val fromC = if (j >= 0 and retiredAt.get("C0") <= now)
      Set({ ...creds[j], key: "X0", entry: e, jti: e, iat: t, ev: Endorse({ ac: j, key: "C0" }) },
          { ...creds[j], key: "X0", role: "admin", entry: e, jti: e, iat: t, ev: Endorse({ ac: j, key: "C0" }) })
      else Set()
    fromA.union(fromB).union(fromLostB).union(fromC).map(c => { ...c, signedAt: now, byIssuer: false })
  }

  action step = any {
    onboard, approveMember, rotate, rotateByRecovery, removeTrustAnchorAdmin, removeOrgAdmin, tick, publish,
    all { Instructions, nondet n = oneOf(instructionChoices.union(Set({ ev: NoEv, target: -1, jti: 0, entry: 0, issuedAt: 0, pos: 0, seenRemovals: 0 })))
      all { n.target >= 0, instruct(n) } },
    { nondet c = oneOf(forgedHolders.union(Set(creds[ACA]))) all { c != creds[ACA], operatorForges(c) } },
    operatorForgesApprover, operatorForgesTaApprover, operatorLogsJunkSuccessor,
    { nondet t = oneOf(0.to(MaxTime))
      nondet c = oneOf(colludedChoices(t).union(Set(creds[ACA])))
      all { t <= now, c != creds[ACA], addCreds([c], seatedAt, retiredAt, Set()) } },
  }

  // --- guarantees ------------------------------------------------------------------------------------------------

  pure def evKey(ev: Ev): str = match ev {
    | ViaLog(k) => k | ViaOrgLog(k) => k | ViaAC(a) => a.key | Endorse(a) => a.key | NoEv => ""
  }
  def needsTaAuthority(c: Cred): bool = c.kind == OrgCred or keyOrg.get(evKey(c.ev)) == TA

  /// noMemberWithoutOrgAdminPasskey: every member credential that verifies carries a real passkey assertion by
  /// someone other than the operator. The operator alone, with every signing key, makes no member credential
  /// verify.
  invariant noMemberWithoutOrgAdminPasskey = verified.forall(i =>
    creds[i].kind == MemberCred implies (not(creds[i].forged) and evKey(creds[i].ev) != "X0"))

  /// noOrganisationWithoutTrustAnchorPasskey: every organisation credential that verifies was approved by a trust
  /// anchor admin passkey, never forged by the operator alone.
  invariant noOrganisationWithoutTrustAnchorPasskey = verified.forall(i =>
    creds[i].kind == OrgCred implies (not(creds[i].forged) and keyOrg.get(evKey(creds[i].ev)) == TA))

  /// trustAnchorAuthorityNeedsActiveAdmin: every verified credential that needs trust anchor authority and that
  /// the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the
  /// credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the
  /// operator's signing keys.
  invariant trustAnchorAuthorityNeedsActiveAdmin = verified.forall(i =>
    (needsTaAuthority(creds[i]) and not(creds[i].byIssuer)) implies active(evKey(creds[i].ev), creds[i].iat))

  /// endorsementChangesOnlyKeysAndStatus: a verified credential approved by an endorsement equals its approver
  /// credential in everything but the passkeys, the CRSet entry, `iat` and `jti`.
  invariant endorsementChangesOnlyKeysAndStatus = verified.forall(i => match creds[i].ev {
    | Endorse(e) => {
      val ac = creds[e.ac]
      ac.kind == creds[i].kind and ac.iss == creds[i].iss and ac.sub == creds[i].sub and ac.org == creds[i].org and
        ac.role == creds[i].role and ac.exp == creds[i].exp
    }
    | _ => true
  })

  /// instructionNeedsAuthority: an accepted revocation instruction names a credential that is not forged, and its
  /// approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer.
  invariant instructionNeedsAuthority = instrs.indices().forall(n => instrAccepted(instrs[n]) implies {
    val a = instrApprover(instrs[n])
    val t = creds[instrs[n].target]
    not(t.forged) and (taAdmin(a) or (a.org == t.iss and (a.role == "admin" or a.sub == t.sub)))
  })

  /// Residual of §4.3 step 5.2: every verified member credential approved by an organisation admin passkey was
  /// dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's
  /// credential still verifies inside its window).
  val removedOrgAdminApprovesNothingNew = verified.forall(i =>
    (not(creds[i].byIssuer) and creds[i].kind == MemberCred and orgAdminKeys.contains(evKey(creds[i].ev)) and
      (match creds[i].ev { | Endorse(_) => false | _ => true }))
      implies active(evKey(creds[i].ev), creds[i].iat))

  /// Residual of step 7 endorsements: a passkey retired by a rotation endorses nothing dated after the rotation.
  val retiredPasskeyEndorsesNothing = verified.forall(i => match creds[i].ev {
    | Endorse(e) => creds[i].byIssuer or active(e.key, creds[i].iat)
    | _ => true
  })

  /// Residual of back-dating: every verified credential was approved by a passkey active when it really signed.
  val approvalsSignedWhileActive = verified.forall(i => creds[i].byIssuer or active(evKey(creds[i].ev), creds[i].signedAt))

  /// publishedRevocationIsHonoured: no verified credential the issuer did not check is approved through an approver
  /// credential (or endorsed through a predecessor) whose CRSet entry a published snapshot revoked at or before the
  /// credential's `iat`. A revocation, once published, stops that credential's passkeys from approving anything
  /// dated after it.
  val publishedRevocationIsHonoured = verified.forall(i => creds[i].byIssuer or (match creds[i].ev {
    | ViaAC(a) => not(snapshots.indices().exists(s => snapshots[s].at <= creds[i].iat and snapshots[s].revoked.contains(creds[a.ac].entry)))
    | Endorse(a) => not(snapshots.indices().exists(s => snapshots[s].at <= creds[i].iat and snapshots[s].revoked.contains(creds[a.ac].entry)))
    | _ => true
  }))

  /// issuerSignedCredentialsVerify: every credential the honest issuer signed through an approver credential that
  /// verifies, verifies itself. Nothing the operator logs later retires an honest approver credential.
  val issuerSignedCredentialsVerify = creds.indices().forall(i => (creds[i].byIssuer and match creds[i].ev {
    | ViaAC(a) => verified.contains(a.ac)
    | Endorse(a) => verified.contains(a.ac)
    | _ => false
  }) implies verified.contains(i))

  /// An accepted instruction whose signer's passkey was retired after it signed.
  val instructionOutlivesSigner = instrs.indices().exists(n => instrAccepted(instrs[n]) and
    retiredAt.get(evKey(instrs[n].ev)) <= now)

  /// O1's admin replaced a lost passkey through their recovery passkey: the successor verifies.
  val adminRotatedByRecoveryPasskey = verified.exists(i => creds[i].sub == "B" and creds[i].key == "B1" and
    (match creds[i].ev { | Endorse(e) => e.key == "B2" | _ => false }))
  /// O1's admin is removed, their entry revoked (and published, with a CRSet), while their member still verifies.
  val orgAdminRemoved = onboarded and retiredAt.get(bCur) <= now and verifiedHolder("C", "C0") and
    revokedEntries.contains(creds[idx("B", bCur)].entry) and
    (not(Crset) or snapshots.indices().exists(s => snapshots[s].revoked.contains(creds[idx("B", bCur)].entry)))

  // --- observations ----------------------------------------------------------------------------------------------

  def verifiedHolder(sub: str, key: str): bool = verified.exists(i => creds[i].sub == sub and creds[i].key == key)

  /// O1 is onboarded: its organisation credential and its first admin's credential verify.
  observation anOrganisationIsOnboarded = verifiedHolder("B", "B0") and verified.exists(i => creds[i].sub == "O1")
  /// A member approved by their organisation's admin verifies.
  observation aMemberIsApproved = verifiedHolder("C", "C0")
  /// A member's rotated passkey verifies and the predecessor's entry is revoked.
  observation aPasskeyIsRotated = verifiedHolder("C", "C1") and revokedEntries.size() > 0
  /// A holder revokes their own credential.
  observation aHolderRevokes = instrs.indices().exists(n => instrAccepted(instrs[n]) and instrApprover(instrs[n]).sub == creds[instrs[n].target].sub)
  /// An admin of another organisation is refused.
  observation anotherOrganisationIsRefused =
    instrs.indices().exists(n => evKey(instrs[n].ev) == "D0" and creds[instrs[n].target].iss == "O1" and not(instrAccepted(instrs[n])))
}

/// #18's head (82c4c76): trust anchor authority through an approver credential, no instruction rules.
module chainAt82c4c76 {
  import chain(TaViaCredential = true, InstructionRules = "None", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*
}

/// 2.0.0: instruction authority and a verified target; trust anchor authority still through an approver
/// credential.
module chainV200 {
  import chain(TaViaCredential = true, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*
}

/// 2.0.0 without verifying the instruction's target.
module chainV200NoTargetCheck {
  import chain(TaViaCredential = true, InstructionRules = "AuthorityOnly", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*
}

/// Both fixes (recovery keys or not): trust anchor authority only through the key log.
module chainDesign {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*
}

/// The fix plus a key log per organisation: organisation admins approve only through it.
module chainDesignOrgLogs {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*
}

// --- the combined design ------------------------------------------------------------------------------------------

/// Combined design, minimal: `chainDesign` with recovery passkeys, seen by a pinned verifier.
module chainCombinedMinimal {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Current", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Combined design, minimal, seen by a fresh verifier.
module chainCombinedFresh {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Combined design + per-organisation key logs.
module chainCombinedOrgLogs {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Current", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Combined design + CRSet checks of approver credentials, published on a cadence, pinned verifier.
module chainCombinedCrset {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Current", Crset = true,
               CrsetPinning = true, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control: `chainCombinedCrset` without CRSet pinning.
module chainCombinedCrsetNoPinning {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Current", Crset = true,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// `chainCombinedCrset` seen by a fresh verifier.
module chainCombinedCrsetFresh {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Combined design + witness, fresh verifier.
module chainCombinedWitness {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Combined design, full: organisation logs, CRSet on a cadence with pinning, witness; fresh verifier.
module chainCombinedFull {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control: `chainCombinedFull` without the witness.
module chainCombinedFullNoWitness {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Witness and rule (a): a witnessed successor retires its predecessor.
module chainCombinedSuccessorRule {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Witness and rules (a) and (b): witnessed successors and witnessed removals retire approver credentials.
module chainCombinedRules {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control: rules (a) and (b) without the witness; the operator keeps the credential log.
module chainCombinedRulesNoWitness {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Combined design, full, with the rules: organisation logs, a CRSet on a cadence, the witness, rules (a) and (b).
module chainCombinedFullRules {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control: the verifier trusts an embedded approver credential without verifying its chain.
module chainUnverifiedApprover {
  import chain(TaViaCredential = true, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = false,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control: the witness and rule (b) without rule (a).
module chainCombinedRemovalRuleOnly {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = true).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control: `chainCombinedRules` with rule (a) counting a successor whose chain does not verify.
module chainCombinedJunkSuccessor {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = false, WitnessedRemovals = true).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// `chainCombinedRules` with revocation instructions and member rotation, at most 7 credentials, clock 0 to 1.
module chainCombinedRulesInstructions {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2,
               MaxCreds = 7, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = true, MemberRotation = true, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
  /// An instruction stays accepted after its signer's passkey is retired.
  observation anInstructionOutlivesItsSigner = instructionOutlivesSigner
}
