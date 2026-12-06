/// Evidence chains and instructions of docs/specs/passkey-evidence.md §4.3: who may approve which credential, the
/// approver credential window (step 5.2), trust anchor authority (step 7), endorsements and revocation
/// instructions. Spec roles only: the issuer (which signs with the tenant keys and, when honest, performs its
/// duties), the operator (the same keys without the duties, §1), approvers and holders with passkeys, and the
/// verifier.
///
/// The trust anchor key log is taken as the honest timeline of its admin keys: `keylog.qnt` checks when that holds.
/// A per-organisation key log (`OrgLogs`) is taken the same way. Passkeys are names; a passkey assertion exists
/// only when its holder made it, and `signedAt` records when.
module chain {
  type Kind = OrgCred | MemberCred
  /// The evidence of a credential or instruction: a trust anchor key log passkey (step 5.1), an organisation key
  /// log passkey (`OrgLogs` only), a passkey of an embedded approver credential (step 5.2), an endorsement by the
  /// holder's own passkey under their previous credential, or no valid assertion.
  type Ev = ViaLog(str) | ViaOrgLog(str) | ViaAC({ ac: int, key: str }) | Endorse({ ac: int, key: str }) | NoEv
  type Cred = {
    kind: Kind, iss: str, sub: str, org: str, role: str, key: str, entry: int, jti: int, iat: int, exp: int, ev: Ev,
    signedAt: int, forged: bool, byIssuer: bool,
  }
  type Instr = { ev: Ev, target: int, jti: int, entry: int, issuedAt: int }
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

  def active(k: str, t: int): bool = seatedAt.get(k) <= t and t < retiredAt.get(k)
  val keyOrg = Map("A0" -> TA, "B0" -> "O1", "D0" -> "O2", "C0" -> "O1", "C1" -> "O1", "X0" -> "OX")
  val keyOwner = Map("A0" -> "A", "B0" -> "B", "D0" -> "D", "C0" -> "C", "C1" -> "C", "X0" -> "X")

  // --- the verifier ----------------------------------------------------------------------------------------------

  /// The approver evidence `ev` names at anchor time `t`, given the credentials verified so far.
  def approverOf(ev: Ev, t: int, v: Set[int]): Approver = match ev {
    | ViaLog(k) => if (keyOrg.get(k) == TA and active(k, t)) { sub: keyOwner.get(k), org: TA, role: "admin", viaLog: true, ok: true } else NoAuthority
    | ViaOrgLog(k) =>
      if (OrgLogs and keyOrg.get(k) != TA and active(k, t) and (k == "B0" or k == "D0"))
        { sub: keyOwner.get(k), org: keyOrg.get(k), role: "admin", viaLog: true, ok: true }
      else NoAuthority
    | ViaAC(a) => acApprover(a.ac, a.key, t, v)
    | Endorse(a) => acApprover(a.ac, a.key, t, v)
    | NoEv => NoAuthority
  }

  /// Step 5.2: a verified member credential whose window holds `t` and which lists `k`.
  def acApprover(j: int, k: str, t: int, v: Set[int]): Approver =
    if (v.contains(j) and creds[j].kind == MemberCred and creds[j].iat <= t and t <= creds[j].exp and creds[j].key == k)
      { sub: creds[j].sub, org: creds[j].org, role: creds[j].role, viaLog: false, ok: true }
    else NoAuthority

  /// Trust anchor admin, step 7.
  def taAdmin(a: Approver): bool = a.ok and a.role == "admin" and a.org == TA and (a.viaLog or TaViaCredential)

  /// Step 7 for credential `c` approved by `a` with evidence `ev`.
  def authorised(c: Cred, a: Approver, ev: Ev, v: Set[int]): bool = a.ok and match ev {
    | Endorse(e) => {
      val ac = creds[e.ac]
      c.kind == MemberCred and a.sub == c.sub and a.org == c.org and a.role == c.role and
        ac.iss == c.iss and ac.exp == c.exp and ac.kind == c.kind
    }
    | ViaAC(_) =>
      // With organisation key logs, an approver credential gives no organisation admin authority.
      (not(OrgLogs) or a.org == TA) and memberRule(c, a)
    | _ => memberRule(c, a)
  }

  def memberRule(c: Cred, a: Approver): bool =
    if (c.kind == OrgCred) c.iss == TA and taAdmin(a)
    else c.iss == c.org and a.role == "admin" and
      (if (c.org == TA) taAdmin(a) else a.org == c.org or (taAdmin(a) and c.role == "admin"))

  def localOk(i: int, v: Set[int]): bool = {
    val c = creds[i]
    authorised(c, approverOf(c.ev, c.iat, v), c.ev, v)
  }

  /// The credentials whose chain verifies (steps 1 to 8), as a fixpoint over the chain depth.
  val verified: Set[int] = 1.to(MaxCreds).fold(Set(), (v, _) => creds.indices().filter(i => localOk(i, v)))

  /// §4.3 for an instruction under `InstructionRules`.
  def instrApprover(n: Instr): Approver = approverOf(n.ev, n.issuedAt, verified)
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
    { kind: MemberCred, iss: iss, sub: sub, org: iss, role: role, key: key, entry: entry, jti: jti, iat: t, exp: t + v,
      ev: ev, signedAt: t, forged: false, byIssuer: true }

  // --- actions ---------------------------------------------------------------------------------------------------

  action init = all {
    now' = 0,
    creds' = [
      member(TA, "A", "admin", "A0", 0, 0, 0, Validity, ViaLog("A0")),
      { kind: OrgCred, iss: TA, sub: "O2", org: "O2", role: "", key: "", entry: 1, jti: 1, iat: 0, exp: Validity,
        ev: ViaLog("A0"), signedAt: 0, forged: false, byIssuer: true },
      member("O2", "D", "admin", "D0", 2, 2, 0, Validity, ViaLog("A0")),
    ],
    instrs' = [],
    seatedAt' = Map("A0" -> 0, "D0" -> 0, "B0" -> Never, "C0" -> Never, "C1" -> Never, "X0" -> Never),
    retiredAt' = Map("A0" -> Never, "D0" -> Never, "B0" -> Never, "C0" -> Never, "C1" -> Never, "X0" -> Never),
    nextEntry' = 3,
    revokedEntries' = Set(),
    operatorMoves' = 0,
  }

  def idx(sub: str, key: str): int = creds.indices().fold(-1, (r, i) =>
    if (not(creds[i].forged) and creds[i].sub == sub and creds[i].key == key and creds[i].kind == MemberCred) i else r)
  val onboarded = idx("B", "B0") >= 0

  pure def byOperator(cs: List[Cred]): bool = cs.indices().exists(i => not(cs[i].byIssuer))

  action addCreds(cs: List[Cred], seat: str -> int, retire: str -> int, revoke: Set[int]): bool = all {
    creds.length() + cs.length() <= MaxCreds,
    not(byOperator(cs)) or operatorMoves < MaxOperatorMoves,
    creds' = creds.concat(cs), seatedAt' = seat, retiredAt' = retire, nextEntry' = nextEntry + cs.length(),
    revokedEntries' = revokedEntries.union(revoke), now' = now, instrs' = instrs,
    operatorMoves' = operatorMoves + (if (byOperator(cs)) 1 else 0),
  }

  /// A trust anchor admin approves the organisation credential of O1 and the member credential of its first
  /// admin B (step 7: a trust anchor admin seats an organisation's admins); the issuer signs both.
  action onboard = all {
    not(onboarded), issuerChecksApproverStatus("A0"),
    val e = issuerAllocatesFreshEntry
    addCreds([
      { kind: OrgCred, iss: TA, sub: "O1", org: "O1", role: "", key: "", entry: e, jti: e, iat: issuerStampsNow,
        exp: now + Validity, ev: ViaLog("A0"), signedAt: now, forged: false, byIssuer: true },
      member("O1", "B", "admin", "B0", e + 1, e + 1, issuerStampsNow, Validity, ViaLog("A0")),
    ], seatedAt.set("B0", now), retiredAt, Set()),
  }

  /// O1's admin approves member C's credential, through B's approver credential, or with `OrgLogs` through O1's
  /// key log.
  action approveMember = all {
    onboarded, idx("C", "C0") < 0, issuerChecksApproverStatus("B0"),
    val e = issuerAllocatesFreshEntry
    addCreds([member("O1", "C", "member", "C0", e, e, issuerStampsNow, Validity,
                     if (OrgLogs) ViaOrgLog("B0") else ViaAC({ ac: idx("B", "B0"), key: "B0" }))],
             seatedAt.set("C0", now), retiredAt, Set()),
  }

  /// C replaces passkey C0 by C1 with an endorsement (step 7): the issuer reissues the credential with a fresh
  /// CRSet entry and revokes the predecessor's entry.
  action rotate = all {
    idx("C", "C0") >= 0, idx("C", "C1") < 0, issuerChecksApproverStatus("C0"),
    val j = idx("C", "C0")
    val e = issuerAllocatesFreshEntry
    addCreds([{ ...creds[j], key: "C1", entry: e, jti: e, iat: issuerStampsNow, signedAt: now,
                ev: Endorse({ ac: j, key: "C0" }) }],
             seatedAt.set("C1", now), retiredAt.set("C0", now), Set(creds[j].entry)),
  }

  /// The trust anchor admin is removed (revoked or demoted in the key log).
  action removeTrustAnchorAdmin = all {
    retiredAt.get("A0") == Never, addCreds([], seatedAt, retiredAt.set("A0", now), Set(creds[ACA].entry)),
  }

  /// O1's admin is removed: their credential's entry is revoked (and, with `OrgLogs`, the removal logged).
  action removeOrgAdmin = all {
    onboarded, retiredAt.get("B0") == Never,
    addCreds([], seatedAt, retiredAt.set("B0", now), Set(creds[idx("B", "B0")].entry)),
  }

  /// Someone holding an active passkey signs an instruction to revoke the credential `target` shows.
  action instruct(n: Instr): bool = all {
    instrs.length() < 1,
    instrs' = instrs.append(n),
    now' = now, creds' = creds, seatedAt' = seatedAt, retiredAt' = retiredAt, nextEntry' = nextEntry,
    revokedEntries' = revokedEntries, operatorMoves' = operatorMoves,
  }

  def evOf(k: str): Set[Ev] =
    if (k == "A0") Set(ViaLog("A0"), ViaAC({ ac: ACA, key: "A0" }))
    else if (k == "B0" or k == "D0") Set(ViaOrgLog(k), ViaAC({ ac: idx(keyOwner.get(k), k), key: k }))
    else Set(ViaAC({ ac: idx("C", k), key: k }))

  /// The instructions people with an active passkey can sign now, for every member credential shown as target.
  val instructionChoices: Set[Instr] =
    Set("A0", "B0", "C0", "C1", "D0").filter(k => active(k, now)).fold(Set(), (acc, k) =>
      acc.union(evOf(k).fold(Set(), (s, ev) => s.union(
        creds.indices().filter(t => creds[t].kind == MemberCred and t != ACA)
          .map(t => { ev: ev, target: t, jti: creds[t].jti, entry: creds[t].entry, issuedAt: now })
      )))
    )

  /// The clock advances.
  action tick = all {
    now < MaxTime, now' = now + 1,
    creds' = creds, instrs' = instrs, seatedAt' = seatedAt, retiredAt' = retiredAt, nextEntry' = nextEntry,
    revokedEntries' = revokedEntries, operatorMoves' = operatorMoves,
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

  /// The credentials a passkey whose holder no longer speaks for its role can still be made to approve, with an
  /// `iat` of the operator's choice: the issuer duties are skipped.
  def colludedChoices(t: int): Set[Cred] = {
    val e = nextEntry
    val xMember = member("O1", "X", "member", "X0", e, e, t, Validity, NoEv)
    val xAdmin = member("O1", "X", "admin", "X0", e, e, t, Validity, NoEv)
    val xOrg = { kind: OrgCred, iss: TA, sub: "OX", org: "OX", role: "", key: "", entry: e, jti: e, iat: t,
                 exp: t + Validity, ev: NoEv, signedAt: now, forged: false, byIssuer: false }
    val fromA = if (retiredAt.get("A0") <= now) evOf("A0").fold(Set(), (s, ev) => s.union(Set({ ...xOrg, ev: ev }, { ...xAdmin, ev: ev }))) else Set()
    val fromB = if (onboarded and retiredAt.get("B0") <= now) evOf("B0").map(ev => { ...xMember, ev: ev }) else Set()
    val j = idx("C", "C0")
    val fromC = if (j >= 0 and retiredAt.get("C0") <= now)
      Set({ ...creds[j], key: "X0", entry: e, jti: e, iat: t, ev: Endorse({ ac: j, key: "C0" }) },
          { ...creds[j], key: "X0", role: "admin", entry: e, jti: e, iat: t, ev: Endorse({ ac: j, key: "C0" }) })
      else Set()
    fromA.union(fromB).union(fromC).map(c => { ...c, signedAt: now, byIssuer: false })
  }

  action step = any {
    onboard, approveMember, rotate, removeTrustAnchorAdmin, removeOrgAdmin, tick,
    { nondet n = oneOf(instructionChoices.union(Set({ ev: NoEv, target: -1, jti: 0, entry: 0, issuedAt: 0 })))
      all { n.target >= 0, instruct(n) } },
    { nondet c = oneOf(forgedHolders.union(Set(creds[ACA]))) all { c != creds[ACA], operatorForges(c) } },
    operatorForgesApprover,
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
    (not(creds[i].byIssuer) and creds[i].kind == MemberCred and Set("B0", "D0").contains(evKey(creds[i].ev)) and
      (match creds[i].ev { | Endorse(_) => false | _ => true }))
      implies active(evKey(creds[i].ev), creds[i].iat))

  /// Residual of step 7 endorsements: a passkey retired by a rotation endorses nothing dated after the rotation.
  val retiredPasskeyEndorsesNothing = verified.forall(i => match creds[i].ev {
    | Endorse(e) => creds[i].byIssuer or active(e.key, creds[i].iat)
    | _ => true
  })

  /// Residual of back-dating: every verified credential was approved by a passkey active when it really signed.
  val approvalsSignedWhileActive = verified.forall(i => creds[i].byIssuer or active(evKey(creds[i].ev), creds[i].signedAt))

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
  import chain(TaViaCredential = true, InstructionRules = "None", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1).*
}

/// 2.0.0: instruction authority and a verified target; trust anchor authority still through an approver
/// credential.
module chainV200 {
  import chain(TaViaCredential = true, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1).*
}

/// 2.0.0 without verifying the instruction's target.
module chainV200NoTargetCheck {
  import chain(TaViaCredential = true, InstructionRules = "AuthorityOnly", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1).*
}

/// Both fixes (recovery keys or not): trust anchor authority only through the key log.
module chainDesign {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1).*
}

/// The fix plus a key log per organisation: organisation admins approve only through it.
module chainDesignOrgLogs {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1).*
}
