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
  /// `co` is the passkey of a second trust anchor admin who cosigns (`TaQuorum` 2), or "". `spoke` is the ground
  /// truth no verifier sees: whether the approving passkey spoke for its holder's role at the moment it signed. The
  /// model records it with `SignedRemovals`; without, it is true for what the issuer checked and false otherwise.
  type Cred = {
    kind: Kind, iss: str, sub: str, org: str, role: str, key: str, key2: str, entry: int, jti: int, iat: int, exp: int,
    ev: Ev, co: str, signedAt: int, forged: bool, byIssuer: bool, spoke: bool,
  }
  /// An instruction; with a witness, `pos` is its position in the witnessed credential log and `seenRemovals` the
  /// number of removals the witness logged before it (both 0 without a witness, where no rule reads them).
  /// `signedAt` is when its passkey really signed, which a witness records; `spoke` is the ground truth as in `Cred`.
  type Instr = {
    ev: Ev, target: int, jti: int, entry: int, issuedAt: int, signedAt: int, pos: int, seenRemovals: int, spoke: bool,
  }
  /// What the verifier has established so far: the credentials whose chain verifies and the instructions it accepts.
  type Known = { v: Set[int], ra: Set[int] }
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
  /// World: whether a removal is a revocation instruction someone signs and the witness logs, with an effect: the
  /// issuer revokes the entry and the passkeys of the credential stop speaking for its holder. Rule (b) then reads
  /// the logged instructions, for every credential and not only an admin's.
  const SignedRemovals: bool
  /// Rule: whether rule (b) and rule (c) count only an instruction the verifier accepts (§4.3 for instructions).
  const RemovalMustVerify: bool
  /// Rule: what decides, with a witness, whether a trust anchor admin signed before their removal. `Witness`: the
  /// witness's order. `Timestamp`: the timestamps, and a removal counts from its own instant on.
  /// `TimestampInclusive`: the timestamps, and a passkey still counts at the instant of its removal.
  const WitnessOrder: str
  /// The most instructions with `SignedRemovals`.
  const MaxInstrs: int
  /// World: whether O1 has a second admin E, seated by its first.
  const SecondAdmin: bool
  /// World: whether a trust anchor admin offboards O1 by revoking its organisation credential.
  const Offboarding: bool
  /// Rule (c): a witnessed removal of an organisation credential retires the approver credentials and key log
  /// passkeys of that organisation. The verifier rejects an approval or endorsement through them that the witness
  /// logged after it.
  const OrgRemovalRetires: bool
  /// World: whether an approver renews a credential that reached the end of its validity.
  const Renewals: bool
  /// Attacker: the passkeys of current role holders that sign what the operator shows them: misled by the approval
  /// screen or a batch, stolen and not yet replaced, or disloyal.
  const Insiders: Set[str]
  /// Attacker: whether a passkey the operator can use also approves an admin credential of O1 for the operator's
  /// passkey, through which the operator's passkey approves a member.
  const OperatorSeatsAdmins: bool
  /// Candidate rule: how many trust anchor admins approve an organisation credential or an organisation admin's
  /// seat: 1 (2.0.0) or 2 (a second admin cosigns).
  const TaQuorum: int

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
  /// The removals the witness logged outside the instructions: credential `ac`, when the credential log held `pos`
  /// credentials and `nInstr` instructions.
  var removals: List[{ ac: int, pos: int, nInstr: int }]

  def active(k: str, t: int): bool = seatedAt.get(k) <= t and t < retiredAt.get(k)
  /// Passkey `k` speaks for its holder's role at `t`: seated, not removed, and, for a passkey an approver credential
  /// lists, some credential the issuer signed for it is in force. (if/else: TLC makes a successor per true disjunct.)
  def speaks(k: str, t: int): bool =
    if (not(active(k, t))) false
    else if (keyOrg.get(k) == TA) true
    else creds.indices().filter(i => creds[i].byIssuer and creds[i].kind == MemberCred and
      (creds[i].key == k or creds[i].key2 == k) and creds[i].iat <= t and t <= creds[i].exp).size() > 0
  val keyOrg = Map("A0" -> TA, "B0" -> "O1", "B1" -> "O1", "B2" -> "O1", "D0" -> "O2", "C0" -> "O1", "C1" -> "O1",
                   "X0" -> "OX", "E0" -> "O1", "G0" -> TA)
  val keyOwner = Map("A0" -> "A", "B0" -> "B", "B1" -> "B", "B2" -> "B", "D0" -> "D", "C0" -> "C", "C1" -> "C",
                     "X0" -> "X", "E0" -> "E", "G0" -> "G")
  val orgAdminKeys = Set("B0", "B1", "B2", "D0", "E0")

  /// The passkey that signed evidence `ev`, or "".
  pure def evKey(ev: Ev): str = match ev {
    | ViaLog(k) => k | ViaOrgLog(k) => k | ViaAC(a) => a.key | Endorse(a) => a.key | NoEv => ""
  }

  /// When the verifier sees passkey `k` leave its key log: at its removal if it can see the honest log, never if
  /// the operator can withhold the removal from it.
  def logRetired(k: str): int =
    if (LogView == "Honest" or Witness or Verifier == "Current") retiredAt.get(k) else Never
  def logActive(k: str, t: int): bool = seatedAt.get(k) <= t and t < logRetired(k)
  /// The witness logged the removal of trust anchor passkey `k` before position `pos` of the credential log and
  /// before the instruction that `nRem` instructions precede. Only A0 is ever removed.
  def taRemovedBefore(k: str, pos: int, nRem: int): bool =
    k == "A0" and removals.indices().exists(r => removals[r].ac == ACA and removals[r].pos <= pos and removals[r].nInstr <= nRem)
  /// Trust anchor passkey `k` approves at `t` what the witness logged at `pos` after `nRem` instructions.
  def logActiveAt(k: str, t: int, pos: int, nRem: int): bool =
    if (Witness and WitnessOrder == "Witness") seatedAt.get(k) <= t and not(taRemovedBefore(k, pos, nRem))
    else if (Witness and WitnessOrder == "TimestampInclusive") seatedAt.get(k) <= t and t <= logRetired(k)
    else logActive(k, t)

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
  /// With `SignedRemovals` the removals are the logged instructions, of which `ra` are accepted. An instruction
  /// names a credential by `jti` and CRSet entry, whatever credential its signer was shown.
  def retiredBefore(j: int, v: Set[int], ra: Set[int], pos: int, nRem: int): bool =
    Witness and (
      (SuccessorRetires and creds.indices().exists(s => s < pos and (v.contains(s) or not(SuccessorMustVerify)) and
        (match creds[s].ev { | Endorse(e) => e.ac == j | _ => false }))) or
      (WitnessedRemovals and (
        if (SignedRemovals) instrs.indices().exists(r => r < nRem and instrs[r].jti == creds[j].jti and
          instrs[r].entry == creds[j].entry and instrs[r].pos <= pos and (ra.contains(r) or not(RemovalMustVerify)))
        else removals.indices().exists(r => r < nRem and removals[r].ac == j and removals[r].pos <= pos)))
    )

  /// Rule (c): the witness logged a removal of the organisation credential of `org` at or before position `pos`,
  /// among the first `nRem` instructions.
  def orgRemovedBefore(org: str, ra: Set[int], pos: int, nRem: int): bool =
    Witness and OrgRemovalRetires and instrs.indices().exists(r => r < nRem and instrs[r].pos <= pos and
      (ra.contains(r) or not(RemovalMustVerify)) and creds[instrs[r].target].kind == OrgCred and
      creds[instrs[r].target].sub == org)

  /// How many removals the witness has logged.
  val removalCount = if (SignedRemovals) instrs.length() else removals.length()

  // --- the verifier ----------------------------------------------------------------------------------------------

  /// The approver evidence `ev` names at anchor time `t`, given the credentials verified so far.
  def approverOf(ev: Ev, t: int, v: Set[int], ra: Set[int], pos: int, nRem: int): Approver = match ev {
    | ViaLog(k) => if (keyOrg.get(k) == TA and logActiveAt(k, t, pos, nRem)) { sub: keyOwner.get(k), org: TA, role: "admin", viaLog: true, ok: true } else NoAuthority
    | ViaOrgLog(k) =>
      if (OrgLogs and keyOrg.get(k) != TA and logActive(k, t) and orgAdminKeys.contains(k) and
          not(orgRemovedBefore(keyOrg.get(k), ra, pos, nRem)))
        { sub: keyOwner.get(k), org: keyOrg.get(k), role: "admin", viaLog: true, ok: true }
      else NoAuthority
    | ViaAC(a) => acApprover(a.ac, a.key, t, v, ra, pos, nRem)
    | Endorse(a) => acApprover(a.ac, a.key, t, v, ra, pos, nRem)
    | NoEv => NoAuthority
  }

  /// Step 5.2: a member credential, verified itself, whose window holds `t`, which lists `k`, whose CRSet entry the
  /// verifier does not know as revoked at `t`, and which rules (a), (b) and (c) do not retire.
  def acApprover(j: int, k: str, t: int, v: Set[int], ra: Set[int], pos: int, nRem: int): Approver =
    if ((v.contains(j) or not(VerifyApproverChain)) and j >= 0 and creds[j].kind == MemberCred and creds[j].iat <= t and t <= creds[j].exp and
        (creds[j].key == k or (k != "" and creds[j].key2 == k)) and not(revokedFor(creds[j].entry, t)) and
        not(retiredBefore(j, v, ra, pos, nRem)) and not(orgRemovedBefore(creds[j].org, ra, pos, nRem)))
      { sub: creds[j].sub, org: creds[j].org, role: creds[j].role, viaLog: false, ok: true }
    else NoAuthority

  /// Trust anchor admin, step 7.
  def taAdmin(a: Approver): bool = a.ok and a.role == "admin" and a.org == TA and (a.viaLog or TaViaCredential)

  /// Step 7 for credential `c` approved by `a` with evidence `ev`, at anchor time `t`.
  def authorised(c: Cred, a: Approver, ev: Ev, v: Set[int], t: int): bool = a.ok and match ev {
    | Endorse(e) => c.kind == MemberCred and sameButKeysAndStatus(creds[e.ac], c)
    | ViaAC(_) =>
      (not(OrgLogs) or a.org == TA) and memberRule(c, a, t)
    | _ => memberRule(c, a, t)
  }

  /// With `TaQuorum` 2, a second trust anchor admin, active in the key log at `t`, cosigns what a trust anchor admin
  /// approves outside the trust anchor's own organisation. The co-signer G0 is never removed, so `logActive` and
  /// `logActiveAt` agree on it. Removing a co-signer, and the witness order for it, is not modelled.
  def cosigned(c: Cred, a: Approver, t: int): bool =
    TaQuorum < 2 or (c.co != "" and keyOrg.get(c.co) == TA and logActive(c.co, t) and keyOwner.get(c.co) != a.sub)

  /// §4.3 step 7: an endorsed credential equals its approver credential in every field but the passkeys, `iat`,
  /// `jti`, the evidence and the CRSet entry.
  pure def sameButKeysAndStatus(ac: Cred, c: Cred): bool =
    ac.kind == c.kind and ac.iss == c.iss and ac.sub == c.sub and ac.org == c.org and ac.role == c.role and ac.exp == c.exp

  def memberRule(c: Cred, a: Approver, t: int): bool =
    if (c.kind == OrgCred) c.iss == TA and taAdmin(a) and cosigned(c, a, t)
    else c.iss == c.org and a.role == "admin" and
      (if (c.org == TA) taAdmin(a) else a.org == c.org or (taAdmin(a) and c.role == "admin" and cosigned(c, a, t)))

  def localOk(i: int, k: Known): bool = {
    val c = creds[i]
    anchors(c).forall(t => authorised(c, approverOf(c.ev, t, k.v, k.ra, i, removalCount), c.ev, k.v, t))
  }

  /// The times the verifier checks the approval of an instruction at: `issuedAt`, and with a witness and
  /// `SignedRemovals` the witnessed signing time.
  def instrAnchors(n: Instr): Set[int] = if (Witness and SignedRemovals) Set(n.issuedAt, n.signedAt) else Set(n.issuedAt)

  /// §4.3 for an instruction under `InstructionRules`, at its witnessed position, given what is established so far.
  def instrOk(n: Instr, k: Known): bool = {
    val t = creds[n.target]
    (match n.ev { | Endorse(_) => false | _ => true }) and instrAnchors(n).forall(at => {
      val a = approverOf(n.ev, at, k.v, k.ra, n.pos, n.seenRemovals)
      a.ok and (
        if (InstructionRules == "None") true
        else t.jti == n.jti and t.entry == n.entry and
          (InstructionRules == "AuthorityOnly" or k.v.contains(n.target)) and
          (taAdmin(a) or (a.org == t.iss and (a.role == "admin" or a.sub == t.sub)))
      )
    })
  }

  /// The credentials whose chain verifies (steps 1 to 8) and the instructions the verifier accepts. A credential
  /// and an instruction depend only on what the witness logged before them, so one round per logged item, in any
  /// order, reaches the answer.
  val known: Known = 1.to(MaxCreds + (if (SignedRemovals) MaxInstrs else 0)).fold({ v: Set(), ra: Set() }, (k, _) => {
    v: creds.indices().filter(i => localOk(i, k)),
    ra: if (SignedRemovals) instrs.indices().filter(r => instrOk(instrs[r], k)) else Set(),
  })
  val verified: Set[int] = known.v

  def instrApprover(n: Instr): Approver = approverOf(n.ev, n.issuedAt, known.v, known.ra, n.pos, n.seenRemovals)
  def instrAccepted(n: Instr): bool = instrOk(n, known)

  // --- the honest issuer's duties ---------------------------------------------------------------------------------

  /// Issuer duty (§4.3 "Before signing"): every approver credential in the chain is unrevoked, so its passkey
  /// still speaks for its role.
  def issuerChecksApproverStatus(k: str): bool = speaks(k, now)
  /// Ground truth: the passkey that signs evidence `ev` speaks for its holder's role now.
  def speaksNow(ev: Ev): bool = if (evKey(ev) == "") false else speaks(evKey(ev), now)
  /// Issuer duty (§4.3 step 7): a reissued credential gets a CRSet entry nobody holds.
  val issuerAllocatesFreshEntry = nextEntry
  /// Issuer duty: `iat` is the time of signing.
  val issuerStampsNow = now

  pure def member(iss: str, sub: str, role: str, key: str, entry: int, jti: int, t: int, v: int, ev: Ev): Cred =
    { kind: MemberCred, iss: iss, sub: sub, org: iss, role: role, key: key, key2: "", entry: entry, jti: jti, iat: t, exp: t + v,
      ev: ev, co: "", signedAt: t, forged: false, byIssuer: true, spoke: true }

  // --- actions ---------------------------------------------------------------------------------------------------

  /// The second trust anchor admin's passkey on what the issuer signs with `TaQuorum` 2, or "".
  val secondTaAdmin = if (TaQuorum > 1) "G0" else ""

  action init = all {
    now' = 0,
    creds' = [
      // The trust anchor admin's own credential outlives the clock: its expiry is the key log's matter (keylog.qnt).
      member(TA, "A", "admin", "A0", 0, 0, 0, if (Validity > MaxTime) Validity else MaxTime, ViaLog("A0")),
      { kind: OrgCred, iss: TA, sub: "O2", org: "O2", role: "", key: "", key2: "", entry: 1, jti: 1, iat: 0, exp: Validity,
        ev: ViaLog("A0"), co: secondTaAdmin, signedAt: 0, forged: false, byIssuer: true, spoke: true },
      { ...member("O2", "D", "admin", "D0", 2, 2, 0, Validity, ViaLog("A0")), co: secondTaAdmin },
    ],
    instrs' = [],
    seatedAt' = Map("A0" -> 0, "D0" -> 0, "B0" -> Never, "B1" -> Never, "B2" -> Never, "C0" -> Never, "C1" -> Never,
                    "X0" -> Never, "E0" -> Never, "G0" -> (if (TaQuorum > 1) 0 else Never)),
    retiredAt' = Map("A0" -> Never, "D0" -> Never, "B0" -> Never, "B1" -> Never, "B2" -> Never, "C0" -> Never,
                     "C1" -> Never, "X0" -> Never, "E0" -> Never, "G0" -> Never),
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
        iat: issuerStampsNow, exp: now + Validity, ev: ViaLog("A0"), co: secondTaAdmin, signedAt: now, forged: false, byIssuer: true,
        spoke: true },
      { ...member("O1", "B", "admin", "B0", e + 1, e + 1, issuerStampsNow, Validity, ViaLog("A0")),
        key2: if (RecoveryPasskeys) "B2" else "", co: secondTaAdmin },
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
    retiredAt.get("A0") == Never, creds.length() <= MaxCreds,
    creds' = creds, seatedAt' = seatedAt, retiredAt' = retiredAt.set("A0", now), nextEntry' = nextEntry,
    revokedEntries' = revokedEntries.union(Set(creds[ACA].entry)), instrs' = instrs, now' = now, snapshots' = snapshots,
    operatorMoves' = operatorMoves,
    // The witness cosigns the key log too: it knows where in its order the removal falls.
    removals' = if (SignedRemovals) removals.append({ ac: ACA, pos: creds.length(), nInstr: instrs.length() }) else removals,
  }

  /// O1's admin is removed: their credential's entry is revoked (and, with `OrgLogs`, the removal logged).
  action removeOrgAdmin = all {
    not(SignedRemovals), onboarded, retiredAt.get(bCur) == Never,
    creds' = creds, nextEntry' = nextEntry, instrs' = instrs, now' = now, snapshots' = snapshots,
    operatorMoves' = operatorMoves, seatedAt' = seatedAt,
    retiredAt' = if (RecoveryPasskeys) retiredAt.set(bCur, now).set("B2", now) else retiredAt.set(bCur, now),
    revokedEntries' = revokedEntries.union(Set(creds[idx("B", bCur)].entry)),
    removals' = removals.append({ ac: idx("B", bCur), pos: creds.length(), nInstr: 0 }),
  }

  /// O1's organisation credential, C's passkey in use and O1's second admin's credential.
  val orgCredO1 = creds.indices().fold(-1, (r, i) =>
    if (creds[i].kind == OrgCred and creds[i].sub == "O1" and creds[i].byIssuer) i else r)
  val cCur = if (seatedAt.get("C1") != Never) "C1" else "C0"

  /// The evidence an honest holder of passkey `k` gives: the key log for a trust anchor admin (and, with `OrgLogs`,
  /// an organisation admin), their approver credential otherwise.
  def honestEv(k: str): Ev =
    if (keyOrg.get(k) == TA) ViaLog(k)
    else if (orgAdminKeys.contains(k)) (if (OrgLogs) ViaOrgLog(k) else ViaAC({ ac: listing(keyOwner.get(k), k), key: k }))
    else ViaAC({ ac: idx("C", k), key: k })

  /// The revocations honest people sign: a trust anchor admin removes O1's admin, O1's admin revokes member C, C
  /// revokes their own credential, O1's two admins remove each other, a trust anchor admin offboards O1.
  val honestRevocations: Set[{ k: str, t: int }] =
    Set({ k: "A0", t: idx("B", bCur) }, { k: bCur, t: idx("C", cCur) }, { k: cCur, t: idx("C", cCur) })
      .union(if (SecondAdmin) Set({ k: "E0", t: idx("B", bCur) }, { k: bCur, t: idx("E", "E0") }) else Set())
      .union(if (Offboarding) Set({ k: "A0", t: orgCredO1 }) else Set())

  /// The passkeys that stop speaking for their holder when credential `t` is revoked: the ones it lists, or, for
  /// O1's organisation credential, those of O1's admins.
  def keysEndedBy(t: int): Set[str] =
    if (creds[t].kind == OrgCred) Set("B0", "B1", "B2", "E0").filter(x => seatedAt.get(x) != Never)
    else Set(creds[t].key, creds[t].key2).exclude(Set(""))

  /// The holder of passkey `k` signs an instruction to revoke credential `t` (`SignedRemovals`): the witness logs
  /// it, the issuer revokes the entry, and the credential's passkeys stop speaking for its holder.
  action revokeBy(k: str, t: int): bool = all {
    SignedRemovals, t >= 0, instrs.length() < MaxInstrs, issuerChecksApproverStatus(k),
    not(revokedEntries.contains(creds[t].entry)),
    instrs' = instrs.append({ ev: honestEv(k), target: t, jti: creds[t].jti, entry: creds[t].entry, issuedAt: now,
                              signedAt: now, pos: creds.length(), seenRemovals: instrs.length(), spoke: true }),
    revokedEntries' = revokedEntries.union(Set(creds[t].entry)),
    retiredAt' = keysEndedBy(t).fold(retiredAt, (m, x) => if (m.get(x) == Never) m.set(x, now) else m),
    now' = now, creds' = creds, seatedAt' = seatedAt, nextEntry' = nextEntry, operatorMoves' = operatorMoves,
    snapshots' = snapshots, removals' = removals,
  }

  /// O1's first admin approves the credential of a second admin E (`SecondAdmin`).
  action seatSecondAdmin = all {
    SecondAdmin, onboarded, idx("E", "E0") < 0, issuerChecksApproverStatus(bCur),
    val e = issuerAllocatesFreshEntry
    addCreds([member("O1", "E", "admin", "E0", e, e, issuerStampsNow, Validity, honestEv(bCur))],
             seatedAt.set("E0", now), retiredAt, Set()),
  }

  /// O1's second admin approves member C's credential.
  action approveMemberBySecondAdmin = all {
    SecondAdmin, idx("E", "E0") >= 0, idx("C", "C0") < 0, issuerChecksApproverStatus("E0"),
    val e = issuerAllocatesFreshEntry
    addCreds([member("O1", "C", "member", "C0", e, e, issuerStampsNow, Validity, honestEv("E0"))],
             seatedAt.set("C0", now), retiredAt, Set()),
  }

  /// A trust anchor admin renews the credential of O1's admin once it reached the end of its validity, with the
  /// same passkeys (`Renewals`). An endorsement cannot renew: it keeps `exp` (§4.3 step 7).
  action renewOrgAdmin = all {
    Renewals, onboarded, retiredAt.get(bCur) == Never, issuerChecksApproverStatus("A0"),
    val j = idx("B", bCur)
    val e = issuerAllocatesFreshEntry
    all { creds[j].exp <= now,
          addCreds([{ ...creds[j], entry: e, jti: e, iat: issuerStampsNow, exp: now + Validity, signedAt: now,
                      ev: ViaLog("A0"), co: secondTaAdmin }], seatedAt, retiredAt, Set(creds[j].entry)) },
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
          .map(t => { ev: ev, target: t, jti: creds[t].jti, entry: creds[t].entry, issuedAt: now, signedAt: now,
                      pos: if (Witness) creds.length() else 0, seenRemovals: if (Witness) removals.length() else 0,
                      spoke: true })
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

  /// The operator forges a copy of a member credential that names D as holder, keeping its jti and entry; with
  /// `SignedRemovals` also one that names member C.
  def forgedHolders: Set[Cred] = creds.indices().filter(t => creds[t].kind == MemberCred and not(creds[t].forged))
    .map(t => Set("D").union(if (SignedRemovals) Set("C") else Set())
      .map(h => { ...creds[t], sub: h, ev: NoEv, forged: true, byIssuer: false })).flatten()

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
                      iat: now, exp: now + Validity, ev: ViaAC({ ac: creds.length(), key: "X0" }), co: "", signedAt: now, spoke: false,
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

  /// The operator can make passkey `k` sign: its holder no longer speaks for their role (removed, replaced or
  /// lapsed), or the passkey is an insider's.
  def usable(k: str): bool = retiredAt.get(k) <= now or (seatedAt.get(k) <= now and (Insiders.contains(k) or not(speaks(k, now))))

  /// The admin credential of O1 the operator's passkey holds through a passkey it could use, if it verifies.
  val rogueAdmin = creds.indices().fold(-1, (r, i) =>
    if (not(creds[i].byIssuer) and not(creds[i].forged) and creds[i].sub == "X" and creds[i].role == "admin" and
        creds[i].org == "O1" and creds[i].key == "X0") i else r)

  /// The credentials a passkey the operator can use (`usable`) can be made to approve, with an `iat` of the
  /// operator's choice: the issuer duties are skipped.
  def colludedChoices(t: int): Set[Cred] = {
    val e = nextEntry
    val xMember = member("O1", "X", "member", "X0", e, e, t, Validity, NoEv)
    val xAdmin = member("O1", "X", "admin", "X0", e, e, t, Validity, NoEv)
    val xOrg = { kind: OrgCred, iss: TA, sub: "OX", org: "OX", role: "", key: "", key2: "", entry: e, jti: e, iat: t,
                 exp: t + Validity, ev: NoEv, co: "", signedAt: now, forged: false, byIssuer: false, spoke: false }
    val fromA = if (usable("A0")) evOf("A0").fold(Set(), (s, ev) => s.union(Set({ ...xOrg, ev: ev }, { ...xAdmin, ev: ev }))) else Set()
    val fromB = if (onboarded) Set("B0", "B1", "B2").filter(k => usable(k))
      .fold(Set(), (s, k) => s.union(evOf(k).map(ev => { ...xMember, ev: ev }))) else Set()
    val jb = idx("B", "B0")
    val fromLostB = if (jb >= 0 and usable("B0"))
      Set({ ...creds[jb], key: "X0", key2: "", entry: e, jti: e, iat: t, ev: Endorse({ ac: jb, key: "B0" }) })
      else Set()
    val j = idx("C", "C0")
    val fromC = if (j >= 0 and usable("C0"))
      Set({ ...creds[j], key: "X0", entry: e, jti: e, iat: t, ev: Endorse({ ac: j, key: "C0" }) },
          { ...creds[j], key: "X0", role: "admin", entry: e, jti: e, iat: t, ev: Endorse({ ac: j, key: "C0" }) })
      else Set()
    // A trust anchor passkey the operator can use cosigns with itself: one person is no quorum.
    val sameAdminTwice = if (TaQuorum > 1) fromA.map(c => { ...c, co: "A0" }) else Set()
    // O1's admin passkeys also seat the operator as an admin of O1, whose passkey then approves a member.
    val adminSeats = if (OperatorSeatsAdmins and onboarded) Set("B0", "B1", "B2", "E0").filter(k => usable(k))
      .fold(Set(), (s, k) => s.union(Set({ ...xAdmin, ev: honestEv(k) }))) else Set()
    val throughRogueAdmin = if (OperatorSeatsAdmins and rogueAdmin >= 0)
      Set({ ...member("O1", "Y", "member", "X0", e, e, t, Validity, ViaAC({ ac: rogueAdmin, key: "X0" })) }) else Set()
    // Another organisation's admin passkey approves in O1. D0's credential runs to `Validity`, so with
    // `Validity >= MaxTime` and no insider D0, as in every module of the first review, this set stays empty and those
    // modules keep the steps they had at cf34e9c. `baseline.json` holds their recorded states and verdicts to that.
    val fromOtherOrg = if (usable("D0")) Set({ ...xMember, ev: honestEv("D0") }, { ...xAdmin, ev: honestEv("D0") }) else Set()
    fromA.union(fromB).union(fromLostB).union(fromC).union(sameAdminTwice).union(adminSeats).union(throughRogueAdmin)
      .union(fromOtherOrg)
      .map(c => { ...c, signedAt: now, byIssuer: false, spoke: SignedRemovals and speaksNow(c.ev) })
  }

  /// The instructions the operator can log without the issuer duties (`SignedRemovals`): unsigned, or signed by a
  /// passkey it can use, dated at `t`, for the credentials of O1's admin and of member C, for the copies of them it
  /// forged and, with `Offboarding`, for O1's organisation credential.
  def operatorInstructions(t: int): Set[Instr] = {
    val targets = Set(idx("B", bCur), idx("C", cCur)).union(if (Offboarding) Set(orgCredO1) else Set()).filter(x => x >= 0)
      .union(creds.indices().filter(x => creds[x].forged and creds[x].kind == MemberCred and creds[x].ev == NoEv))
    val evs = Set("A0", "B0", "B1", "B2", "C0", "C1", "D0", "E0").filter(k => seatedAt.get(k) != Never and usable(k))
      .fold(Set(NoEv), (acc, k) => acc.union(Set(honestEv(k))))
    targets.map(x => evs.map(ev => { ev: ev, target: x, jti: creds[x].jti, entry: creds[x].entry, issuedAt: t, signedAt: now,
                                     pos: creds.length(), seenRemovals: instrs.length(),
                                     spoke: speaksNow(ev) })).flatten()
  }

  /// The operator logs an instruction of its own making; nothing else changes.
  action operatorLogsInstruction(n: Instr): bool = all {
    SignedRemovals, instrs.length() < MaxInstrs, operatorMoves < MaxOperatorMoves,
    instrs' = instrs.append(n), operatorMoves' = operatorMoves + 1,
    now' = now, creds' = creds, seatedAt' = seatedAt, retiredAt' = retiredAt, nextEntry' = nextEntry,
    revokedEntries' = revokedEntries, snapshots' = snapshots, removals' = removals,
  }

  /// The operator signs credential `c`, approved by a passkey it could use, and the witness logs it.
  action operatorColludes(c: Cred): bool = addCreds([c], seatedAt, retiredAt, Set())

  val NoInstr: Instr = { ev: NoEv, target: -1, jti: 0, entry: 0, issuedAt: 0, signedAt: 0, pos: 0, seenRemovals: 0, spoke: false }

  action step = any {
    onboard, approveMember, rotate, rotateByRecovery, removeTrustAnchorAdmin, removeOrgAdmin, tick, publish,
    all { Instructions, nondet n = oneOf(instructionChoices.union(Set(NoInstr)))
      all { n.target >= 0, instruct(n) } },
    { nondet c = oneOf(forgedHolders.union(Set(creds[ACA]))) all { c != creds[ACA], operatorForges(c) } },
    operatorForgesApprover, operatorForgesTaApprover, operatorLogsJunkSuccessor,
    { nondet t = oneOf(0.to(MaxTime))
      nondet c = oneOf(colludedChoices(t).union(Set(creds[ACA])))
      all { t <= now, c != creds[ACA], operatorColludes(c) } },
    seatSecondAdmin, approveMemberBySecondAdmin, renewOrgAdmin,
    all { SignedRemovals, nondet r = oneOf(honestRevocations.union(Set({ k: "", t: -1 }))) revokeBy(r.k, r.t) },
    all { SignedRemovals, nondet t = oneOf(0.to(MaxTime)) nondet n = oneOf(operatorInstructions(t).union(Set(NoInstr)))
          all { t <= now, n.target >= 0, operatorLogsInstruction(n) } },
  }

  // --- guarantees ------------------------------------------------------------------------------------------------

  def needsTaAuthority(c: Cred): bool = c.kind == OrgCred or keyOrg.get(evKey(c.ev)) == TA
  /// The organisation of the passkey that approved credential `i`, or "" when nothing signed.
  def approverOrg(i: int): str = if (evKey(creds[i].ev) == "") "" else keyOrg.get(evKey(creds[i].ev))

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

  // --- every verified credential rests on real authority ---------------------------------------------------------

  /// Credential `i` was approved by the operator's passkey under an admin credential that verifies and that the
  /// issuer did not check: the seat a passkey the operator could use gave it.
  def throughRogueAdmin(i: int): bool = match creds[i].ev {
    | ViaAC(a) => a.key == "X0" and verified.contains(a.ac) and not(creds[a.ac].byIssuer)
    | _ => false
  }

  /// approvalsSignedWithAuthority: every verified credential the issuer did not check was approved by a passkey
  /// that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential
  /// in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A
  /// removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys.
  val approvalsSignedWithAuthority = verified.forall(i => creds[i].byIssuer or throughRogueAdmin(i) or creds[i].spoke)

  /// everyIssuerCheckedCredentialVerifies: nothing the operator logs, and no removal, expiry or offboarding that
  /// comes later, makes a credential the honest issuer signed stop verifying.
  val everyIssuerCheckedCredentialVerifies = creds.indices().forall(i => creds[i].byIssuer implies verified.contains(i))

  /// Passkey `k` has the authority to revoke credential `t`: a trust anchor admin's any, an organisation admin's
  /// those of their organisation's members, a holder's their own.
  def mayRevoke(k: str, t: Cred): bool =
    if (k == "") false
    else if (keyOrg.get(k) == TA) true
    else keyOrg.get(k) == t.iss and (orgAdminKeys.contains(k) or keyOwner.get(k) == t.sub)

  /// removalsCountExactlyWhenAuthorised: the verifier accepts a logged revocation instruction if and only if it
  /// shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while
  /// it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes
  /// anyone, and a forged copy lends nobody the authority to remove.
  val removalsCountExactlyWhenAuthorised = instrs.indices().forall(n =>
    instrAccepted(instrs[n]) == (instrs[n].spoke and creds[instrs[n].target].byIssuer and
      mayRevoke(evKey(instrs[n].ev), creds[instrs[n].target])))

  /// operatorCredentialsNeedInsider: every verified credential the issuer did not check was approved by an
  /// insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an
  /// insider, nothing the operator signs verifies.
  val operatorCredentialsNeedInsider = verified.forall(i =>
    creds[i].byIssuer or throughRogueAdmin(i) or Insiders.contains(evKey(creds[i].ev)))

  /// organisationInsiderStaysInOrganisation: a verified credential the issuer did not check that no trust anchor
  /// passkey approved is a member credential of the approving passkey's own organisation. An insider among an
  /// organisation's admins yields nothing outside that organisation, and no organisation credential.
  val organisationInsiderStaysInOrganisation = verified.forall(i =>
    creds[i].byIssuer or approverOrg(i) == TA or (creds[i].kind == MemberCred and approverOrg(i) == creds[i].org) or
      (throughRogueAdmin(i) and creds[i].org == "O1"))

  /// trustAnchorInsiderApprovesNothingAlone: no verified credential the issuer did not check rests on a trust
  /// anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and
  /// seats no organisation admin alone.
  val trustAnchorInsiderApprovesNothingAlone = verified.forall(i => creds[i].byIssuer or approverOrg(i) != TA)

  /// offboardedOrganisationApprovesNothingNew: once a trust anchor admin has offboarded O1, no verified credential
  /// of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1.
  val offboardedOrganisationApprovesNothingNew =
    (orgCredO1 >= 0 and revokedEntries.contains(creds[orgCredO1].entry)) implies verified.forall(i =>
      (creds[i].org == "O1" and not(creds[i].byIssuer)) implies (throughRogueAdmin(i) or creds[i].spoke))

  /// A member's credential is revoked by an admin of their organisation, and the verifier accepts the instruction.
  val memberRevokedByAdmin = instrs.indices().exists(n => instrAccepted(instrs[n]) and creds[instrs[n].target].sub == "C" and
    instrApprover(instrs[n]).role == "admin" and instrApprover(instrs[n]).org == "O1")
  /// A trust anchor admin removes O1's admin by a signed instruction the verifier accepts.
  val orgAdminRemovedByInstruction = instrs.indices().exists(n => instrAccepted(instrs[n]) and
    creds[instrs[n].target].sub == "B" and taAdmin(instrApprover(instrs[n])))
  /// One admin of O1 removes the other.
  val adminRemovedByOtherAdmin = instrs.indices().exists(n => instrAccepted(instrs[n]) and
    Set("B", "E").contains(creds[instrs[n].target].sub) and instrApprover(instrs[n]).org == "O1" and
    instrApprover(instrs[n]).sub != creds[instrs[n].target].sub)
  /// A trust anchor admin offboards O1.
  val organisationOffboarded = instrs.indices().exists(n => instrAccepted(instrs[n]) and
    creds[instrs[n].target].kind == OrgCred and creds[instrs[n].target].sub == "O1")
  /// The witness logged an instruction the verifier does not accept.
  val instructionRefused = instrs.indices().exists(n => not(instrAccepted(instrs[n])))
  /// O1's admin credential is renewed and the renewal verifies.
  val adminRenewed = verified.exists(i => creds[i].sub == "B" and creds[i].byIssuer and
    creds.indices().exists(j => j < i and creds[j].sub == "B" and creds[j].byIssuer and creds[j].key == creds[i].key and
      creds[j].key2 == creds[i].key2 and creds[j].exp < creds[i].exp))
  /// O1's admin credential lapsed without a renewal.
  val adminLapsed = onboarded and retiredAt.get(bCur) == Never and not(speaks(bCur, now))
  /// O1's second admin is seated by its first, and approves a member.
  val secondAdminSeated = verifiedHolder("E", "E0")
  val memberApprovedBySecondAdmin = verified.exists(i => creds[i].sub == "C" and evKey(creds[i].ev) == "E0")
  /// An insider's passkey seats the operator's passkey as an admin of O1, and that passkey approves a member.
  val insiderSeatsOperator = verified.exists(i => creds[i].sub == "X" and creds[i].role == "admin" and not(creds[i].byIssuer))
  val rogueAdminApproves = verified.exists(i => creds[i].sub == "Y")
  /// An organisation credential the issuer did not check verifies.
  val rogueOrganisation = verified.exists(i => creds[i].sub == "OX")
  /// The passkey of another organisation's admin approved a credential of O1, and the witness logged it.
  val otherOrganisationApprovesInO1 = creds.indices().exists(i => evKey(creds[i].ev) == "D0" and creds[i].org == "O1")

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

  // --- the state chart -------------------------------------------------------------------------------------------

  /// Where a role holder with the passkeys `ks` stands, in truth: "none" before one is seated, "active" while one
  /// speaks for them, "lapsed" while one is seated and not removed but no credential for it is in force, "removed".
  def standing(ks: Set[str]): str =
    if (ks.forall(k => seatedAt.get(k) == Never)) "none"
    else if (ks.exists(k => speaks(k, now))) "active"
    else if (ks.exists(k => active(k, now))) "lapsed"
    else "removed"

  /// The guarantees that do not hold in this state, by name.
  val broken: Set[str] = Set(
    ("noMemberWithoutOrgAdminPasskey", noMemberWithoutOrgAdminPasskey),
    ("noOrganisationWithoutTrustAnchorPasskey", noOrganisationWithoutTrustAnchorPasskey),
    ("endorsementChangesOnlyKeysAndStatus", endorsementChangesOnlyKeysAndStatus),
    ("approvalsSignedWithAuthority", approvalsSignedWithAuthority),
    ("everyIssuerCheckedCredentialVerifies", everyIssuerCheckedCredentialVerifies),
    ("removalsCountExactlyWhenAuthorised", removalsCountExactlyWhenAuthorised),
    ("operatorCredentialsNeedInsider", operatorCredentialsNeedInsider),
    ("organisationInsiderStaysInOrganisation", organisationInsiderStaysInOrganisation),
    ("offboardedOrganisationApprovesNothingNew", offboardedOrganisationApprovesNothingNew),
    ("trustAnchorInsiderApprovesNothingAlone", trustAnchorInsiderApprovesNothingAlone),
  ).filter(g => not(g._2)).map(g => g._1)

  /// What the state chart shows of a state: where every party stands in truth, and what the verifier makes of the
  /// logs. It leaves out the clock, the counters and the positions, so many states share one box.
  val chart = {
    trustAnchorAdmin: standing(Set("A0")),
    organisation: if (orgCredO1 < 0) "none" else if (revokedEntries.contains(creds[orgCredO1].entry)) "offboarded" else "onboarded",
    admin: standing(Set("B0", "B1", "B2")),
    adminPasskeyReplaced: seatedAt.get("B1") != Never,
    secondAdmin: standing(Set("E0")),
    member: standing(Set("C0", "C1")),
    memberPasskeyReplaced: seatedAt.get("C1") != Never,
    // The credentials that verify although the issuer did not check them, and the passkey that approved each.
    gains: verified.filter(i => not(creds[i].byIssuer)).map(i =>
      { sub: creds[i].sub, role: creds[i].role, org: creds[i].org, key: creds[i].key, by: evKey(creds[i].ev), spoke: creds[i].spoke }),
    // The removals the verifier accepts: whose credential, and the passkey that signed.
    removals: instrs.indices().filter(n => instrAccepted(instrs[n])).map(n =>
      { of: creds[instrs[n].target].sub, by: evKey(instrs[n].ev) }),
    broken: broken,
  }
  /// Names `chart` for the translation to TLA+, which leaves out what no checked property reads.
  val chartIsNamed = chart.broken.size() >= 0
}

/// #18's head (82c4c76): trust anchor authority through an approver credential, no instruction rules.
module chainAt82c4c76 {
  import chain(TaViaCredential = true, InstructionRules = "None", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// 2.0.0: instruction authority and a verified target; trust anchor authority still through an approver
/// credential.
module chainV200 {
  import chain(TaViaCredential = true, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// 2.0.0 without verifying the instruction's target.
module chainV200NoTargetCheck {
  import chain(TaViaCredential = true, InstructionRules = "AuthorityOnly", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Both fixes (recovery keys or not): trust anchor authority only through the key log.
module chainDesign {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// The fix plus a key log per organisation: organisation admins approve only through it.
module chainDesignOrgLogs {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
                LogView = "Honest", Verifier = "Current", Crset = false, CrsetPinning = false, 
                Witness = false, RecoveryPasskeys = false,
                Instructions = true, MemberRotation = true, VerifyApproverChain = true,
                SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

// --- the combined design ------------------------------------------------------------------------------------------

/// Combined design, minimal: `chainDesign` with recovery passkeys, seen by a pinned verifier.
module chainCombinedMinimal {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Current", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Negative control of `chainCombinedFresh` that differs from it in `VerifyApproverChain` alone: the verifier trusts
/// an embedded approver credential without verifying its chain. Trust anchor authority still comes from the key log
/// alone (`TaViaCredential = false`), so a forged member credential verifies and a forged organisation credential
/// does not. Against `chainUnverifiedApprover` it differs in `TaViaCredential` alone.
module chainCombinedFreshUnverifiedApprover {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = false,
               CrsetPinning = false, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = false,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = true, SuccessorMustVerify = false, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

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
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
  /// An instruction stays accepted after its signer's passkey is retired.
  observation anInstructionOutlivesItsSigner = instructionOutlivesSigner
}

// --- what the first review missed: removals with an effect, expiry, a second admin, offboarding, insiders ----------

/// Removals as signed instructions with an effect, and rule (b) for every credential: a trust anchor admin removes O1's
/// admin, the admin revokes a member, a holder revokes their own credential. The operator logs instructions and
/// credentials of its own with every passkey whose holder no longer speaks for their role.
module chainRemovals {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// An admin revokes a member of their organisation.
  observation anAdminRevokesAMember = memberRevokedByAdmin
  /// A trust anchor admin removes an organisation admin by a signed instruction.
  observation aTrustAnchorAdminRemovesAnOrgAdmin = orgAdminRemovedByInstruction
  /// A holder revokes their own credential.
  observation aHolderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and instrApprover(instrs[n]).sub == creds[instrs[n].target].sub)
  /// The witness logs an instruction the verifier does not accept.
  observation anInstructionIsRefused = instructionRefused
}

/// Control: `chainRemovals` where rule (b) counts an instruction the verifier does not accept.
module chainRemovalsJunkCounted {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = false, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Control: `chainRemovals` without rule (b).
module chainRemovalsNoRuleB {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = false,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Control: `chainRemovals` without the witness.
module chainRemovalsNoWitness {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = false, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Expiry and renewal: credentials are valid for one clock step of two; a trust anchor admin renews the credential
/// of O1's admin, or it lapses.
module chainExpiry {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 1, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = true, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// O1's admin credential is renewed.
  observation anAdminCredentialIsRenewed = adminRenewed
  /// O1's admin credential lapses without a renewal.
  observation anAdminCredentialLapses = adminLapsed
}

/// Control: `chainExpiry` without the witness.
module chainExpiryNoWitness {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 1, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = false, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = true, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Two admins of O1: the first seats the second, either approves a member, each can remove the other, and a removed
/// admin's passkey is made to seat the operator as a further admin.
module chainTwoAdmins {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = true, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// O1's first admin seats a second.
  observation aSecondAdminIsSeated = secondAdminSeated
  /// The second admin approves a member.
  observation aSecondAdminApprovesAMember = memberApprovedBySecondAdmin
  /// One admin of O1 removes the other.
  observation anAdminRemovesAnotherAdmin = adminRemovedByOtherAdmin
}

/// Control: `chainTwoAdmins` without rule (b).
module chainTwoAdminsNoRuleB {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = false,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = true, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*
}

/// Offboarding: a trust anchor admin revokes O1's organisation credential; rule (c) retires O1's approver
/// credentials.
module chainOffboarding {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = true,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// A trust anchor admin offboards O1.
  observation anOrganisationIsOffboarded = organisationOffboarded
}

/// Control: `chainOffboarding` without rule (c).
module chainOffboardingNoRuleC {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = true,
               OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// The design the insider modules are compared with: the same bounds and the operator's two moves, and no insider.
module chainInsiderNone {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*
}

/// An insider among O1's admins: the passkey of O1's admin signs what the operator shows it.
module chainInsiderOrgAdmin {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("B0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey seats the operator as an admin of O1.
  observation anInsiderSeatsTheOperator = insiderSeatsOperator
  /// The operator's passkey approves a member through that seat.
  observation theOperatorsAdminSeatApproves = rogueAdminApproves
}

/// An insider among the trust anchor admins, each of whom approves alone as in 2.0.0.
module chainInsiderTrustAnchor {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("A0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey onboards an organisation of the operator.
  observation aRogueOrganisationIsOnboarded = rogueOrganisation
  /// The insider's passkey seats the operator as an admin of O1.
  observation anInsiderSeatsTheOperator = insiderSeatsOperator
}

/// Candidate rule: `chainInsiderTrustAnchor` where a second trust anchor admin cosigns organisation credentials and
/// organisation admin seats.
module chainInsiderTrustAnchorQuorum {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("A0"), OperatorSeatsAdmins = true, TaQuorum = 2).*
}

/// Control: `chainRemovals` where the timestamps, not the witness's order, decide whether a trust anchor admin signed
/// before their removal.
module chainRemovalsByTimestamp {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Control: `chainRemovals` where the timestamps decide and a trust anchor passkey still counts at the instant of its
/// removal.
module chainRemovalsByTimestampInclusive {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "TimestampInclusive", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// An insider among the admins of another organisation: O2's admin passkey signs what the operator shows it.
module chainInsiderOtherOrganisation {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("D0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey approves a member or an admin of O1. The witness logs it, and it does not verify.
  observation anotherOrganisationsAdminApprovesInO1 = otherOrganisationApprovesInO1
}

/// Passkey replacement with signed removals: member C replaces their passkey by endorsement, and O1's admin replaces
/// a lost passkey through their recovery passkey. Rule (a) retires the predecessor.
module chainRotation {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = true, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// Member C's replaced passkey verifies.
  observation aMemberReplacesTheirPasskey = verifiedHolder("C", "C1")
  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminReplacesALostPasskey = verifiedHolder("B", "B1")
}

/// Control: `chainRotation` without rule (a).
module chainRotationNoRuleA {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = true, VerifyApproverChain = true, SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Control: `chainRotation` where rule (a) counts a successor that does not verify.
module chainRotationJunkSuccessor {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = true, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = false, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Every world of the modules above in one: removals, expiry and renewal, a second admin, offboarding and passkey
/// replacement, with one move of the operator.
module chainAll {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 1, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = true, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = true, Offboarding = true,
               OrgRemovalRetires = true, Renewals = true, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*

  // The observations of every module it combines, so that each world is shown to happen here too.
  /// An admin revokes a member of their organisation.
  observation anAdminRevokesAMember = memberRevokedByAdmin
  /// A trust anchor admin removes an organisation admin by a signed instruction.
  observation aTrustAnchorAdminRemovesAnOrgAdmin = orgAdminRemovedByInstruction
  /// A holder revokes their own credential.
  observation aHolderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and instrApprover(instrs[n]).sub == creds[instrs[n].target].sub)
  /// The witness logs an instruction the verifier does not accept.
  observation anInstructionIsRefused = instructionRefused
  /// O1's admin credential is renewed.
  observation anAdminCredentialIsRenewed = adminRenewed
  /// O1's admin credential lapses without a renewal.
  observation anAdminCredentialLapses = adminLapsed
  /// O1's first admin seats a second.
  observation aSecondAdminIsSeated = secondAdminSeated
  /// The second admin approves a member.
  observation aSecondAdminApprovesAMember = memberApprovedBySecondAdmin
  /// One admin of O1 removes the other.
  observation anAdminRemovesAnotherAdmin = adminRemovedByOtherAdmin
  /// A trust anchor admin offboards O1: the premise of `offboardedOrganisationApprovesNothingNew`.
  observation anOrganisationIsOffboarded = organisationOffboarded
  /// Member C's replaced passkey verifies.
  observation aMemberReplacesTheirPasskey = verifiedHolder("C", "C1")
  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminReplacesALostPasskey = verifiedHolder("B", "B1")
}

/// Control: `chainRemovals` where an approver credential of the trust anchor gives trust anchor authority (2.0.0
/// step 7).
module chainRemovalsTaViaCredential {
  import chain(TaViaCredential = true, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// Control: `chainRemovals` where the verifier does not verify an approver credential's own chain.
module chainRemovalsUnverifiedApprover {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 7, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = false, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*
}

/// An insider among the members: member C's passkey signs what the operator shows it, a forged copy of the admin's
/// credential that names C as its holder included.
module chainInsiderMember {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("C0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey revokes the insider's own credential.
  observation theInsiderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and evKey(instrs[n].ev) == "C0" and not(creds.indices().exists(i => creds[i].byIssuer and creds[i].sub == "C" and instrs[n].signedAt < creds[i].iat)))
  /// The insider's passkey signs a removal that shows a forged copy.
  observation aForgedCopyIsShown = instrs.indices().exists(n => creds[instrs[n].target].forged and evKey(instrs[n].ev) == "C0")
  /// The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force.
  observation removingAForgedCopyRetiresNobody = instrs.indices().exists(n => evKey(instrs[n].ev) == "C0" and
    creds[instrs[n].target].forged and creds.indices().exists(j => not(creds[j].forged) and creds[j].jti == instrs[n].jti and
      creds[j].entry == instrs[n].entry and creds[j].sub != "C" and not(retiredBefore(j, known.v, known.ra, creds.length(), instrs.length()))))
}

/// Control: `chainInsiderMember` where the verifier does not verify the credential an instruction shows (2.0.0
/// authority check alone).
module chainInsiderMemberNoTargetCheck {
  import chain(TaViaCredential = false, InstructionRules = "AuthorityOnly", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("C0"), OperatorSeatsAdmins = true, TaQuorum = 1).*
}

/// Control: `chainInsiderMember` where rules (b) and (c) count an instruction the verifier does not accept.
module chainInsiderMemberJunkCounted {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 2, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = false, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("C0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey revokes the insider's own credential.
  observation theInsiderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and evKey(instrs[n].ev) == "C0" and not(creds.indices().exists(i => creds[i].byIssuer and creds[i].sub == "C" and instrs[n].signedAt < creds[i].iat)))
  /// The insider's passkey signs a removal that shows a forged copy.
  observation aForgedCopyIsShown = instrs.indices().exists(n => creds[instrs[n].target].forged and evKey(instrs[n].ev) == "C0")
  /// The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force.
  observation removingAForgedCopyRetiresNobody = instrs.indices().exists(n => evKey(instrs[n].ev) == "C0" and
    creds[instrs[n].target].forged and creds.indices().exists(j => not(creds[j].forged) and creds[j].jti == instrs[n].jti and
      creds[j].entry == instrs[n].entry and creds[j].sub != "C" and not(retiredBefore(j, known.v, known.ra, creds.length(), instrs.length()))))
}

/// Control: `chainCombinedFullRules` without rule (a): a CRSet, the witness and rule (b) alone.
module chainCombinedFullRemovalRuleOnly {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = false, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Control: `chainCombinedFullRules` without rule (b): a CRSet, the witness and rule (a) alone.
module chainCombinedFullSuccessorRule {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = false,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Control: `chainCombinedFullRules` without the witness, which rules (a) and (b) read.
module chainCombinedFullRulesNoWitness {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = true, MaxTime = 2, Validity = 2,
               MaxCreds = 8, MaxOperatorMoves = 1, LogView = "Served", Verifier = "Fresh", Crset = true,
               CrsetPinning = true, Witness = false, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true,
               SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
                SignedRemovals = false, RemovalMustVerify = true, WitnessOrder = "Timestamp", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
                OrgRemovalRetires = false, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = false, TaQuorum = 1).*

  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminRotatesByRecoveryPasskey = adminRotatedByRecoveryPasskey
  /// O1's admin is removed while the member they approved still verifies.
  observation anOrgAdminIsRemoved = orgAdminRemoved
}

/// Stand-in for `chainInsiderNone`, which does not finish at its bounds: the same module with the clock cut to one tick
/// (MaxTime 1).
module chainInsiderNoneOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*
}

/// Stand-in for `chainInsiderOrgAdmin`, which does not finish at its bounds: the same module with the clock cut to one
/// tick (MaxTime 1).
module chainInsiderOrgAdminOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("B0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey seats the operator as an admin of O1.
  observation anInsiderSeatsTheOperator = insiderSeatsOperator
  /// The operator's passkey approves a member through that seat.
  observation theOperatorsAdminSeatApproves = rogueAdminApproves
}

/// Stand-in for `chainInsiderOtherOrganisation`, which does not finish at its bounds: the same module with the clock
/// cut to one tick (MaxTime 1).
module chainInsiderOtherOrganisationOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("D0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey approves a member or an admin of O1. The witness logs it, and it does not verify.
  observation anotherOrganisationsAdminApprovesInO1 = otherOrganisationApprovesInO1
}

/// Stand-in for `chainInsiderMember`, which does not finish at its bounds: the same module with the clock cut to one
/// tick (MaxTime 1).
module chainInsiderMemberOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("C0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey revokes the insider's own credential.
  observation theInsiderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and evKey(instrs[n].ev) == "C0" and not(creds.indices().exists(i => creds[i].byIssuer and creds[i].sub == "C" and instrs[n].signedAt < creds[i].iat)))
  /// The insider's passkey signs a removal that shows a forged copy.
  observation aForgedCopyIsShown = instrs.indices().exists(n => creds[instrs[n].target].forged and evKey(instrs[n].ev) == "C0")
  /// The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force.
  observation removingAForgedCopyRetiresNobody = instrs.indices().exists(n => evKey(instrs[n].ev) == "C0" and
    creds[instrs[n].target].forged and creds.indices().exists(j => not(creds[j].forged) and creds[j].jti == instrs[n].jti and
      creds[j].entry == instrs[n].entry and creds[j].sub != "C" and not(retiredBefore(j, known.v, known.ra, creds.length(), instrs.length()))))
}

/// Stand-in for `chainInsiderMemberNoTargetCheck`, which does not finish at its bounds: the same module with the clock
/// cut to one tick (MaxTime 1).
module chainInsiderMemberNoTargetCheckOneTick {
  import chain(TaViaCredential = false, InstructionRules = "AuthorityOnly", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("C0"), OperatorSeatsAdmins = true, TaQuorum = 1).*
}

/// `chainInsiderMemberJunkCounted` with the clock cut to one tick (MaxTime 1), for its pair with `chainInsiderMemberOneTick`.
module chainInsiderMemberJunkCountedOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = false, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("C0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey revokes the insider's own credential.
  observation theInsiderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and evKey(instrs[n].ev) == "C0" and not(creds.indices().exists(i => creds[i].byIssuer and creds[i].sub == "C" and instrs[n].signedAt < creds[i].iat)))
  /// The insider's passkey signs a removal that shows a forged copy.
  observation aForgedCopyIsShown = instrs.indices().exists(n => creds[instrs[n].target].forged and evKey(instrs[n].ev) == "C0")
  /// The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force.
  observation removingAForgedCopyRetiresNobody = instrs.indices().exists(n => evKey(instrs[n].ev) == "C0" and
    creds[instrs[n].target].forged and creds.indices().exists(j => not(creds[j].forged) and creds[j].jti == instrs[n].jti and
      creds[j].entry == instrs[n].entry and creds[j].sub != "C" and not(retiredBefore(j, known.v, known.ra, creds.length(), instrs.length()))))
}

/// Stand-in for `chainInsiderTrustAnchor`, which does not finish at its bounds: the same module with the clock cut to
/// one tick (MaxTime 1).
module chainInsiderTrustAnchorOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 2,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("A0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey onboards an organisation of the operator.
  observation aRogueOrganisationIsOnboarded = rogueOrganisation
  /// The insider's passkey seats the operator as an admin of O1.
  observation anInsiderSeatsTheOperator = insiderSeatsOperator
}

/// Stand-in for `chainTwoAdmins`, which does not finish at its bounds: the same module with the clock cut to one tick
/// (MaxTime 1).
module chainTwoAdminsOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = true, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// O1's first admin seats a second.
  observation aSecondAdminIsSeated = secondAdminSeated
  /// The second admin approves a member.
  observation aSecondAdminApprovesAMember = memberApprovedBySecondAdmin
  /// One admin of O1 removes the other.
  observation anAdminRemovesAnotherAdmin = adminRemovedByOtherAdmin
}

/// Stand-in for `chainTwoAdminsNoRuleB`, which does not finish at its bounds: the same module with the clock cut to one
/// tick (MaxTime 1).
module chainTwoAdminsNoRuleBOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = false,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = true, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*
}

/// Stand-in for `chainAll`, which does not finish at its bounds: the same module with the clock cut to one tick
/// (MaxTime 1).
module chainAllOneTick {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 1, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = true,
               Instructions = false, MemberRotation = true, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 2, SecondAdmin = true, Offboarding = true,
               OrgRemovalRetires = true, Renewals = true, Insiders = Set(), OperatorSeatsAdmins = true, TaQuorum = 1).*

  // The observations of every module it combines, so that each world is shown to happen here too.
  /// An admin revokes a member of their organisation.
  observation anAdminRevokesAMember = memberRevokedByAdmin
  /// A trust anchor admin removes an organisation admin by a signed instruction.
  observation aTrustAnchorAdminRemovesAnOrgAdmin = orgAdminRemovedByInstruction
  /// A holder revokes their own credential.
  observation aHolderRevokesTheirOwnCredential = instrs.indices().exists(n => instrAccepted(instrs[n]) and instrApprover(instrs[n]).sub == creds[instrs[n].target].sub)
  /// The witness logs an instruction the verifier does not accept.
  observation anInstructionIsRefused = instructionRefused
  /// O1's admin credential is renewed.
  observation anAdminCredentialIsRenewed = adminRenewed
  /// O1's admin credential lapses without a renewal.
  observation anAdminCredentialLapses = adminLapsed
  /// O1's first admin seats a second.
  observation aSecondAdminIsSeated = secondAdminSeated
  /// The second admin approves a member.
  observation aSecondAdminApprovesAMember = memberApprovedBySecondAdmin
  /// One admin of O1 removes the other.
  observation anAdminRemovesAnotherAdmin = adminRemovedByOtherAdmin
  /// A trust anchor admin offboards O1: the premise of `offboardedOrganisationApprovesNothingNew`.
  observation anOrganisationIsOffboarded = organisationOffboarded
  /// Member C's replaced passkey verifies.
  observation aMemberReplacesTheirPasskey = verifiedHolder("C", "C1")
  /// O1's admin replaces a lost passkey through their recovery passkey.
  observation anAdminReplacesALostPasskey = verifiedHolder("B", "B1")
}

/// Stand-in for `chainInsiderTrustAnchorQuorum`, which does not finish at its bounds: the same module with the clock
/// cut to one tick (MaxTime 1) and one operator move (MaxOperatorMoves 1), for the pair with and without a second trust
/// anchor approval.
module chainInsiderTrustAnchorQuorumOneTickOneMove {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("A0"), OperatorSeatsAdmins = true, TaQuorum = 2).*
}

/// Stand-in for `chainInsiderTrustAnchor`, which does not finish at its bounds: the same module with the clock cut to
/// one tick (MaxTime 1) and one operator move (MaxOperatorMoves 1), for the pair with and without a second trust anchor
/// approval.
module chainInsiderTrustAnchorOneTickOneMove {
  import chain(TaViaCredential = false, InstructionRules = "Full", OrgLogs = false, MaxTime = 1, Validity = 2, MaxCreds = 8, MaxOperatorMoves = 1,
               LogView = "Served", Verifier = "Fresh", Crset = false, CrsetPinning = false, Witness = true, RecoveryPasskeys = false,
               Instructions = false, MemberRotation = false, VerifyApproverChain = true, SuccessorRetires = true, SuccessorMustVerify = true, WitnessedRemovals = true,
               SignedRemovals = true, RemovalMustVerify = true, WitnessOrder = "Witness", MaxInstrs = 1, SecondAdmin = false, Offboarding = false,
               OrgRemovalRetires = true, Renewals = false, Insiders = Set("A0"), OperatorSeatsAdmins = true, TaQuorum = 1).*

  /// The insider's passkey onboards an organisation of the operator.
  observation aRogueOrganisationIsOnboarded = rogueOrganisation
  /// The insider's passkey seats the operator as an admin of O1.
  observation anInsiderSeatsTheOperator = insiderSeatsOperator
}
