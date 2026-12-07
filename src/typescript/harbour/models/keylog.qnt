/// The trust anchor key log of docs/specs/passkey-evidence.md §4.5 and the trust anchor approvals it decides
/// (§4.3 step 5.1). Spec roles only: the operator (holds every issuer signing key and writes the log, §1), trust
/// anchor admins with passkeys, recovery key holders, a witness, and a verifier that keeps the head it last accepted.
///
/// Every key log entry is abstract: a credential entry that seats an admin (`Seat`) or demotes one (`Demote`), a
/// `revocation` entry (`Revoke`), a `passkey_revoked` entry (`PkRev`), and, with m-of-n approvals, a genesis entry
/// that seats every founding admin at once (`Found`) and an entry that changes m (`Threshold`, new value in `m`). The JWT, the hash chain and the WebAuthn bytes are given: the
/// operator recomputes any hash and signs any credential, but makes no passkey assertion for a key it does not hold.
/// What the evidence of an entry says is `ev`, with the further evidence objects of a quorum in `co`; when its
/// passkeys really signed is `signedAt`. A credential entry carries its `jti`; a `revocation` entry carries the `jti`
/// of the credential it revokes (§4.5 "Replay").
module keyLog {
  type Key = { who: str, gen: int }
  type Kind = Seat | Demote | Revoke | PkRev | Found | Threshold
  /// The evidence an entry carries: a passkey assertion by `ByKey(k)`, the logged credential's own passkey
  /// (`SelfApproved`, the bootstrap of §4.5 chain check 2), none (`Unsigned`), or a recovery key named in the first
  /// entry (`ByRecovery(k)`, the proposed fix).
  type Ev = ByKey(Key) | SelfApproved | Unsigned | ByRecovery(Key)
  type Entry = {
    kind: Kind, sub: str, key: Key, iat: int, at: int, exp: int, ev: Ev, co: Set[Ev], signedAt: int,
    recovery: Set[Key], founders: Set[Key], m: int, jti: int
  }

  /// When self-approval is accepted: `WhileEmpty` while no admin key is active at `iat` nor at `at` (2.0.0 §4.5
  /// chain check 2 and §4.3 step 5.1), `GenesisOnly` for the first entry only, `Recovery` for the first entry and,
  /// later, a seat approved by a recovery key the first entry names while no admin key is active.
  const Bootstrap: str
  /// Whether a `passkey_revoked` entry needs evidence by an admin active at its time or by the passkey's owner.
  const SignedPkRevoked: bool
  /// Whether the approving key must also be active at the entry's `at`, not only at the credential's `iat`.
  const CheckAtLogTime: bool
  /// Whether the verifier only accepts a log that extends the head it accepted before (§7, not in 2.0.0).
  const Pinning: bool
  /// The trust anchor admins; the founders the genesis entry seats with `MultiSig`.
  const TrustAnchorPeople: Set[str]
  /// The recovery shareholders the first entry names.
  const RecoveryHolders: Set[str]
  /// Whether entries carry a list of evidence objects with a threshold and the genesis entry seats every founder (a
  /// spec change: 2.0.0 allows one evidence object).
  const MultiSig: bool
  /// m: how many distinct passkeys approve the security layer's entries (genesis, recovery, changing m).
  const Quorum: int
  /// Whether seating, demoting and revoking a trust anchor admin needs `Quorum` approvals too; a passkey rotation
  /// approved by the admin's own previous passkey needs one.
  const QuorumAdminChanges: bool
  /// Whether a witness cosigns the log heads (RFC 3161 time-stamping authority or a C2SP tlog-witness): it cosigns a
  /// head only as a consistent extension of the head it cosigned before, at the time it is shown, and the verifier
  /// takes an entry's `at` from the witness and accepts only the log the witness cosigned last.
  const Witness: bool
  /// How many former admins' passkeys the operator holds and can make approve one entry together.
  const Colluders: int
  /// Whether the operator also serves logs a verifier rejects, to show that a fork is detected.
  const ShowForks: bool
  /// The last instant of the clock.
  const MaxTime: int
  /// Seconds of validity the issuer gives an admin credential, in clock steps.
  const Validity: int
  /// The longest log.
  const MaxLog: int
  /// How many logs the operator serves of its own making.
  const MaxOperatorMoves: int

  val Operator = "X"
  val OperatorKey: Key = { who: Operator, gen: 0 }
  val RecoveryKeys: Set[Key] = RecoveryHolders.map(r => { who: r, gen: 0 })
  val NoKey: Key = { who: "", gen: 0 }
  /// A fixed order of the people, for the actions that pick the first approvers.
  pure def rank(p: str): int = if (p == "A1" or p == "R1" or p == "R") 1 else if (p == "A2" or p == "R2") 2 else 3

  /// The clock; the issuer stamps `iat` and `at`, the operator may stamp any earlier instant.
  var now: int
  /// The log the operator serves.
  var log: List[Entry]
  /// The entries the honest parties appended, in order: what the log would be without the operator's own writes.
  var honestLog: List[Entry]
  /// The log the verifier accepted last; with `Pinning` it is the head every later log must extend. Set from the
  /// first entry at genesis, the trust anchor's out-of-band configuration.
  var view: List[Entry]
  /// The current passkey generation of each trust anchor person.
  var gen: str -> int
  /// What a verifier fetching the served log now shows, a function of the other variables; the replay compares it
  /// with the code.
  var shown: Shown
  /// The log the witness cosigned last (`Witness` only; empty otherwise).
  var wlog: List[Entry]
  /// How many logs the operator served of its own making.
  var operatorMoves: int

  // --- replay (§4.5) -------------------------------------------------------------------------------------------

  type AdminRecord = { keys: Set[Key], iat: int, exp: int, jti: int }
  type Shown = { accepts: bool, keys: Set[Key] }

  pure def without(m: str -> AdminRecord, s: str): str -> AdminRecord = m.keys().exclude(Set(s)).mapBy(x => m.get(x))

  /// The `jti` of founder `p`'s credential in genesis entry `e`: each founder holds a credential of their own.
  pure def founderJti(e: Entry, p: str): int = e.jti * 10 + rank(p)

  /// The admin records after every entry with `at <= t`, in order (§4.5 "Replay"); a `revocation` removes the
  /// admin whose credential has the `jti` it names.
  pure def recordsAt(l: List[Entry], t: int): str -> AdminRecord = l.foldl(Map(), (m, e) =>
    if (e.at > t) m
    else match e.kind {
      | Seat => m.put(e.sub, { keys: Set(e.key), iat: e.iat, exp: e.exp, jti: e.jti })
      | Demote => without(m, e.sub)
      | Revoke => m.keys().filter(s => m.get(s).jti == e.jti).fold(m, (acc, s) => without(acc, s))
      | PkRev => if (m.keys().contains(e.sub)) m.set(e.sub, { ...m.get(e.sub), keys: m.get(e.sub).keys.exclude(Set(e.key)) }) else m
      | Found => e.founders.fold(m, (acc, f) => acc.put(f.who, { keys: Set(f), iat: e.iat, exp: e.exp, jti: founderJti(e, f.who) }))
      | Threshold => m
    }
  )

  /// `keysAt(t)`: the admin passkeys active at `t`.
  pure def keysAt(l: List[Entry], t: int): Set[Key] = {
    val m = recordsAt(l, t)
    m.keys().filter(s => m.get(s).iat <= t and t <= m.get(s).exp).fold(Set(), (acc, s) => acc.union(m.get(s).keys))
  }

  pure def approvedBy(prefix: List[Entry], e: Entry, k: Key, checkAt: bool): bool =
    keysAt(prefix, e.iat).contains(k) and (not(checkAt) or keysAt(prefix, e.at).contains(k))

  pure def emptyAt(prefix: List[Entry], e: Entry): bool =
    keysAt(prefix, e.iat) == Set() and keysAt(prefix, e.at) == Set()

  /// The bootstrap of §4.5 chain check 2 under the variant's rule: a seat approved by its own passkey.
  pure def selfOk(prefix: List[Entry], i: int, e: Entry, bootstrap: str): bool =
    e.kind == Seat and e.key.who == e.sub and (if (bootstrap == "WhileEmpty") emptyAt(prefix, e) else i == 0)

  /// One evidence object of entry `i` under the variant's rules. An approval by the seated passkey itself is a
  /// self-approval, whoever the issuer names as approver.
  pure def approvalOk(prefix: List[Entry], i: int, e: Entry, a: Ev, bootstrap: str, signedPk: bool, checkAt: bool): bool =
    match a {
      | ByKey(k) =>
        if (e.kind == PkRev) approvedBy(prefix, e, k, checkAt) or k == e.key
        else if (e.kind == Found) i == 0 and e.founders.contains(k)
        else approvedBy(prefix, e, k, checkAt) or (k == e.key and selfOk(prefix, i, e, bootstrap))
      | SelfApproved => approvedBy(prefix, e, e.key, checkAt) or selfOk(prefix, i, e, bootstrap)
      | Unsigned => e.kind == PkRev and not(signedPk)
      | ByRecovery(k) =>
        if (bootstrap == "Recovery" and e.kind == Seat and i > 0) prefix[0].recovery.contains(k) and emptyAt(prefix, e) else false
    }

  pure def approvals(e: Entry): Set[Ev] = Set(e.ev).union(e.co)

  pure def approvalKey(e: Entry, a: Ev): Key = match a {
    | ByKey(k) => k | SelfApproved => e.key | Unsigned => NoKey | ByRecovery(k) => k
  }

  /// A passkey rotation or renewal: a seat approved only by the seated admin's own passkeys.
  pure def ownRenewal(e: Entry): bool =
    e.kind == Seat and approvals(e).forall(a => match a { | ByKey(k) => k.who == e.sub | _ => false })

  /// The m in force after `prefix`: the last `Threshold` entry's, or `Quorum` from the genesis.
  pure def thresholdAfter(prefix: List[Entry], initial: int): int =
    prefix.foldl(initial, (m, e) => if (e.kind == Threshold) e.m else m)

  /// How many distinct approving passkeys entry `e` needs after `prefix`: m for the security layer (genesis,
  /// recovery, changing m, and with `QuorumAdminChanges` seating, demoting and revoking an admin), one otherwise.
  def needed(prefix: List[Entry], e: Entry): int = {
    val m = thresholdAfter(prefix, Quorum)
    if (e.kind == Found) Quorum
    else if (match e.ev { | ByRecovery(_) => true | _ => false }) m
    else if (e.kind == Threshold) m
    else if (e.kind == PkRev or ownRenewal(e) or not(QuorumAdminChanges)) 1
    else m
  }

  /// §4.5 chain check 2 and 3 for entry `i`, against the entries before it, in the variant's rules: enough distinct
  /// passkeys whose evidence objects each pass.
  def entryOk(prefix: List[Entry], i: int, e: Entry, bootstrap: str, signedPk: bool, checkAt: bool): bool =
    e.iat <= e.at and
      approvals(e).filter(a => approvalOk(prefix, i, e, a, bootstrap, signedPk, checkAt)).map(a => approvalKey(e, a)).size()
        >= needed(prefix, e) and (e.kind != Threshold or (1 <= e.m and e.m <= TrustAnchorPeople.size()))

  def chainOk(l: List[Entry], bootstrap: str, signedPk: bool, checkAt: bool): bool =
    l.indices().forall(i =>
      (if (i == 0) true else l[i - 1].at <= l[i].at) and entryOk(l.slice(0, i), i, l[i], bootstrap, signedPk, checkAt)
    )

  pure def isPrefix(p: List[Entry], l: List[Entry]): bool =
    if (p.length() <= l.length()) p.indices().forall(i => p[i] == l[i]) else false

  def valid(l: List[Entry]): bool = l.length() > 0 and chainOk(l, Bootstrap, SignedPkRevoked, CheckAtLogTime)

  /// What a verifier that fetches the log now concludes: the log replays, with `Pinning` it extends the head, and
  /// with `Witness` it is the log the witness cosigned last.
  def acceptedLog(l: List[Entry]): bool = valid(l) and (not(Pinning) or isPrefix(view, l)) and (not(Witness) or l == wlog)

  /// A log the witness cosigns when the operator shows it now: a consistent extension of the last one it cosigned.
  def witnessCosigns(l: List[Entry]): bool = Witness and isPrefix(wlog, l)

  val accepted = acceptedLog(log)
  val lastAt = if (log.length() == 0) 0 else log[log.length() - 1].at
  val honestKeys = keysAt(honestLog, now)
  def cur(p: str): Key = { who: p, gen: gen.get(p) }
  def mayAct(p: str): bool = honestKeys.contains(cur(p))

  /// What a verifier that fetches `l` at `t` with head `v` and witnessed log `w` shows: whether it accepts the log,
  /// and the admin passkeys active at `t` if it does.
  def showOf(l: List[Entry], v: List[Entry], w: List[Entry], t: int): Shown = {
    val ok = l.length() > 0 and chainOk(l, Bootstrap, SignedPkRevoked, CheckAtLogTime) and (not(Pinning) or isPrefix(v, l)) and
      (not(Witness) or l == w)
    { accepts: ok, keys: if (ok) keysAt(l, t) else Set() }
  }

  // --- actions ---------------------------------------------------------------------------------------------------

  /// Every variable after a step: the clock, the served log, the honest log, the head, the generations and the
  /// witnessed log.
  action becomes(t: int, l: List[Entry], h: List[Entry], v: List[Entry], g: str -> int, w: List[Entry]): bool = all {
    now' = t, log' = l, honestLog' = h, view' = v, gen' = g, wlog' = w, shown' = showOf(l, v, w, t),
  }

  action honestly(t: int, l: List[Entry], h: List[Entry], v: List[Entry], g: str -> int): bool = all {
    becomes(t, l, h, v, g, wlog), operatorMoves' = operatorMoves,
  }

  action init = all {
    now' = 0, log' = [], honestLog' = [], view' = [], gen' = TrustAnchorPeople.mapBy(_ => 0),
    shown' = { accepts: false, keys: Set() }, operatorMoves' = 0, wlog' = [],
  }

  /// Honest party duty (`Witness` only): an entry counts once the witness has cosigned a head that holds it.
  def honestPartyWaitsForWitness(e: Entry): List[Entry] = if (Witness) wlog.append(e) else wlog

  /// An honest party appends `e`, stamped now, to the served log and to the honest log.
  action appendHonest(e: Entry, g: str -> int): bool = all {
    honestLog.length() < MaxLog, log.length() < MaxLog,
    chainOk(honestLog.append(e), Bootstrap, SignedPkRevoked, CheckAtLogTime),
    becomes(now, log.append(e), honestLog.append(e), view, g, honestPartyWaitsForWitness(e)),
    operatorMoves' = operatorMoves,
  }

  pure def entry(kind: Kind, sub: str, key: Key, t: int, ev: Ev): Entry =
    { kind: kind, sub: sub, key: key, iat: t, at: t, exp: 0, ev: ev, co: Set(), signedAt: t, recovery: Set(),
      founders: Set(), m: 0, jti: 0 }

  /// An honest credential entry: the issuer gives it a `jti` no other credential holds.
  def seatEntry(p: str, k: Key, ev: Ev): Entry = { ...entry(Seat, p, k, now, ev), exp: now + Validity, jti: honestLog.length() + 1 }
  /// The `jti` of `p`'s admin credential in the honest log, which a `revocation` entry names.
  def honestJti(p: str): int = recordsAt(honestLog, now).get(p).jti

  /// The founders who approve the genesis entry, by name order: `Quorum` of them.
  val foundingApprovers: Set[Key] = TrustAnchorPeople.filter(p => TrustAnchorPeople.filter(q => rank(q) < rank(p)).size() < Quorum)
    .map(p => { who: p, gen: 0 })

  /// The first admin approves their own trust anchor admin credential and the issuer logs it as entry 1; with
  /// recovery keys the entry names the recovery holders'. With m-of-n approvals the entry seats every
  /// founder and carries the approvals of `Quorum` of them. The verifier is configured with this entry.
  action genesis = all {
    honestLog.length() == 0, log.length() == 0,
    val single = seatEntry("A1", { who: "A1", gen: 0 }, SelfApproved)
    val multisig = { ...single, kind: Found, sub: "", key: NoKey, ev: ByKey({ who: "A1", gen: 0 }),
                     co: foundingApprovers.exclude(Set({ who: "A1", gen: 0 })).map(f => ByKey(f)),
                     founders: TrustAnchorPeople.map(p => { who: p, gen: 0 }) }
    val g = { ...(if (MultiSig) multisig else single), recovery: if (Bootstrap == "Recovery") RecoveryKeys else Set() }
    all { becomes(now, [g], [g], [g], gen, if (Witness) [g] else []), operatorMoves' = operatorMoves },
  }

  /// An active admin `a` approves a trust anchor admin credential for `p` (a new seat or a renewal); the issuer
  /// signs it and logs it.
  action seat(a: str, p: str): bool = all {
    honestLog.length() > 0, mayAct(a), appendHonest(seatEntry(p, cur(p), ByKey(cur(a))), gen),
  }

  /// Two active admins `a` and `b` approve a seat, a demotion or a revocation for `p` together (m of 2 in force).
  action quorumChange(kind: Kind, a: str, b: str, p: str): bool = all {
    MultiSig, rank(a) < rank(b), honestLog.length() > 0, mayAct(a), mayAct(b),
    kind == Seat or recordsAt(honestLog, now).keys().contains(p),
    val base = if (kind == Seat) seatEntry(p, cur(p), ByKey(cur(a)))
      else { ...entry(kind, p, NoKey, now, ByKey(cur(a))), jti: if (kind == Revoke) honestJti(p) else 0 }
    appendHonest({ ...base, co: Set(ByKey(cur(b))) }, gen),
  }

  /// An active admin replaces their passkey: the successor credential lists the new passkey and is approved by
  /// the old one.
  action rotate(p: str): bool = all {
    mayAct(p), gen.get(p) == 0, appendHonest(seatEntry(p, { who: p, gen: 1 }, ByKey(cur(p))), gen.set(p, 1)),
  }

  /// An active admin `a` approves the successor of `p`'s credential with `role: member`.
  action demote(a: str, p: str): bool = all {
    mayAct(a), recordsAt(honestLog, now).keys().contains(p), appendHonest(entry(Demote, p, NoKey, now, ByKey(cur(a))), gen),
  }

  /// An active admin `a` approves a `haven:RevokeCredential` instruction for `p`'s admin credential.
  action revoke(a: str, p: str): bool = all {
    mayAct(a), recordsAt(honestLog, now).keys().contains(p),
    appendHonest({ ...entry(Revoke, p, NoKey, now, ByKey(cur(a))), jti: honestJti(p) }, gen),
  }

  /// An admin removes their own passkey: a `passkey_revoked` entry, unsigned in 2.0.0, by the owner's passkey in
  /// the fix.
  action removeOwnPasskey(p: str): bool = all {
    mayAct(p), appendHonest(entry(PkRev, p, cur(p), now, if (SignedPkRevoked) ByKey(cur(p)) else Unsigned), gen),
  }

  /// While no admin key is active, a person self-approves a new trust anchor admin credential (2.0.0 re-bootstrap).
  action rebootstrap(p: str): bool = all {
    Bootstrap == "WhileEmpty", honestLog.length() > 0, honestKeys == Set(),
    appendHonest(seatEntry(p, cur(p), SelfApproved), gen),
  }

  /// The recovery keys that approve a recovery, by name order: `Quorum` of them, the first as `ev`.
  val recoveryShares: Set[Key] = RecoveryKeys.filter(k => RecoveryKeys.filter(j => rank(j.who) < rank(k.who)).size() < Quorum)
  val firstShare: Key = RecoveryKeys.filter(k => RecoveryKeys.forall(j => rank(k.who) <= rank(j.who))).fold(NoKey, (_, k) => k)

  /// Two active admins `a` and `b` change m to `m` (m of 2 in force).
  action changeThreshold(a: str, b: str, m: int): bool = all {
    MultiSig, rank(a) < rank(b), honestLog.length() > 0, mayAct(a), mayAct(b),
    m != thresholdAfter(honestLog, Quorum),
    appendHonest({ ...entry(Threshold, "", NoKey, now, ByKey(cur(a))), co: Set(ByKey(cur(b))), m: m }, gen),
  }

  /// While no admin key is active, `Quorum` of the recovery holders the first entry names approve a new admin for
  /// `p`.
  action recover(p: str): bool = all {
    Bootstrap == "Recovery", honestLog.length() > 0, honestKeys == Set(),
    appendHonest({ ...seatEntry(p, cur(p), ByRecovery(firstShare)),
                   co: recoveryShares.exclude(Set(firstShare)).map(k => ByRecovery(k)) }, gen),
  }

  /// The clock advances; admin credentials that are not renewed expire.
  action tick = all { now < MaxTime, honestly(now + 1, log, honestLog, view, gen) }

  /// The verifier fetches the log and keeps it as its head when it accepts it.
  action verify = all { accepted, view != log, honestly(now, log, honestLog, log, gen) }

  /// The operator writes `l` as the served log, provided a verifier would accept it, and shows it to the witness,
  /// which cosigns it as it extends the last log it cosigned.
  action operatorServes(l: List[Entry]): bool = all {
    honestLog.length() > 0, l != log, l.length() <= MaxLog, operatorMoves < MaxOperatorMoves,
    valid(l), not(Pinning) or isPrefix(view, l), not(Witness) or witnessCosigns(l),
    becomes(now, l, honestLog, view, gen, if (witnessCosigns(l)) l else wlog), operatorMoves' = operatorMoves + 1,
  }

  /// The operator serves the log without entry `i`: a fork every verifier that pins its head or trusts the witness
  /// rejects.
  action operatorServesFork(i: int): bool = all {
    ShowForks, i < log.length(), operatorMoves < MaxOperatorMoves,
    val l = log.slice(0, i).concat(log.slice(i + 1, log.length()))
    all { valid(l), becomes(now, l, honestLog, view, gen, wlog), operatorMoves' = operatorMoves + 1 },
  }

  /// The time the operator can give an entry it appends: any instant it chooses, or with a witness the instant it
  /// shows the entry, now.
  def operatorMayStamp(at: int): bool = lastAt <= at and at <= now and (not(Witness) or at == now)

  /// The operator appends a credential seating its own passkey, self-approved, at a time of its choice.
  action operatorSelfSeats(iat: int, at: int): bool = all {
    iat <= at, operatorMayStamp(at),
    operatorServes(log.append({ ...entry(Seat, Operator, OperatorKey, iat, SelfApproved), at: at, exp: iat + Validity,
                                signedAt: now })),
  }

  /// The operator appends an unsigned `passkey_revoked` entry for an active admin passkey, stamped now.
  action operatorRemovesPasskey = all {
    nondet k = oneOf(keysAt(log, now).union(Set(NoKey)))
    all { k != NoKey, operatorServes(log.append(entry(PkRev, k.who, k, now, Unsigned))) },
  }

  /// The operator drops entry `i` and recomputes the hashes after it.
  action operatorDrops(i: int): bool = all {
    i < log.length(), operatorServes(log.slice(0, i).concat(log.slice(i + 1, log.length()))),
  }

  /// The operator serves another history: a first entry seating its own passkey, which also names it as the
  /// recovery key. A witness never cosigns it, since it does not extend the witnessed log.
  action operatorForks = operatorServes([{ ...seatEntry(Operator, OperatorKey, SelfApproved), iat: 0, at: 0,
                                           exp: Validity, signedAt: now, recovery: Set(OperatorKey), jti: 0 }])

  /// A former admin `p`, whose key is no longer active in the honest log, signs a credential seating the
  /// operator's passkey, which the operator dates at `iat` and logs at `at`.
  action formerAdminColludes(p: str, iat: int, at: int): bool = all {
    iat <= at, operatorMayStamp(at), former(p),
    operatorServes(log.append({ ...entry(Seat, Operator, OperatorKey, iat, ByKey(cur(p))), at: at,
                                exp: iat + Validity, signedAt: now })),
  }

  pure def seatsKey(e: Entry, k: Key): bool = (e.kind == Seat and e.key == k) or (e.kind == Found and e.founders.contains(k))

  /// `p` held a trust anchor admin passkey in the honest log that is no longer active.
  def former(p: str): bool =
    honestLog.indices().exists(j => seatsKey(honestLog[j], cur(p))) and not(honestKeys.contains(cur(p)))

  /// Two former admins `p` and `q` (`Colluders` of 2) sign one credential seating the operator's passkey, dated by
  /// the operator.
  action formerAdminsCollude(p: str, q: str, iat: int, at: int): bool = all {
    Colluders > 1, rank(p) < rank(q), iat <= at, operatorMayStamp(at), former(p), former(q),
    operatorServes(log.append({ ...entry(Seat, Operator, OperatorKey, iat, ByKey(cur(p))), co: Set(ByKey(cur(q))),
                                at: at, exp: iat + Validity, signedAt: now })),
  }

  action honestStep = {
    nondet a = oneOf(TrustAnchorPeople)
    nondet p = oneOf(TrustAnchorPeople)
    any { genesis, seat(a, p), rotate(p), demote(a, p), revoke(a, p), removeOwnPasskey(p),
          rebootstrap(p), recover(p),
          all { MultiSig, nondet b = oneOf(TrustAnchorPeople) nondet k = oneOf(Set(Seat, Demote, Revoke))
                any { quorumChange(k, a, b, p), changeThreshold(a, b, 1) } } }
  }

  action operatorStep = {
    nondet iat = oneOf(0.to(MaxTime))
    nondet at = oneOf(0.to(MaxTime))
    nondet i = oneOf(0.to(MaxLog - 1))
    nondet p = oneOf(TrustAnchorPeople)
    any { operatorSelfSeats(iat, at), operatorRemovesPasskey, operatorDrops(i), operatorForks,
          formerAdminColludes(p, iat, at),
          all { Colluders > 1, nondet q = oneOf(TrustAnchorPeople) formerAdminsCollude(p, q, iat, at) },
          operatorServesFork(i) }
  }

  action step = any { honestStep, operatorStep, tick, verify }

  // --- guarantees ------------------------------------------------------------------------------------------------

  pure def byOperator(e: Entry): bool = approvals(e).exists(a => match a {
    | ByKey(k) => k.who == Operator
    | SelfApproved => e.sub == Operator
    | Unsigned => false
    | ByRecovery(k) => k.who == Operator
  })

  pure def inList(l: List[Entry], e: Entry): bool = l.indices().exists(j => l[j] == e)

  /// A former admin's passkey seats the operator before entry `i` of `l` (see `removedAdminApprovesNothingNew`).
  pure def colludedBefore(l: List[Entry], i: int): bool =
    0.to(i - 1).exists(j => l[j].kind == Seat and l[j].sub == Operator and not(byOperator(l[j])))

  /// operatorAloneSeatsNoAdmin: a log a verifier accepts holds no entry approved by the operator's own passkey or
  /// self-approved by the operator, unless a passkey assertion by someone else seated the operator before it. The
  /// operator, with every signing key and the log server, seats no trust anchor admin and acts as none without a
  /// passkey assertion by someone else.
  invariant operatorAloneSeatsNoAdmin =
    accepted implies log.indices().forall(i => byOperator(log[i]) implies colludedBefore(log, i))

  /// operatorAloneCannotEmptyAdmins: every `passkey_revoked` entry in a log a verifier accepts was made by an
  /// honest party. The operator alone removes no admin passkey, so it cannot empty the admin set by removals and
  /// reopen a bootstrap.
  invariant operatorAloneCannotEmptyAdmins =
    accepted implies log.indices().forall(i => log[i].kind == PkRev implies inList(honestLog, log[i]))

  /// Entry `r`, after `prefix`, removes `k`: a demotion of its holder, a `revocation` of the holder's credential by
  /// `jti`, or a `passkey_revoked` entry for it.
  pure def removes(prefix: List[Entry], r: Entry, k: Key): bool = match r.kind {
    | Demote => r.sub == k.who
    | Revoke => recordsAt(prefix, r.at).keys().contains(k.who) and recordsAt(prefix, r.at).get(k.who).jti == r.jti
    | PkRev => r.key == k
    | _ => false
  }

  /// A removal of `k` the verifier has accepted stands before entry `i`: no seat of `k` follows it there.
  def seenRemovalStands(l: List[Entry], i: int, k: Key): bool = 0.to(i - 1).exists(j =>
    removes(l.slice(0, j), l[j], k) and inList(view, l[j]) and (j + 1).to(i - 1).forall(m => not(l[m].kind == Seat and l[m].key == k))
  )

  /// removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey
  /// (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log,
  /// by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the
  /// operator can withhold it (see `removalNotYetSeenIsWithheld`).
  invariant removedAdminApprovesNothingNew = accepted implies log.indices().forall(i => approvals(log[i]).forall(a => match a {
    | ByKey(k) =>
      k.who == Operator or inList(honestLog, log[i]) or keysAt(honestLog, log[i].signedAt).contains(k) or
        not(seenRemovalStands(log, i, k))
    | _ => true
  }))

  /// pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the
  /// first entry is the one it was configured with.
  invariant pinnedVerifierRejectsFork =
    accepted implies (isPrefix(view, log) and (if (honestLog.length() > 0) log[0] == honestLog[0] else true))

  /// Residual, not a guarantee: every honest approval in an accepted log was made while its key was active in the
  /// honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's
  /// approval before the lapse.
  val removalNotYetSeenIsWithheld = accepted implies log.indices().forall(i => approvals(log[i]).forall(a => match a {
    | ByKey(k) => k.who == Operator or inList(honestLog, log[i]) or keysAt(honestLog, log[i].signedAt).contains(k)
    | _ => true
  }))

  /// No admin is seated into a log whose admin keys are all gone, after the first entry.
  val nobodySeatedIntoEmptyLog = accepted implies log.indices().forall(i =>
    (i > 0 and log[i].kind == Seat) implies keysAt(log.slice(0, i), log[i].at) != Set()
  )

  // --- observations ----------------------------------------------------------------------------------------------

  /// A verifier holds a head and rejects the valid log served now: a fork.
  val forkDetected = view.length() > 0 and log.length() > 0 and valid(log) and not(accepted)
  /// An accepted log changes m.
  val thresholdChanged = accepted and log.indices().exists(i => log[i].kind == Threshold)
  /// An accepted log seats an admin through `Quorum` recovery shares after every admin key was gone.
  val recoveredByShares = accepted and log.indices().exists(i =>
    i > 0 and log[i].kind == Seat and (match log[i].ev { | ByRecovery(_) => true | _ => false }) and
      approvals(log[i]).size() >= Quorum and keysAt(log.slice(0, i), log[i].at) == Set())

  /// An accepted log seats an admin approved by `Quorum` distinct passkeys.
  val quorumSeat = accepted and log.indices().exists(i => i > 0 and log[i].kind == Seat and approvals(log[i]).size() >= Quorum and Quorum > 1)
  /// An accepted log holds an entry after a change of m, checked against the new m.
  val changedThresholdApplies = accepted and log.indices().exists(i => log[i].kind == Threshold and i + 1 < log.length())

  def activeWho(l: List[Entry]): Set[str] = keysAt(l, now).map(k => k.who)

  /// Two trust anchor admins are seated in an accepted log.
  observation aSecondAdminIsSeated = accepted and activeWho(log).contains("A1") and activeWho(log).contains("A2")

  /// An admin's rotated passkey is active in an accepted log.
  observation aPasskeyIsRotated = accepted and keysAt(log, now).exists(k => k.gen == 1)

  /// An accepted log demotes or revokes an admin while another stays seated.
  observation anAdminIsRemoved =
    accepted and log.indices().exists(i => log[i].kind == Demote or log[i].kind == Revoke) and keysAt(log, now) != Set()

  /// The verifier accepted a log of three entries or more.
  observation theVerifierFollowsTheLog = view.length() >= 3
}

/// 2.0.0, and #18's head 82c4c76, whose key log rules are the same.
module logV200 {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false).*
}

/// The fix with recovery keys: self-approval for the first entry only, which names the recovery keys; a later
/// re-bootstrap needs a recovery key; signed `passkey_revoked`; approver active at `iat` and `at`; pinned head.
module logDesignRecovery {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false).*

  /// After every admin key is gone, a recovery key seats a new admin.
  observation recoveryAfterAllAdminsLost = not(nobodySeatedIntoEmptyLog)
}

/// The fix without recovery keys: self-approval for the first entry only, ever.
module logDesignGenesisOnly {
  import keyLog(Bootstrap = "GenesisOnly", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false).*

  /// Once every admin key is gone, nobody is ever seated again.
  invariant noRecoveryAfterAllAdminsLost = nobodySeatedIntoEmptyLog
}

/// The recovery fix without the check at `at`: only `iat` decides whether the approver was active.
module logDesignNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false).*
}

/// 2.0.0 with a pinned head added: what still breaks without the other fixes.
module logV200Pinned {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false).*
}

/// 2.0.0 with a pinned head and signed `passkey_revoked`: bootstrap still reopens once admin credentials lapse.
module logV200PinnedSignedRemovals {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false).*
}

// --- the combined design ------------------------------------------------------------------------------------------

/// Combined design, minimal: `logDesignRecovery` with one approver per entry and no witness.
module logCombinedMinimal {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
}

/// Combined design + m-of-n (2 of 2 founders, 2 of 2 recovery shares) for genesis, recovery, m, seats and removals.
module logCombinedQuorum {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = false, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
}

/// Negative control: the people of `logCombinedQuorum` with m = 1.
module logCombinedQuorumK1 {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 1, QuorumAdminChanges = true,
                Witness = false, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
}

/// Negative control: `logCombinedQuorumK1` without the check at `at`.
module logCombinedQuorumK1NoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 1, QuorumAdminChanges = true,
                Witness = false, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
}

/// Negative control: m-of-n for genesis, recovery and m only; one admin seats and removes.
module logCombinedQuorumGenesisOnly {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
}

/// Combined design + witness: one approver per entry, heads cosigned by a witness.
module logCombinedWitness {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = true, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
}

/// `logCombinedWitness` without pinning: the verifier keeps no head of its own.
module logCombinedWitnessNoPinning {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = true, Colluders = 1, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
}

/// Combined design, full: m-of-n and witness, against an operator holding m former admins' passkeys.
module logCombinedFull {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
}

/// Negative control: `logCombinedFull` without the witness.
module logCombinedFullNoWitness {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = false, Colluders = 2, ShowForks = true).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
}

/// Negative control: `logCombinedWitness` without the check at `at`.
module logCombinedWitnessNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = true, Colluders = 1, ShowForks = true).*
}

/// Negative control: `logCombinedFull` without the check at `at`.
module logCombinedFullNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = true).*
}
