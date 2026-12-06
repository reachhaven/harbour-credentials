/// The trust anchor key log of docs/specs/passkey-evidence.md §4.5 and the trust anchor approvals it decides
/// (§4.3 step 5.1). Spec roles only: the operator (holds every issuer signing key and writes the log, §1), trust
/// anchor admins with passkeys, a recovery key holder, and a verifier that keeps the head it last accepted.
///
/// Every key log entry is abstract: a credential entry that seats an admin (`Seat`) or demotes one (`Demote`), a
/// `revocation` entry (`Revoke`) and a `passkey_revoked` entry (`PkRev`). The JWT, the hash chain and the WebAuthn
/// bytes are given: the operator recomputes any hash and signs any credential, but makes no passkey assertion for a
/// key it does not hold. What the evidence of an entry says is `ev`; when its passkey really signed is `signedAt`.
module keyLog {
  type Key = { who: str, gen: int }
  type Kind = Seat | Demote | Revoke | PkRev
  /// The evidence an entry carries: a passkey assertion by `ByKey(k)`, the logged credential's own passkey
  /// (`SelfApproved`, the bootstrap of §4.5 chain check 2), none (`Unsigned`), or a recovery key named in the first
  /// entry (`ByRecovery(k)`, the proposed fix).
  type Ev = ByKey(Key) | SelfApproved | Unsigned | ByRecovery(Key)
  type Entry = {
    kind: Kind, sub: str, key: Key, iat: int, at: int, exp: int, ev: Ev, signedAt: int, recovery: Set[Key]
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
  /// The last instant of the clock.
  const MaxTime: int
  /// Seconds of validity the issuer gives an admin credential, in clock steps.
  const Validity: int
  /// The longest log.
  const MaxLog: int
  /// How many logs the operator serves of its own making.
  const MaxOperatorMoves: int

  val TrustAnchorPeople = Set("A1", "A2")
  val Operator = "X"
  val RecoveryHolder = "R"
  val OperatorKey: Key = { who: Operator, gen: 0 }
  val RecoveryKey: Key = { who: RecoveryHolder, gen: 0 }
  val NoKey: Key = { who: "", gen: 0 }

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
  /// What a verifier fetching the served log now shows; a function of the other variables, kept for the replay.
  var shown: Shown
  /// How many logs the operator served of its own making.
  var operatorMoves: int

  // --- replay (§4.5) -------------------------------------------------------------------------------------------

  type AdminRecord = { keys: Set[Key], iat: int, exp: int }
  type Shown = { accepts: bool, keys: Set[Key] }

  pure def without(m: str -> AdminRecord, s: str): str -> AdminRecord = m.keys().exclude(Set(s)).mapBy(x => m.get(x))

  /// The admin records after every entry with `at <= t`, in order (§4.5 "Replay").
  pure def recordsAt(l: List[Entry], t: int): str -> AdminRecord = l.foldl(Map(), (m, e) =>
    if (e.at > t) m
    else match e.kind {
      | Seat => m.put(e.sub, { keys: Set(e.key), iat: e.iat, exp: e.exp })
      | Demote => without(m, e.sub)
      | Revoke => without(m, e.sub)
      | PkRev => if (m.keys().contains(e.sub)) m.set(e.sub, { ...m.get(e.sub), keys: m.get(e.sub).keys.exclude(Set(e.key)) }) else m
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

  /// §4.5 chain check 2 and 3 for entry `i`, against the entries before it, in the variant's rules. An approval
  /// by the seated passkey itself is a self-approval, whoever the issuer names as approver.
  pure def entryOk(prefix: List[Entry], i: int, e: Entry, bootstrap: str, signedPk: bool, checkAt: bool): bool =
    e.iat <= e.at and match e.ev {
      | ByKey(k) =>
        if (e.kind == PkRev) approvedBy(prefix, e, k, checkAt) or k == e.key
        else approvedBy(prefix, e, k, checkAt) or (k == e.key and selfOk(prefix, i, e, bootstrap))
      | SelfApproved => approvedBy(prefix, e, e.key, checkAt) or selfOk(prefix, i, e, bootstrap)
      | Unsigned => e.kind == PkRev and not(signedPk)
      | ByRecovery(k) =>
        if (bootstrap == "Recovery" and e.kind == Seat and i > 0) prefix[0].recovery.contains(k) and emptyAt(prefix, e) else false
    }

  pure def chainOk(l: List[Entry], bootstrap: str, signedPk: bool, checkAt: bool): bool =
    l.indices().forall(i =>
      (if (i == 0) true else l[i - 1].at <= l[i].at) and entryOk(l.slice(0, i), i, l[i], bootstrap, signedPk, checkAt)
    )

  pure def isPrefix(p: List[Entry], l: List[Entry]): bool =
    if (p.length() <= l.length()) p.indices().forall(i => p[i] == l[i]) else false

  def valid(l: List[Entry]): bool = l.length() > 0 and chainOk(l, Bootstrap, SignedPkRevoked, CheckAtLogTime)

  /// What a verifier that fetches the log now concludes: the log replays, and with `Pinning` it extends the head.
  def acceptedLog(l: List[Entry]): bool = valid(l) and (not(Pinning) or isPrefix(view, l))

  val accepted = acceptedLog(log)
  val lastAt = if (log.length() == 0) 0 else log[log.length() - 1].at
  val honestKeys = keysAt(honestLog, now)
  def cur(p: str): Key = { who: p, gen: gen.get(p) }
  def mayAct(p: str): bool = honestKeys.contains(cur(p))

  /// What a verifier that fetches `l` at `t` with head `v` shows: whether it accepts the log, and the admin passkeys
  /// active at `t` if it does.
  pure def showOf(l: List[Entry], v: List[Entry], t: int, bootstrap: str, signedPk: bool, checkAt: bool, pin: bool): Shown = {
    val ok = l.length() > 0 and chainOk(l, bootstrap, signedPk, checkAt) and (not(pin) or isPrefix(v, l))
    { accepts: ok, keys: if (ok) keysAt(l, t) else Set() }
  }

  // --- actions ---------------------------------------------------------------------------------------------------

  /// Every variable after a step: the clock, the served log, the honest log, the head and the generations.
  action becomes(t: int, l: List[Entry], h: List[Entry], v: List[Entry], g: str -> int): bool = all {
    now' = t, log' = l, honestLog' = h, view' = v, gen' = g,
    shown' = showOf(l, v, t, Bootstrap, SignedPkRevoked, CheckAtLogTime, Pinning),
  }

  action honestly(t: int, l: List[Entry], h: List[Entry], v: List[Entry], g: str -> int): bool = all {
    becomes(t, l, h, v, g), operatorMoves' = operatorMoves,
  }

  action init = all {
    now' = 0, log' = [], honestLog' = [], view' = [], gen' = TrustAnchorPeople.mapBy(_ => 0),
    shown' = { accepts: false, keys: Set() }, operatorMoves' = 0,
  }

  /// An honest party appends `e`, stamped now, to the served log and to the honest log.
  action appendHonest(e: Entry, g: str -> int): bool = all {
    honestLog.length() < MaxLog, log.length() < MaxLog,
    chainOk(honestLog.append(e), Bootstrap, SignedPkRevoked, CheckAtLogTime),
    honestly(now, log.append(e), honestLog.append(e), view, g),
  }

  pure def entry(kind: Kind, sub: str, key: Key, t: int, ev: Ev): Entry =
    { kind: kind, sub: sub, key: key, iat: t, at: t, exp: 0, ev: ev, signedAt: t, recovery: Set() }

  def seatEntry(p: str, k: Key, ev: Ev): Entry = { ...entry(Seat, p, k, now, ev), exp: now + Validity }

  /// The first admin approves their own trust anchor admin credential and the issuer logs it as entry 1; with
  /// recovery keys the entry names the recovery holder's. The verifier is configured with this entry.
  action genesis = all {
    honestLog.length() == 0, log.length() == 0,
    val g = { ...seatEntry("A1", { who: "A1", gen: 0 }, SelfApproved),
              recovery: if (Bootstrap == "Recovery") Set(RecoveryKey) else Set() }
    honestly(now, [g], [g], [g], gen),
  }

  /// An active admin `a` approves a trust anchor admin credential for `p` (a new seat or a renewal); the issuer
  /// signs it and logs it.
  action seat(a: str, p: str): bool = all {
    honestLog.length() > 0, mayAct(a), appendHonest(seatEntry(p, cur(p), ByKey(cur(a))), gen),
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
    mayAct(a), recordsAt(honestLog, now).keys().contains(p), appendHonest(entry(Revoke, p, NoKey, now, ByKey(cur(a))), gen),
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

  /// While no admin key is active, the recovery key named in the first entry approves a new admin for `p`.
  action recover(p: str): bool = all {
    Bootstrap == "Recovery", honestLog.length() > 0, honestKeys == Set(),
    appendHonest(seatEntry(p, cur(p), ByRecovery(RecoveryKey)), gen),
  }

  /// The clock advances; admin credentials that are not renewed expire.
  action tick = all { now < MaxTime, honestly(now + 1, log, honestLog, view, gen) }

  /// The verifier fetches the log and keeps it as its head when it accepts it.
  action verify = all { accepted, view != log, honestly(now, log, honestLog, log, gen) }

  /// The operator writes `l` as the served log, provided a verifier would accept it.
  action operatorServes(l: List[Entry]): bool = all {
    honestLog.length() > 0, l != log, l.length() <= MaxLog, acceptedLog(l), operatorMoves < MaxOperatorMoves,
    becomes(now, l, honestLog, view, gen), operatorMoves' = operatorMoves + 1,
  }

  /// The operator appends a credential seating its own passkey, self-approved, at a time of its choice.
  action operatorSelfSeats(iat: int, at: int): bool = all {
    iat <= at, lastAt <= at, at <= now,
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
  /// recovery key.
  action operatorForks = operatorServes([{ ...seatEntry(Operator, OperatorKey, SelfApproved), iat: 0, at: 0,
                                           exp: Validity, signedAt: now, recovery: Set(OperatorKey) }])

  /// A former admin `p`, whose key is no longer active in the honest log, signs a credential seating the
  /// operator's passkey, which the operator dates at `iat` and logs at `at`.
  action formerAdminColludes(p: str, iat: int, at: int): bool = all {
    iat <= at, lastAt <= at, at <= now,
    honestLog.indices().exists(j => honestLog[j].kind == Seat and honestLog[j].key == cur(p)),
    not(honestKeys.contains(cur(p))),
    operatorServes(log.append({ ...entry(Seat, Operator, OperatorKey, iat, ByKey(cur(p))), at: at,
                                exp: iat + Validity, signedAt: now })),
  }

  action honestStep = {
    nondet a = oneOf(TrustAnchorPeople)
    nondet p = oneOf(TrustAnchorPeople)
    any { genesis, seat(a, p), rotate(p), demote(a, p), revoke(a, p), removeOwnPasskey(p),
          rebootstrap(p), recover(p) }
  }

  action operatorStep = {
    nondet iat = oneOf(0.to(MaxTime))
    nondet at = oneOf(0.to(MaxTime))
    nondet i = oneOf(0.to(MaxLog - 1))
    nondet p = oneOf(TrustAnchorPeople)
    any { operatorSelfSeats(iat, at), operatorRemovesPasskey, operatorDrops(i), operatorForks,
          formerAdminColludes(p, iat, at) }
  }

  action step = any { honestStep, operatorStep, tick, verify }

  // --- guarantees ------------------------------------------------------------------------------------------------

  pure def byOperator(e: Entry): bool = match e.ev {
    | ByKey(k) => k.who == Operator
    | SelfApproved => e.sub == Operator
    | Unsigned => false
    | ByRecovery(k) => k.who == Operator
  }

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

  pure def removes(r: Entry, k: Key): bool =
    ((r.kind == Demote or r.kind == Revoke) and r.sub == k.who) or (r.kind == PkRev and r.key == k)

  /// A removal of `k` the verifier has accepted stands before entry `i`: no seat of `k` follows it there.
  def seenRemovalStands(l: List[Entry], i: int, k: Key): bool = 0.to(i - 1).exists(j =>
    removes(l[j], k) and inList(view, l[j]) and (j + 1).to(i - 1).forall(m => not(l[m].kind == Seat and l[m].key == k))
  )

  /// removedAdminApprovesNothingNew: no entry of an accepted log is approved, after a removal of its passkey
  /// (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log,
  /// by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the
  /// operator can withhold it (see `removalNotYetSeenIsWithheld`).
  invariant removedAdminApprovesNothingNew = accepted implies log.indices().forall(i => match log[i].ev {
    | ByKey(k) =>
      k.who == Operator or inList(honestLog, log[i]) or keysAt(honestLog, log[i].signedAt).contains(k) or
        not(seenRemovalStands(log, i, k))
    | _ => true
  })

  /// pinnedVerifierRejectsFork: a verifier only accepts a log that extends the head it accepted before, and the
  /// first entry is the one it was configured with.
  invariant pinnedVerifierRejectsFork =
    accepted implies (isPrefix(view, log) and (if (honestLog.length() > 0) log[0] == honestLog[0] else true))

  /// Residual, not a guarantee: every honest approval in an accepted log was made while its key was active in the
  /// honest log. Breaks when the operator withholds a removal no verifier has seen, or dates a lapsed admin's
  /// approval before the lapse.
  val removalNotYetSeenIsWithheld = accepted implies log.indices().forall(i => match log[i].ev {
    | ByKey(k) => k.who == Operator or inList(honestLog, log[i]) or keysAt(honestLog, log[i].signedAt).contains(k)
    | _ => true
  })

  /// No admin is seated into a log whose admin keys are all gone, after the first entry.
  val nobodySeatedIntoEmptyLog = accepted implies log.indices().forall(i =>
    (i > 0 and log[i].kind == Seat) implies keysAt(log.slice(0, i), log[i].at) != Set()
  )

  // --- observations ----------------------------------------------------------------------------------------------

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

/// #18's head (82c4c76): self-approval while no admin key is active, unsigned `passkey_revoked`, no pinning.
module logAt82c4c76 {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*
}

/// 2.0.0 (the branch): the key log rules did not change from 82c4c76.
module logV200 {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*
}

/// The fix with recovery keys: self-approval for the first entry only, which names the recovery keys; a later
/// re-bootstrap needs a recovery key; signed `passkey_revoked`; approver active at `iat` and `at`; pinned head.
module logDesignRecovery {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*

  /// After every admin key is gone, a recovery key seats a new admin.
  observation recoveryAfterAllAdminsLost = not(nobodySeatedIntoEmptyLog)
}

/// The fix without recovery keys: self-approval for the first entry only, ever.
module logDesignGenesisOnly {
  import keyLog(Bootstrap = "GenesisOnly", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*

  /// Once every admin key is gone, nobody is ever seated again.
  invariant noRecoveryAfterAllAdminsLost = nobodySeatedIntoEmptyLog
}

/// The recovery fix without the check at `at`: only `iat` decides whether the approver was active.
module logDesignNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*
}

/// 2.0.0 with a pinned head added: what still breaks without the other fixes.
module logV200Pinned {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*
}

/// 2.0.0 with a pinned head and signed `passkey_revoked`: bootstrap still reopens once admin credentials lapse.
module logV200PinnedSignedRemovals {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2).*
}
