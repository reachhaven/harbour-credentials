/// The trust anchor key log of docs/specs/passkey-evidence.md §4.5 and the trust anchor approvals it decides
/// (§4.3 step 5.1). Spec roles only: the operator (holds every issuer signing key and writes the log, §1), trust
/// anchor admins with passkeys, recovery key holders, a witness, and a verifier that keeps the head it last accepted.
///
/// Every key log entry is abstract: a credential entry that seats an admin (`Seat`) or demotes one (`Demote`), a
/// `revocation` entry (`Revoke`), a `passkey_revoked` entry (`PkRev`), and, with m-of-n approvals, a genesis entry
/// that seats every founding admin at once (`Found`), an entry that changes m (`Threshold`, new value in `m`) and,
/// with `ShareRotation`, an entry that replaces the recovery shares (`Shares`, new shares in `recovery`). The JWT, the
/// hash chain and the WebAuthn bytes are given: the
/// operator recomputes any hash and signs any credential, but makes no passkey assertion for a key it does not hold.
/// What the evidence of an entry says is `ev`, with the further evidence objects of a quorum in `co`; when its
/// passkeys really signed is `signedAt`. A credential entry carries its `jti`; a `revocation` entry carries the `jti`
/// of the credential it revokes (§4.5 "Replay").
module keyLog {
  type Key = { who: str, gen: int }
  type Kind = Seat | Demote | Revoke | PkRev | Found | Threshold | Shares
  /// The evidence an entry carries: a passkey assertion by `ByKey(k)`, the logged credential's own passkey
  /// (`SelfApproved`, the bootstrap of §4.5 chain check 2), none (`Unsigned`), or a recovery key named in the first
  /// entry (`ByRecovery(k)`, the proposed fix).
  type Ev = ByKey(Key) | SelfApproved | Unsigned | ByRecovery(Key)
  /// `key2` is a second passkey the logged credential lists (`NoKey` when it lists one). `nonce` stands for what
  /// makes the signed content of an entry unique: the `jti` of a credential, the nonce of an instruction.
  type Entry = {
    kind: Kind, sub: str, key: Key, key2: Key, iat: int, at: int, exp: int, ev: Ev, co: Set[Ev], signedAt: int,
    recovery: Set[Key], founders: Set[Key], m: int, jti: int, nonce: int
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
  /// Whether a witness cosigns the log heads, in the style of a C2SP tlog-witness: it cosigns a head only as a
  /// consistent extension of the head it cosigned before, at the time it is shown, and the verifier takes an entry's
  /// `at` from the witness and accepts only the log the witness cosigned last. An RFC 3161 time-stamping authority
  /// gives a time but not that consistency check.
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
  /// World: whether an admin holds a second passkey, listed in the same credential, which also replaces a lost first
  /// one (the trust anchor's counterpart of an organisation admin's recovery passkey).
  const SecondPasskeys: bool
  /// Rule: whether a quorum counts admins, each once whatever the number of their passkeys, instead of passkeys.
  const QuorumByPerson: bool
  /// Rule: whether a `passkey_revoked` entry for another admin's passkey needs the approvals of a removal.
  const PkRevNeedsQuorum: bool
  /// Attacker: whether the operator also holds the passkeys their owners rotated away, not only the current passkeys
  /// of removed or lapsed admins.
  const RotatedOutKeys: bool
  /// Attacker: whether the passkeys and recovery shares the operator can use sign any entry (a removal, a change of
  /// m, a credential that gives an admin the operator's passkey), not only a seat of the operator.
  const ColludersSignAnything: bool
  /// Attacker: the current admins whose passkeys sign what the operator shows them: misled by the approval screen or
  /// a batch, robbed of a passkey they have not replaced yet, or disloyal. The operator renders the screen and a key
  /// log entry may ride in a batch, so one screen can mislead every approving admin at once: then all of them are
  /// insiders, as in `logAllTwoInsiders` (S56).
  const Insiders: Set[str]
  /// Attacker: the recovery shareholders whose shares the operator holds.
  const RecoveryColluders: Set[str]
  /// Attacker: whether the operator logs an entry again, with the signatures it already carries.
  const Relogging: bool
  /// Rule: whether the passkey that approves its own `passkey_revoked` entry must be active like any approver.
  /// Without it a passkey that no record lists any more still signs its own removal.
  const RemovalByActiveKey: bool
  /// Rule: which entries the chain check refuses to see twice: "No", "Credentials" (2.0.0: a `jti` is logged once)
  /// or "All" (every entry: the nonce of an instruction is logged once too).
  const LoggedOnce: str
  /// Rule: whether a `revocation` entry removes the admin the revoked credential was issued to, whichever of their
  /// credentials is current. Without it, it removes a record only while that record still has the revoked `jti`.
  const RevokeRemovesHolder: bool
  /// World: whether the admins raise m to 2 again after they lowered it.
  const ThresholdRaises: bool
  /// Candidate rule: whether a seat that ends later than its holder's seat needs m approvals, the holder's own
  /// renewal included. Without it a credential approved by its holder's own passkeys alone renews the seat as well as
  /// changing the passkeys. With it, an own change of passkeys keeps the holder's `exp`.
  const RenewalNeedsQuorum: bool
  /// Candidate rule: whether recovery is open while fewer admins than m have an active passkey, not only while none
  /// has, for someone who has no active passkey. An entry that carries a recovery share is then a recovery: it counts
  /// recovery shares alone and needs m of them, so an admin's passkey and a share never fill one quorum together.
  const RecoveryBelowQuorum: bool
  /// Rule: the lowest m a change of m may set. 2 in the decided design: no single admin and no single stolen passkey
  /// acts on the security layer, whatever the admins decide later. 1 is the 2.0.0 bound.
  const MinQuorum: int
  /// Rule: whether m admins can replace the recovery shares with a `Shares` entry, so that a lost or leaked share does
  /// not stay in force. Without it the first entry's recovery shares are the only ones there ever are.
  const ShareRotation: bool
  /// Rule: whether recovery counts against a threshold of its own, set by the first entry (`Quorum`) and by a `Shares`
  /// entry, instead of the m in force. Without it a change of m changes what recovery needs, and an m above the
  /// number of recovery shares leaves recovery out of reach for good.
  const RecoveryThreshold: bool
  /// Rule (`Witness` only): the honest parties read the anchored log and submit only an entry that passes the chain
  /// check on it, and the replay skips an anchored entry that fails. The model gives the witness no failing entry
  /// instead. Without it they build on their own record, the honest log, and an entry that fails on the anchored log
  /// is anchored anyway, after which no log replays.
  const AnchorChecks: bool
  /// Rule: no honest entry lists a passkey again once it is no longer active. A seat lists the person's passkey only
  /// while it is still active; a person whose passkey was removed or whose seat lapsed registers a new one, and a
  /// second passkey that was removed is not added again. Without it the honest parties list the person's passkey
  /// again, and the model then counts it as honest, which takes it from the operator. With it a passkey that leaves
  /// the honest set stays a former one for good.
  const FreshPasskeys: bool

  val Operator = "X"
  val OperatorKey: Key = { who: Operator, gen: 0 }
  val RecoveryKeys: Set[Key] = RecoveryHolders.map(r => { who: r, gen: 0 })
  val NoKey: Key = { who: "", gen: 0 }
  /// The recovery share that is lost or leaks, and the share that replaces it (`ShareRotation`).
  val ReplacedShare: Key = { who: "R1", gen: 0 }
  val NewShare: Key = { who: "R3", gen: 0 }
  /// A fixed order of the people, for the actions that pick the first approvers. Distinct for A1 to A9: a module with
  /// other admin names adds them here, or two of them share a rank and a founder `jti`.
  pure def rank(p: str): int =
    if (p == "A1" or p == "R1" or p == "R") 1 else if (p == "A2" or p == "R2") 2 else if (p == "A4") 4 else if (p == "A5") 5
    else if (p == "A6") 6 else if (p == "A7") 7 else if (p == "A8") 8 else if (p == "A9") 9 else 3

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
      | Seat => m.put(e.sub, { keys: Set(e.key, e.key2).exclude(Set(NoKey)), iat: e.iat, exp: e.exp, jti: e.jti })
      | Demote => without(m, e.sub)
      | Revoke => m.keys().filter(s => m.get(s).jti == e.jti or (RevokeRemovesHolder and s == e.sub)).fold(m, (acc, s) => without(acc, s))
      | PkRev => if (m.keys().contains(e.sub)) m.set(e.sub, { ...m.get(e.sub), keys: m.get(e.sub).keys.exclude(Set(e.key)) }) else m
      | Found => e.founders.fold(m, (acc, f) => acc.put(f.who, { keys: Set(f), iat: e.iat, exp: e.exp, jti: founderJti(e, f.who) }))
      | Threshold => m
      | Shares => m
    }
  )

  /// `keysAt(t)`: the admin passkeys active at `t`.
  pure def keysAt(l: List[Entry], t: int): Set[Key] = {
    val m = recordsAt(l, t)
    m.keys().filter(s => m.get(s).iat <= t and t <= m.get(s).exp).fold(Set(), (acc, s) => acc.union(m.get(s).keys))
  }

  /// The admin whose record lists passkey `k` at `t`, or "" when none does.
  pure def ownerAt(l: List[Entry], t: int, k: Key): str = {
    val m = recordsAt(l, t)
    m.keys().filter(s => m.get(s).keys.contains(k)).fold("", (_, s) => s)
  }

  /// The admin passkey `k` counts for at `t`: the one whose record lists it, or the person it is named for while no
  /// record lists it.
  pure def ownerOf(l: List[Entry], t: int, k: Key): str = if (ownerAt(l, t, k) != "") ownerAt(l, t, k) else k.who

  pure def approvedBy(prefix: List[Entry], e: Entry, k: Key, checkAt: bool): bool =
    keysAt(prefix, e.iat).contains(k) and (not(checkAt) or keysAt(prefix, e.at).contains(k))

  pure def emptyAt(prefix: List[Entry], e: Entry): bool =
    keysAt(prefix, e.iat) == Set() and keysAt(prefix, e.at) == Set()

  /// The admins with an active passkey in `l` at `t`.
  pure def activeAdmins(l: List[Entry], t: int): Set[str] = keysAt(l, t).map(k => ownerOf(l, t, k))

  /// Fewer admins than the m in force after `prefix` have an active passkey at `t`.
  pure def belowQuorumAt(prefix: List[Entry], t: int): bool =
    activeAdmins(prefix, t).size() < thresholdAfter(prefix, Quorum)

  /// Recovery is open for entry `e`: no admin passkey is active at its `iat` nor at its `at`, or with
  /// `RecoveryBelowQuorum` fewer admins than m at both and `e.sub` is none of them. So a recovery never rewrites the
  /// seat of an admin who still has an active passkey. While no passkey is active that holds for everyone, so the
  /// design's own recovery is the same either way.
  pure def recoveryOpen(prefix: List[Entry], e: Entry): bool =
    if (RecoveryBelowQuorum)
      belowQuorumAt(prefix, e.iat) and belowQuorumAt(prefix, e.at) and
        not(activeAdmins(prefix, e.iat).union(activeAdmins(prefix, e.at)).contains(e.sub))
    else emptyAt(prefix, e)

  pure def isShare(a: Ev): bool = match a { | ByRecovery(_) => true | _ => false }

  /// The bootstrap of §4.5 chain check 2 under the variant's rule: a seat approved by its own passkey.
  pure def selfOk(prefix: List[Entry], i: int, e: Entry, bootstrap: str): bool =
    e.kind == Seat and e.key.who == e.sub and (if (bootstrap == "WhileEmpty") emptyAt(prefix, e) else i == 0)

  /// One evidence object of entry `i` under the variant's rules. An approval by the seated passkey itself is a
  /// self-approval, whoever the issuer names as approver.
  pure def approvalOk(prefix: List[Entry], i: int, e: Entry, a: Ev, bootstrap: str, signedPk: bool, checkAt: bool): bool =
    match a {
      | ByKey(k) =>
        if (e.kind == PkRev) approvedBy(prefix, e, k, checkAt) or (not(RemovalByActiveKey) and k == e.key)
        else if (e.kind == Found) i == 0 and e.founders.contains(k)
        else approvedBy(prefix, e, k, checkAt) or (k == e.key and selfOk(prefix, i, e, bootstrap))
      | SelfApproved => approvedBy(prefix, e, e.key, checkAt) or selfOk(prefix, i, e, bootstrap)
      | Unsigned => e.kind == PkRev and not(signedPk)
      | ByRecovery(k) =>
        if (bootstrap == "Recovery" and e.kind == Seat and i > 0) sharesAfter(prefix).contains(k) and recoveryOpen(prefix, e) else false
    }

  pure def approvals(e: Entry): Set[Ev] = Set(e.ev).union(e.co)

  pure def approvalKey(e: Entry, a: Ev): Key = match a {
    | ByKey(k) => k | SelfApproved => e.key | Unsigned => NoKey | ByRecovery(k) => k
  }

  /// A passkey rotation or renewal: a seat approved only by passkeys the record of the seated admin lists. Whose a
  /// passkey is follows from the log, not from a name the issuer gives it (§4.5: a `credentialId` belongs to one
  /// `sub`). Every seat carries an `exp` of its own, so such an entry may renew the seat as well.
  pure def ownRenewal(prefix: List[Entry], e: Entry): bool =
    e.kind == Seat and approvals(e).forall(a => match a { | ByKey(k) => ownerOf(prefix, e.iat, k) == e.sub | _ => false })

  /// Seat `e` ends later than the seat its holder has after `prefix`, or seats someone who has none: more than a
  /// change of passkeys.
  pure def extendsSeat(prefix: List[Entry], e: Entry): bool = {
    val records = recordsAt(prefix, e.at)
    e.kind == Seat and (if (records.keys().contains(e.sub)) e.exp > records.get(e.sub).exp else true)
  }

  /// A `passkey_revoked` entry approved only by the removed passkey or by another passkey of the admin who lists it.
  pure def ownRemoval(prefix: List[Entry], e: Entry): bool = e.kind == PkRev and approvals(e).forall(a => match a {
    | ByKey(k) => k == e.key or (ownerAt(prefix, e.iat, k) != "" and ownerAt(prefix, e.iat, k) == ownerAt(prefix, e.iat, e.key))
    | _ => false
  })

  /// The admin an approval of `e` counts for in a quorum of people: the one whose record lists the passkey at `iat`;
  /// a founder, a self-approved seat and a recovery share count for their holder.
  pure def personOf(prefix: List[Entry], e: Entry, a: Ev): str = match a {
    | ByKey(k) => ownerOf(prefix, e.iat, k)
    | SelfApproved => e.sub
    | Unsigned => ""
    | ByRecovery(k) => k.who
  }

  /// The m in force after `prefix`: the last `Threshold` entry's, or `Quorum` from the genesis.
  pure def thresholdAfter(prefix: List[Entry], initial: int): int =
    prefix.foldl(initial, (m, e) => if (e.kind == Threshold) e.m else m)

  /// How many recovery shares a recovery needs after `prefix`: with `RecoveryThreshold` the threshold of the last
  /// `Shares` entry, or `Quorum` from the first entry, else the m in force.
  pure def recoveryNeedAfter(prefix: List[Entry]): int =
    if (RecoveryThreshold) prefix.foldl(Quorum, (r, e) => if (e.kind == Shares) e.m else r) else thresholdAfter(prefix, Quorum)

  /// The recovery shares in force after `prefix`: those of the last `Shares` entry, or else the first entry's.
  pure def sharesAfter(prefix: List[Entry]): Set[Key] =
    prefix.foldl(Set(), (s, e) => if (e.kind == Shares or s == Set()) e.recovery else s)

  /// Entry `e` is a recovery: its first evidence object is a recovery share, or with `RecoveryBelowQuorum` any of
  /// them is.
  pure def isRecovery(e: Entry): bool = if (RecoveryBelowQuorum) approvals(e).exists(a => isShare(a)) else isShare(e.ev)

  /// How many distinct approving passkeys entry `e` needs after `prefix`: m for the security layer (genesis, changing
  /// m, replacing the recovery shares, with `QuorumAdminChanges` seating, demoting and revoking an admin, and with
  /// `RenewalNeedsQuorum` a renewal), the recovery threshold for a recovery (`recoveryNeedAfter`, m without
  /// `RecoveryThreshold`), one otherwise.
  def needed(prefix: List[Entry], e: Entry): int = {
    val m = thresholdAfter(prefix, Quorum)
    if (e.kind == Found) Quorum
    else if (isRecovery(e)) recoveryNeedAfter(prefix)
    else if (e.kind == Threshold) m
    else if (e.kind == Shares) m
    else if (e.kind == PkRev) (if (PkRevNeedsQuorum and QuorumAdminChanges and not(ownRemoval(prefix, e))) m else 1)
    else if ((ownRenewal(prefix, e) and not(RenewalNeedsQuorum and extendsSeat(prefix, e))) or not(QuorumAdminChanges)) 1
    else m
  }

  /// How many approvers the passing evidence objects of entry `e` count as: distinct passkeys, or with
  /// `QuorumByPerson` distinct admins. With `RecoveryBelowQuorum` a recovery counts its shares alone. Without it no
  /// admin passkey passes beside a passing share, because a share passes only while no admin passkey is active.
  def approvers(prefix: List[Entry], i: int, e: Entry, bootstrap: str, signedPk: bool, checkAt: bool): int = {
    val passing = approvals(e).filter(a => approvalOk(prefix, i, e, a, bootstrap, signedPk, checkAt))
    val counted = if (RecoveryBelowQuorum and isRecovery(e)) passing.filter(a => isShare(a)) else passing
    if (QuorumByPerson) counted.map(a => personOf(prefix, e, a)).size() else counted.map(a => approvalKey(e, a)).size()
  }

  /// The admin a credential entry lists passkey `k` for, or "" when it does not list it.
  pure def listedFor(e: Entry, k: Key): str =
    if (e.kind == Seat and (e.key == k or e.key2 == k)) e.sub else if (e.kind == Found and e.founders.contains(k)) k.who else ""

  // TLC generates one successor for every true disjunct of a guard, so the rules below use if/else, which it
  // evaluates once. An `or` would change no state and no verdict, only multiply the transitions.

  /// §4.5 chain check 2: no passkey of a credential entry already belongs to a credential entry of another admin.
  pure def keysBelongToOneAdmin(prefix: List[Entry], e: Entry): bool =
    if (e.kind != Seat) true
    else Set(e.key, e.key2).exclude(Set(NoKey)).forall(k =>
      prefix.indices().forall(j => Set("", e.sub).contains(listedFor(prefix[j], k))))

  /// What the signatures of an entry cover: everything but the time it was logged.
  pure def material(e: Entry): Entry = { ...e, at: 0, signedAt: 0 }

  /// The chain check sees what entry `i` signs for the first time (`LoggedOnce`).
  pure def firstLogged(l: List[Entry], i: int): bool =
    if (LoggedOnce == "No") true
    else if (LoggedOnce == "Credentials" and not(Set(Seat, Demote, Found).contains(l[i].kind))) true
    else 0.to(i - 1).forall(j => material(l[j]) != material(l[i]))

  /// A `Shares` entry names at least as many shares as recovery needs after it: with `RecoveryThreshold` the threshold
  /// it sets, which is never below `MinQuorum`, else the m in force.
  pure def sharesOk(prefix: List[Entry], e: Entry): bool =
    if (RecoveryThreshold) MinQuorum <= e.m and e.m <= e.recovery.size()
    else thresholdAfter(prefix, Quorum) <= e.recovery.size()

  /// The first entry with m-of-n: m is at least `MinQuorum`, it seats at least m founders, and with recovery keys it
  /// names at least m shares.
  // The two counts apply to every MultiSig module, not only to the decided ones. No module seats fewer founders or
  // names fewer shares than its m, so no verdict depends on them: the records from before the decisions are unchanged.
  pure def foundOk(e: Entry): bool =
    MinQuorum <= Quorum and Quorum <= e.founders.size() and (Bootstrap != "Recovery" or Quorum <= e.recovery.size())

  /// §4.5 chain check 2 and 3 for entry `i`, against the entries before it, in the variant's rules: enough distinct
  /// approvers whose evidence objects each pass.
  def entryOk(prefix: List[Entry], i: int, e: Entry, bootstrap: str, signedPk: bool, checkAt: bool): bool =
    e.iat <= e.at and keysBelongToOneAdmin(prefix, e) and
      approvers(prefix, i, e, bootstrap, signedPk, checkAt)
        >= needed(prefix, e) and (e.kind != Threshold or (MinQuorum <= e.m and e.m <= TrustAnchorPeople.size())) and
          (e.kind != Shares or (ShareRotation and sharesOk(prefix, e))) and (e.kind != Found or foundOk(e))

  def chainOk(l: List[Entry], bootstrap: str, signedPk: bool, checkAt: bool): bool =
    l.indices().forall(i =>
      (if (i == 0) true else l[i - 1].at <= l[i].at) and firstLogged(l, i) and
        entryOk(l.slice(0, i), i, l[i], bootstrap, signedPk, checkAt)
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
  /// The log the honest parties build on: with `Witness` and `AnchorChecks` the anchored log, which they read before
  /// they submit, else their own record, the honest log.
  val viewLog: List[Entry] = if (Witness and AnchorChecks) wlog else honestLog
  val viewKeys = keysAt(viewLog, now)
  def cur(p: str): Key = { who: p, gen: gen.get(p) }
  /// `p` can act: the log the honest parties build on lists `p`'s current passkey as active and, with
  /// `FreshPasskeys`, so does their own record. A passkey `p` removed stays removed for `p` even when the operator
  /// lists it again.
  def mayAct(p: str): bool = viewKeys.contains(cur(p)) and (if (FreshPasskeys) honestKeys.contains(cur(p)) else true)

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

  /// The nonce of the next honest entry: none in the modules that do not model logging an entry again.
  val nextNonce = if (Relogging) honestLog.length() + 1 else 0

  /// An honest party appends `e0`, stamped now and with a nonce of its own, to the served log and to the honest log,
  /// once it passes the chain check on the log they build on.
  action appendHonest(e0: Entry, g: str -> int): bool = {
    val e = { ...e0, nonce: nextNonce }
    all {
      honestLog.length() < MaxLog, log.length() < MaxLog, viewLog.length() < MaxLog,
      chainOk(viewLog.append(e), Bootstrap, SignedPkRevoked, CheckAtLogTime),
      becomes(now, log.append(e), honestLog.append(e), view, g, honestPartyWaitsForWitness(e)),
      operatorMoves' = operatorMoves,
    }
  }

  pure def entry(kind: Kind, sub: str, key: Key, t: int, ev: Ev): Entry =
    { kind: kind, sub: sub, key: key, key2: NoKey, iat: t, at: t, exp: 0, ev: ev, co: Set(), signedAt: t, recovery: Set(),
      founders: Set(), m: 0, jti: 0, nonce: 0 }

  /// The second passkey `p`'s admin credential lists in the log the honest parties build on, or `NoKey`.
  def secondKey(p: str): Key = {
    val m = recordsAt(viewLog, now)
    if (SecondPasskeys and m.keys().contains(p) and m.get(p).keys.contains({ who: p, gen: 2 })) { who: p, gen: 2 } else NoKey
  }
  /// An honest credential entry: the issuer gives it a `jti` no other credential holds; it keeps the second passkey
  /// the admin's credential lists.
  def seatEntry(p: str, k: Key, ev: Ev): Entry =
    { ...entry(Seat, p, k, now, ev), key2: if (TrustAnchorPeople.contains(p)) secondKey(p) else NoKey, exp: now + Validity,
      jti: honestLog.length() + 1 }
  /// The `jti` of `p`'s admin credential in the log the honest parties build on, which a `revocation` entry names.
  def honestJti(p: str): int = recordsAt(viewLog, now).get(p).jti
  /// The `exp` of a credential by which active admin `p` changes their own passkeys: a renewal as well, or with
  /// `RenewalNeedsQuorum` the `exp` of `p`'s seat, so that their approval alone still suffices.
  def ownChangeExp(p: str): int = if (RenewalNeedsQuorum) recordsAt(viewLog, now).get(p).exp else now + Validity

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
    val g = { ...(if (MultiSig) multisig else single), recovery: if (Bootstrap == "Recovery") RecoveryKeys else Set(),
              nonce: nextNonce }
    all { becomes(now, [g], [g], [g], gen, if (Witness) [g] else []), operatorMoves' = operatorMoves },
  }

  /// An active admin `a` approves a trust anchor admin credential for `p` (a new seat or a renewal); the issuer
  /// signs it and logs it.
  action seat(a: str, p: str): bool = all {
    honestLog.length() > 0, mayAct(a), appendHonest(honestSeat(p, ByKey(cur(a))), genAfterSeat(p)),
  }

  /// The approvals beside `a`'s that the honest admins give an entry of the security layer: every other admin who can
  /// act now. With two admins that is the other one; with three and m = 3 all three approve.
  def coApprovals(a: str): Set[Ev] = TrustAnchorPeople.filter(q => q != a and mayAct(q)).map(q => ByKey(cur(q)))
  /// `a` is the first in name order of the admins who can act, whose approval the entry carries as `ev`.
  def leads(a: str): bool = TrustAnchorPeople.forall(q => mayAct(q) implies rank(a) <= rank(q))

  /// Two active admins `a` and `b` or more approve a seat, a demotion or a revocation for `p` together: every admin
  /// who can act approves.
  action quorumChange(kind: Kind, a: str, b: str, p: str): bool = all {
    MultiSig, rank(a) < rank(b), honestLog.length() > 0, mayAct(a), mayAct(b), leads(a),
    kind == Seat or recordsAt(viewLog, now).keys().contains(p),
    val base = if (kind == Seat) honestSeat(p, ByKey(cur(a)))
      else { ...entry(kind, p, NoKey, now, ByKey(cur(a))), jti: if (kind == Revoke) honestJti(p) else 0 }
    appendHonest({ ...base, co: coApprovals(a) }, if (kind == Seat) genAfterSeat(p) else gen),
  }

  /// An active admin replaces their passkey: the successor credential lists the new passkey and is approved by
  /// the old one.
  action rotate(p: str): bool = all {
    mayAct(p), if (FreshPasskeys) true else gen.get(p) == 0,
    appendHonest({ ...seatEntry(p, { who: p, gen: freshGen(p) }, ByKey(cur(p))), exp: ownChangeExp(p) },
      gen.set(p, freshGen(p))),
  }

  /// An active admin `a` approves the successor of `p`'s credential with `role: member`.
  action demote(a: str, p: str): bool = all {
    mayAct(a), recordsAt(viewLog, now).keys().contains(p), appendHonest(entry(Demote, p, NoKey, now, ByKey(cur(a))), gen),
  }

  /// An active admin `a` approves a `haven:RevokeCredential` instruction for `p`'s admin credential.
  action revoke(a: str, p: str): bool = all {
    mayAct(a), recordsAt(viewLog, now).keys().contains(p),
    appendHonest({ ...entry(Revoke, p, NoKey, now, ByKey(cur(a))), jti: honestJti(p) }, gen),
  }

  /// An admin removes their own passkey: a `passkey_revoked` entry, unsigned in 2.0.0, by the owner's passkey in
  /// the fix.
  action removeOwnPasskey(p: str): bool = all {
    mayAct(p), appendHonest(entry(PkRev, p, cur(p), now, if (SignedPkRevoked) ByKey(cur(p)) else Unsigned), gen),
  }

  /// An active admin adds a second passkey: the successor credential lists both and is approved by the first.
  action addPasskey(p: str): bool = all {
    SecondPasskeys, mayAct(p), secondKey(p) == NoKey,
    if (FreshPasskeys) not(honestLog.indices().exists(j => seatsKey(honestLog[j], { who: p, gen: 2 }))) else true,
    appendHonest({ ...seatEntry(p, cur(p), ByKey(cur(p))), key2: { who: p, gen: 2 }, exp: ownChangeExp(p) }, gen),
  }

  /// An admin lost their first passkey: their second passkey approves a successor credential that lists a new first
  /// passkey and the second. With `FreshPasskeys` the second passkey does it also after the first was removed, as
  /// long as both logs list the second as active.
  action rotateBySecond(p: str): bool = all {
    SecondPasskeys, secondKey(p) != NoKey,
    if (FreshPasskeys) (viewKeys.contains(secondKey(p)) and honestKeys.contains(secondKey(p))) else (mayAct(p) and gen.get(p) == 0),
    appendHonest({ ...seatEntry(p, { who: p, gen: freshGen(p) }, ByKey(secondKey(p))), exp: ownChangeExp(p) },
      gen.set(p, freshGen(p))),
  }

  /// An admin removes their second passkey, approved by their first.
  action removeSecondPasskey(p: str): bool = all {
    SecondPasskeys, mayAct(p), secondKey(p) != NoKey, appendHonest(entry(PkRev, p, secondKey(p), now, ByKey(cur(p))), gen),
  }

  /// While no admin key is active, a person self-approves a new trust anchor admin credential (2.0.0 re-bootstrap).
  action rebootstrap(p: str): bool = all {
    Bootstrap == "WhileEmpty", honestLog.length() > 0, viewKeys == Set(),
    appendHonest(honestSeat(p, SelfApproved), genAfterSeat(p)),
  }

  /// The generation of the next passkey `p` registers: the replacement, then 3 on (2 is the second passkey).
  def freshGen(p: str): int = if (gen.get(p) == 0) 1 else if (gen.get(p) == 1) 3 else gen.get(p) + 1
  /// The passkey an honest seat for `p` lists: with `FreshPasskeys` the current one only while `p` can act, else a
  /// new one no entry lists yet; without it the current one.
  def seatKey(p: str): Key = if (FreshPasskeys and not(mayAct(p))) { who: p, gen: freshGen(p) } else cur(p)
  /// An honest seat for `p` approved by `ev`: it lists `seatKey(p)` and, with `FreshPasskeys`, the second passkey
  /// only while the honest log lists it as active.
  def honestSeat(p: str, ev: Ev): Entry = {
    val e = seatEntry(p, seatKey(p), ev)
    if (FreshPasskeys and not(honestKeys.contains(e.key2))) { ...e, key2: NoKey } else e
  }
  /// The passkey generations after an honest seat for `p`.
  def genAfterSeat(p: str): str -> int = gen.set(p, seatKey(p).gen)

  /// The recovery shares in force in the log the honest parties build on.
  val sharesNow: Set[Key] = sharesAfter(viewLog)
  /// Those of them an honest shareholder holds: not the operator's own key, should a `Shares` entry name it.
  val heldShares: Set[Key] = sharesNow.filter(k => k.who != Operator)
  /// The recovery shares that approve a recovery, by name order: as many as recovery needs with
  /// `RecoveryThreshold`, else `Quorum`, the first as `ev`.
  val recoveryShares: Set[Key] =
    heldShares.filter(k => heldShares.filter(j => rank(j.who) < rank(k.who)).size() <
                           (if (RecoveryThreshold) recoveryNeedAfter(viewLog) else Quorum))
  val firstShare: Key = heldShares.filter(k => heldShares.forall(j => rank(k.who) <= rank(j.who))).fold(NoKey, (_, k) => k)

  /// Two active admins `a` and `b` or more change m to `m`: every admin who can act approves.
  action changeThreshold(a: str, b: str, m: int): bool = all {
    MultiSig, rank(a) < rank(b), honestLog.length() > 0, mayAct(a), mayAct(b), leads(a),
    m != thresholdAfter(viewLog, Quorum),
    appendHonest({ ...entry(Threshold, "", NoKey, now, ByKey(cur(a))), co: coApprovals(a), m: m }, gen),
  }

  /// Two active admins `a` and `b` or more replace recovery share R1, lost or leaked, by R3's (`ShareRotation`): every
  /// admin who can act approves.
  action replaceShare(a: str, b: str): bool = all {
    ShareRotation, MultiSig, rank(a) < rank(b), honestLog.length() > 0, mayAct(a), mayAct(b), leads(a),
    sharesNow.contains(ReplacedShare),
    appendHonest({ ...entry(Shares, "", NoKey, now, ByKey(cur(a))), co: coApprovals(a),
                   recovery: sharesNow.exclude(Set(ReplacedShare)).union(Set(NewShare)), m: recoveryNeedAfter(viewLog) }, gen),
  }

  /// While no admin key is active, recovery shareholders in force approve a new admin for `p`: as many as recovery
  /// needs with `RecoveryThreshold`, else `Quorum` of them, which a raised m can outgrow (S61). With `RecoveryBelowQuorum` they do so while fewer admins than m are active, for someone who is not.
  ///
  /// The seat lists `seatKey(p)`. Without `FreshPasskeys` that is `cur(p)`, the passkey `p` holds now, even one `p`
  /// removed or one whose seat lapsed. Listed again, that passkey is honest, so the operator no longer holds it as a
  /// former passkey.
  action recover(p: str): bool = all {
    Bootstrap == "Recovery", honestLog.length() > 0,
    if (RecoveryBelowQuorum) belowQuorumAt(viewLog, now) and not(activeAdmins(viewLog, now).contains(p))
    else viewKeys == Set(),
    appendHonest({ ...honestSeat(p, ByRecovery(firstShare)),
                   co: recoveryShares.exclude(Set(firstShare)).map(k => ByRecovery(k)) }, genAfterSeat(p)),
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

  pure def seatsKey(e: Entry, k: Key): bool =
    (e.kind == Seat and (e.key == k or e.key2 == k)) or (e.kind == Found and e.founders.contains(k))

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

  // --- the attacker's further capabilities (each behind a switch) -------------------------------------------------
  //
  // One move covers them: the operator logs an entry of any kind, for any admin, carrying any one or two evidence
  // objects it can get. Two suffice while m is at most 2: an entry the chain check accepts stays accepted with one
  // passing evidence object (m = 1 or an admin's own change) or two of different admins. With three admins m can be
  // 3, but an operator with one insider and one recovery share has no third approval to add (argued).

  /// Every passkey a trust anchor person can hold: the first (gen 0), its replacement (1), the second (2) and, with
  /// `FreshPasskeys`, the new ones later seats register (3 on), at most one per entry.
  val AllKeys: Set[Key] = TrustAnchorPeople.map(p => 0.to(MaxLog + 2).map(g => { who: p, gen: g })).flatten()
  /// Passkey `k` was a trust anchor admin passkey in the honest log and is no longer active: its owner was removed
  /// or their credential lapsed, or with `RotatedOutKeys` its owner replaced or removed it.
  def formerKey(k: Key): bool =
    honestLog.indices().exists(j => seatsKey(honestLog[j], k)) and not(honestKeys.contains(k)) and
      (RotatedOutKeys or k == cur(k.who))
  /// Passkey `k` is an active passkey of an insider.
  def insiderKey(k: Key): bool = Insiders.contains(k.who) and honestKeys.contains(k)
  /// The passkeys the operator can make sign an entry: its own, the former admins' and the insiders'.
  val usableKeys: Set[Key] = AllKeys.filter(k => formerKey(k) or insiderKey(k)).union(Set(OperatorKey))
  /// The evidence objects the operator can attach to an entry: an assertion by a passkey it can use, or by a
  /// recovery share it holds.
  val usableEvs: Set[Ev] = usableKeys.map(k => ByKey(k)).union(RecoveryColluders.map(r => ByRecovery({ who: r, gen: 0 })))
  /// A fixed order of the evidence objects, so that the operator picks each pair once.
  pure def evRank(a: Ev): int = match a {
    | ByKey(k) => if (k.who == "X") 99 else rank(k.who) * 10 + k.gen
    | ByRecovery(k) => 200 + rank(k.who)
    | _ => 999
  }

  /// The operator logs `e` with the evidence object `s1` and, unless it is `Unsigned`, `s2`, dates it at `iat` and
  /// logs it at `at`. It gives a credential a `jti`, and an instruction a nonce, that no entry holds yet.
  action operatorLogs(e: Entry, s1: Ev, s2: Ev, iat: int, at: int): bool = all {
    operatorServes(log.append({ ...e, iat: iat, at: at, signedAt: now, ev: s1, co: if (s2 == Unsigned) Set() else Set(s2),
                                exp: if (e.kind == Seat) iat + Validity else 0,
                                jti: if (e.kind == Seat) 90 + log.length() else e.jti,
                                nonce: if (Relogging) 90 + log.length() else 0 })),
  }

  /// A credential that seats the operator's passkey as an admin of its own.
  action operatorLogsOwnSeat(s1: Ev, s2: Ev, iat: int, at: int): bool =
    operatorLogs(entry(Seat, Operator, OperatorKey, iat, s1), s1, s2, iat, at)

  /// A credential for admin `p` that lists the operator's passkey: beside `p`'s own (`keep`) or in its place.
  action operatorLogsKeyChange(p: str, keep: bool, s1: Ev, s2: Ev, iat: int, at: int): bool = all {
    operatorLogs({ ...entry(Seat, p, if (keep) cur(p) else OperatorKey, iat, s1), key2: if (keep) OperatorKey else NoKey },
                 s1, s2, iat, at),
  }

  /// A removal of admin `p`: a demotion, a revocation of the credential the served log holds for them, or a
  /// `passkey_revoked` entry for passkey `k` of theirs.
  action operatorLogsRemoval(kind: Kind, p: str, k: Key, s1: Ev, s2: Ev, iat: int, at: int): bool = all {
    operatorLogs({ ...entry(kind, p, k, iat, s1), jti: if (kind == Revoke) recordsAt(log, now).get(p).jti else 0 },
                 s1, s2, iat, at),
  }

  /// A change of the recovery shares to the operator's own key and the leaked share.
  action operatorLogsShares(s1: Ev, s2: Ev, iat: int, at: int): bool =
    operatorLogs({ ...entry(Shares, "", NoKey, iat, s1), recovery: Set(OperatorKey, ReplacedShare), m: MinQuorum }, s1, s2, iat, at)

  /// A change of m to 1.
  action operatorLogsThreshold(s1: Ev, s2: Ev, iat: int, at: int): bool = all {
    operatorLogs({ ...entry(Threshold, "", NoKey, iat, s1), m: 1 }, s1, s2, iat, at),
  }

  /// The operator logs entry `j` of the served log again, as it is, at `at`.
  action operatorRelogs(j: int, at: int): bool = all {
    j < log.length(), operatorServes(log.append({ ...log[j], at: at })),
  }

  /// The removals the operator can log for the admins the served log seats: a demotion, a revocation of the
  /// credential the log holds for them, or a `passkey_revoked` entry for one of their passkeys.
  val removalChoices: Set[{ kind: Kind, p: str, k: Key }] = {
    val seated = recordsAt(log, now)
    seated.keys().map(p => Set({ kind: Demote, p: p, k: NoKey }, { kind: Revoke, p: p, k: NoKey })
      .union(seated.get(p).keys.map(k => { kind: PkRev, p: p, k: k }))).flatten()
  }

  /// Each choice is drawn after the guards that do not depend on it, so that TLC tries no entry it cannot log.
  action attackerStep = all {
    Set(RotatedOutKeys, ColludersSignAnything, Insiders != Set(), RecoveryColluders != Set(), Relogging).contains(true),
    honestLog.length() > 0, log.length() < MaxLog, operatorMoves < MaxOperatorMoves,
    nondet at = oneOf(if (Witness) Set(now) else 0.to(now))
    all {
      operatorMayStamp(at),
      any {
        all { Relogging, nondet j = oneOf(0.to(MaxLog - 1)) operatorRelogs(j, at) },
        all {
          nondet iat = oneOf(0.to(at))
          nondet s1 = oneOf(usableEvs)
          nondet s2 = oneOf(usableEvs.filter(x => evRank(s1) < evRank(x)).union(Set(Unsigned)))
          any {
            operatorLogsOwnSeat(s1, s2, iat, at),
            all { ColludersSignAnything, MultiSig, operatorLogsThreshold(s1, s2, iat, at) },
            all { ColludersSignAnything, ShareRotation, operatorLogsShares(s1, s2, iat, at) },
            all { ColludersSignAnything, nondet p = oneOf(TrustAnchorPeople) nondet keep = oneOf(Set(true, false))
                  operatorLogsKeyChange(p, keep, s1, s2, iat, at) },
            all { ColludersSignAnything, nondet r = oneOf(removalChoices.union(Set({ kind: Found, p: "", k: NoKey })))
                  all { r.kind != Found, operatorLogsRemoval(r.kind, r.p, r.k, s1, s2, iat, at) } },
          }
        },
      },
    },
  }

  action honestStep = {
    nondet a = oneOf(TrustAnchorPeople)
    nondet p = oneOf(TrustAnchorPeople)
    any { genesis, seat(a, p), rotate(p), demote(a, p), revoke(a, p), removeOwnPasskey(p),
          rebootstrap(p), recover(p),
          all { MultiSig, nondet b = oneOf(TrustAnchorPeople)
                any { replaceShare(a, b),
                      all { TrustAnchorPeople.size() > 2, nondet m = 3.to(TrustAnchorPeople.size()).oneOf()
                                                          changeThreshold(a, b, m) },
                      all { MinQuorum > 1, changeThreshold(a, b, MinQuorum) },
                      all { nondet k = oneOf(Set(Seat, Demote, Revoke))
                            any { quorumChange(k, a, b, p), changeThreshold(a, b, 1),
                                  all { ThresholdRaises, changeThreshold(a, b, 2) } } } } } }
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

  /// The honest steps of the second passkey.
  action secondPasskeyStep = all {
    SecondPasskeys,
    nondet p = oneOf(TrustAnchorPeople)
    any { addPasskey(p), rotateBySecond(p), removeSecondPasskey(p) },
  }

  action step = any { honestStep, operatorStep, tick, verify, secondPasskeyStep, attackerStep }

  // --- guarantees ------------------------------------------------------------------------------------------------

  pure def byOperator(e: Entry): bool = approvals(e).exists(a => match a {
    | ByKey(k) => k.who == Operator
    | SelfApproved => e.sub == Operator
    | Unsigned => false
    | ByRecovery(k) => k.who == Operator
  })

  pure def inList(l: List[Entry], e: Entry): bool = l.indices().exists(j => l[j] == e)

  /// Someone else's passkey seats the operator's passkey before entry `i` of `l`, as an admin of its own or as a
  /// further passkey of an admin (see `removedAdminApprovesNothingNew`).
  pure def colludedBefore(l: List[Entry], i: int): bool =
    0.to(i - 1).exists(j => l[j].kind == Seat and (l[j].sub == Operator or l[j].key2 == OperatorKey) and not(byOperator(l[j])))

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

  // --- what a verifier accepts is what the honest parties decided --------------------------------------------------

  /// The assumption behind the guarantees of this section: the m the admins chose has always exceeded the number of
  /// insiders and the number of recovery shares the operator holds. Once the admins lower m to that number, the
  /// operator has a quorum and nothing is left to check.
  val quorumExceedsCompromise =
    Set(Quorum).union(honestLog.indices().filter(i => honestLog[i].kind == Threshold).map(i => honestLog[i].m))
      .forall(m => m > Insiders.size() and m > RecoveryColluders.size())
  val claimed = accepted and quorumExceedsCompromise

  /// Entry `i` of the served log was appended by no honest party.
  def foreign(i: int): bool = not(inList(honestLog, log[i]))

  /// An insider's own entry: a credential or a `passkey_revoked` entry for the insider, approved by nothing but the
  /// insider's own passkeys and, once their credential lists it, the operator's. Such a credential changes the
  /// insider's passkeys and may renew their seat (`operatorRenewsNoSeat`).
  ///
  /// It goes by the name of a passkey, not by `ownerOf`. No step lists one person's passkey for another: honest
  /// credentials list `cur(p)` and `p`'s second passkey for `p`, the operator's list `cur(p)` and its own, and
  /// `keysBelongToOneAdmin` refuses a passkey another admin's credential lists. So the name is the owner for every
  /// passkey but the operator's. The operator's counts as the insider's in an entry for the insider. Its approval
  /// passes only while a record lists it, and a record lists it for someone else only for the operator's own seat,
  /// which is already a breach.
  pure def insidersOwnKeys(e: Entry): bool =
    Insiders.contains(e.sub) and (e.kind == Seat or e.kind == PkRev) and
      approvals(e).forall(a => match a { | ByKey(k) => k.who == e.sub or k == OperatorKey | _ => false })

  /// An entry of the served log the operator made beyond what an insider's passkey allows.
  def breach(i: int): bool = foreign(i) and not(insidersOwnKeys(log[i]))

  /// acceptedLogIsHonest: every entry of a log a verifier accepts was appended by an honest party, or is an
  /// insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can
  /// use, it seats no admin, removes none, changes no m and logs nothing twice.
  val acceptedLogIsHonest = claimed implies log.indices().forall(i => not(breach(i)))

  /// unchangedQuorumKeepsLogHonest: while the admins have not changed m, every entry of a log a verifier accepts was
  /// appended by an honest party, or is an insider's own entry. It assumes nothing about the number of
  /// insiders and of recovery shares the operator holds, so it breaks once that number reaches m.
  val unchangedQuorumKeepsLogHonest =
    (accepted and not(honestLog.indices().exists(i => honestLog[i].kind == Threshold))) implies
      log.indices().forall(i => not(breach(i)))

  /// Residual, not a guarantee: every entry of an accepted log is honest whatever the admins did to m. Breaks once
  /// the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a
  /// quorum of its own.
  val loweredQuorumKeepsLogHonest = accepted implies log.indices().forall(i => not(breach(i)))

  /// operatorRenewsNoSeat, a limit of the design: no seat of an accepted log that ends later than its holder's seat
  /// before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs
  /// only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once
  /// the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the
  /// seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for
  /// someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted
  /// breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry,
  /// and only the renewals are left.
  val operatorRenewsNoSeat =
    claimed implies log.indices().forall(i => (foreign(i) and log[i].kind == Seat) implies not(extendsSeat(log.slice(0, i), log[i])))

  /// Fewer admins than the m in force have an active passkey in the log the honest parties build on: the premise of
  /// `quorumCanBeRestored`.
  val honestBelowQuorum = viewLog.length() > 0 and activeAdmins(viewLog, now).size() < thresholdAfter(viewLog, Quorum)

  /// A credential entry the operator made is in an accepted log while every m the admins chose exceeds the
  /// compromise: the premise of `operatorRenewsNoSeat`.
  val operatorCredentialAccepted = claimed and log.indices().exists(i => foreign(i) and log[i].kind == Seat)

  /// Every approval the honest parties can give a seat now: the active passkeys they hold in the log they build on,
  /// every recovery share in force that an honest shareholder holds, and the seat's own passkey.
  val honestApprovalsNow: Set[Ev] =
    viewKeys.filter(k => heldByHonest(k)).map(k => ByKey(k)).union(heldShares.map(k => ByRecovery(k))).union(Set(SelfApproved))

  /// quorumCanBeRestored, a limit of the design: while fewer admins than m have an active passkey in the log the
  /// honest parties build on,
  /// the honest parties together can get a seat accepted for someone who has none. In the design a recovery share
  /// passes only while no admin passkey is active, and below m nothing but an admin's own entry passes
  /// (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery
  /// too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force:
  /// with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not
  /// the length of the log.
  val quorumCanBeRestored = {
    val remaining = activeAdmins(viewLog, now)
    honestBelowQuorum implies
      TrustAnchorPeople.exclude(remaining).exists(p => honestApprovalsNow.exists(a =>
        entryOk(viewLog, viewLog.length(), { ...honestSeat(p, a), co: honestApprovalsNow.exclude(Set(a)) },
                Bootstrap, SignedPkRevoked, CheckAtLogTime)))
  }

  /// The entries of `l` that an honest party appended, in the order of `l`.
  pure def honestEntries(l: List[Entry], h: List[Entry]): List[Entry] = l.select(e => inList(h, e))

  /// acceptedLogDropsNothing: the honest entries of a log a verifier accepts are the first entries of the honest log,
  /// in its order. The operator drops none from the middle, reorders none and repeats none.
  val acceptedLogDropsNothing = claimed implies isPrefix(honestEntries(log, honestLog), honestLog)

  /// acceptedLogIsComplete: a log a verifier accepts holds every entry an honest party appended. Without a witness
  /// the operator can withhold the last ones.
  val acceptedLogIsComplete = claimed implies honestEntries(log, honestLog) == honestLog

  /// The passkeys the record of admin `p` lists now in log `l`, while the record is in force.
  def keysOf(l: List[Entry], p: str): Set[Key] = {
    val m = recordsAt(l, now)
    if (m.keys().contains(p) and m.get(p).iat <= now and now <= m.get(p).exp) m.get(p).keys else Set()
  }

  /// acceptedStateIsHonest: what a verifier derives from an accepted log is what the honest parties decided. Every
  /// admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of
  /// the honest log, and an insider the honest parties removed is removed.
  val acceptedStateIsHonest = claimed implies and {
    TrustAnchorPeople.union(Set(Operator)).forall(p => Insiders.contains(p) or keysOf(log, p) == keysOf(honestLog, p)),
    thresholdAfter(log, Quorum) == thresholdAfter(honestLog, Quorum),
    Insiders.forall(p => recordsAt(honestLog, now).keys().contains(p) or keysOf(log, p) == Set()),
  }

  /// The evidence objects of entry `i` of the served log that pass the chain check.
  def passing(i: int): Set[Ev] =
    approvals(log[i]).filter(a => approvalOk(log.slice(0, i), i, log[i], a, Bootstrap, SignedPkRevoked, CheckAtLogTime))

  /// The owner of passkey `k` had replaced or removed it in the honest log by time `t` and was still an admin.
  def replacedAt(k: Key, t: int): bool =
    honestLog.indices().exists(j => seatsKey(honestLog[j], k)) and not(keysAt(honestLog, t).contains(k)) and
      keysAt(honestLog, t).exists(j => j.who == k.who)

  // What kind of entry the operator got accepted. These hold whenever `acceptedLogIsHonest` does; in a module that
  // drops a rule they show which kind of breach the rule prevents.

  /// operatorSeatsNoAdmin: an accepted log holds no credential the operator made beyond an insider's own entries.
  val operatorSeatsNoAdmin = claimed implies log.indices().forall(i => breach(i) implies log[i].kind != Seat)

  /// operatorRemovesNoAdmin: an accepted log holds no demotion, revocation or `passkey_revoked` entry the operator
  /// made beyond an insider's own entries.
  val operatorRemovesNoAdmin = claimed implies log.indices().forall(i =>
    breach(i) implies not(log[i].kind == Demote or log[i].kind == Revoke or log[i].kind == PkRev))

  /// operatorChangesNoThreshold: an accepted log holds no change of m the operator made.
  val operatorChangesNoThreshold = claimed implies log.indices().forall(i => breach(i) implies log[i].kind != Threshold)

  /// operatorChangesNoShares: an accepted log holds no change of the recovery shares the operator made.
  val operatorChangesNoShares = claimed implies log.indices().forall(i => breach(i) implies log[i].kind != Shares)

  /// sharesCanBeReplaced: while at least m admins can approve with a passkey active in the log the honest parties
  /// build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the
  /// recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in
  /// force. It checks the chain check of that one entry, not the room left in the log.
  val sharesCanBeReplaced = {
    val held = viewKeys.filter(k => heldByHonest(k))
    val byAdmins = held.map(k => ByKey(k))
    (Bootstrap == "Recovery" and viewLog.length() > 0 and
      held.map(k => ownerOf(viewLog, now, k)).size() >= thresholdAfter(viewLog, Quorum)) implies
      byAdmins.exists(a => entryOk(viewLog, viewLog.length(),
        { ...entry(Shares, "", NoKey, now, a), co: byAdmins.exclude(Set(a)),
          recovery: sharesAfter(viewLog).exclude(Set(ReplacedShare)).union(Set(NewShare)), m: recoveryNeedAfter(viewLog) },
        Bootstrap, SignedPkRevoked, CheckAtLogTime))
  }

  /// witnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can
  /// accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a
  /// log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised.
  val witnessedLogReplays = not(Witness) or wlog.length() == 0 or valid(wlog)

  /// The latest `exp` the honest parties gave admin `p`'s seat.
  def honestExp(p: str): int = honestLog.foldl(0, (x, e) =>
    if (((e.kind == Seat and e.sub == p) or (e.kind == Found and e.founders.exists(k => k.who == p))) and e.exp > x) e.exp else x)

  /// Passkey `k` approves for an honest person: not the operator's and, with `FreshPasskeys`, the current passkey of
  /// an owner who can act. A second passkey alone approves no entry of the security layer, only a replacement of the
  /// first, and a passkey that left the honest set is the operator's.
  def heldByHonest(k: Key): bool = k.who != Operator and (if (FreshPasskeys) k == cur(k.who) and mayAct(k.who) else true)
  /// honestEntriesListNoFormerKey: an honest entry lists a passkey only if no earlier honest entry lists it or it is
  /// still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it.
  val honestEntriesListNoFormerKey = honestLog.indices().forall(i => AllKeys.forall(k => seatsKey(honestLog[i], k) implies
    (not(honestLog.slice(0, i).indices().exists(j => seatsKey(honestLog[j], k))) or
     keysAt(honestLog.slice(0, i), honestLog[i].iat).contains(k))))

  /// The admins the replay counts in the log the honest parties build on for whom no honest party holds an active
  /// passkey: an insider whose passkeys the operator changed, or a seat the operator holds itself. Either seat counts
  /// towards m, so it keeps recovery shut, and none of the honest parties can approve with it.
  val lockedOut: Set[str] = activeAdmins(viewLog, now).exclude(viewKeys.filter(k => heldByHonest(k)).map(k => ownerOf(viewLog, now, k)))
  /// The key log is stalled: the replay counts m admins, so recovery is shut, but fewer than m of them can approve.
  val stalled = viewLog.length() > 0 and not(belowQuorumAt(viewLog, now)) and
    activeAdmins(viewLog, now).size() - lockedOut.size() < thresholdAfter(viewLog, Quorum)

  /// stallIsBounded: while the key log is stalled, every admin locked out has a seat that ends no later than the
  /// latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make
  /// it last longer.
  val stallIsBounded = stalled implies lockedOut.forall(p => recordsAt(viewLog, now).get(p).exp <= honestExp(p))

  /// An accepted log holds an honest recovery after a change of m above the number of recovery shares in force.
  val recoveredAboveTheShares = accepted and log.indices().exists(j => isRecovery(log[j]) and inList(honestLog, log[j]) and
    thresholdAfter(log.slice(0, j), Quorum) > sharesAfter(log.slice(0, j)).size())

  /// recoverySharesBelowQuorumSeatNobody: no entry the operator made is accepted through a recovery share.
  val recoverySharesBelowQuorumSeatNobody = claimed implies log.indices().forall(i => breach(i) implies
    passing(i).forall(a => match a { | ByRecovery(_) => false | _ => true }))

  /// replacedPasskeyApprovesNothing: no entry the operator made is accepted through a passkey its owner had replaced
  /// or removed when it signed.
  val replacedPasskeyApprovesNothing = claimed implies log.indices().forall(i => breach(i) implies
    passing(i).forall(a => match a { | ByKey(k) => not(replacedAt(k, log[i].signedAt)) | _ => true }))

  /// quorumCountsAdmins: every entry of an accepted log that needs m approvals carries passing evidence of m
  /// different admins, each counted once however many passkeys their record lists.
  val quorumCountsAdmins = accepted implies log.indices().forall(i =>
    needed(log.slice(0, i), log[i]) > 1 implies
      passing(i).map(a => personOf(log.slice(0, i), log[i], a)).size() >= needed(log.slice(0, i), log[i]))

  /// Entry `i` of `l` was logged while fewer admins than m, but at least one, had an active passkey.
  def loggedBelowQuorum(l: List[Entry], i: int): bool = {
    val earlier = l.slice(0, i)
    val remaining = keysAt(earlier, l[i].at).map(k => ownerOf(earlier, l[i].at, k))
    remaining != Set() and remaining.size() < thresholdAfter(earlier, Quorum)
  }

  /// belowQuorumApprovesOnlyOwnChanges: an entry of an accepted log that was logged while fewer admins than m, but at
  /// least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a
  /// rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so
  /// it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry
  /// renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as
  /// long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with
  /// `RecoveryBelowQuorum`, which opens it there by its rule.
  val belowQuorumApprovesOnlyOwnChanges = accepted implies log.indices().forall(i =>
    loggedBelowQuorum(log, i) implies
      (ownRenewal(log.slice(0, i), log[i]) or ownRemoval(log.slice(0, i), log[i]) or isRecovery(log[i])))

  /// nothingIsLoggedTwice: no two entries of an accepted log carry the same signed content.
  val nothingIsLoggedTwice = accepted implies log.indices().forall(i => 0.to(i - 1).forall(j => material(log[j]) != material(log[i])))

  // --- observations ----------------------------------------------------------------------------------------------

  /// An accepted log lists a second passkey for an admin.
  val secondPasskeyAdded = accepted and log.indices().exists(i => inList(honestLog, log[i]) and log[i].kind == Seat and log[i].key2.gen == 2 and log[i].key2.who == log[i].sub)
  /// An accepted log replaces an admin's first passkey through their second.
  val lostPasskeyReplacedBySecond = accepted and log.indices().exists(i => inList(honestLog, log[i]) and log[i].kind == Seat and
    log[i].key.gen == 1 and (match log[i].ev { | ByKey(k) => k.gen == 2 | _ => false }))
  /// An accepted log holds a `passkey_revoked` entry an admin made for a passkey of their own.
  val ownPasskeyRemoved = accepted and log.indices().exists(i => inList(honestLog, log[i]) and log[i].kind == PkRev)
  /// An accepted log renews an admin's credential: an honest credential for an admin whose record before it lists
  /// the same passkey, and that ends later than that record. Two credentials with the same `exp` renew nothing.
  val credentialRenewed = accepted and log.indices().exists(j => inList(honestLog, log[j]) and log[j].kind == Seat and {
    val records = recordsAt(log.slice(0, j), log[j].at)
    records.keys().contains(log[j].sub) and records.get(log[j].sub).keys.contains(log[j].key) and
      log[j].exp > records.get(log[j].sub).exp
  })
  /// An accepted log holds an entry the operator made that changes an insider's passkeys.
  val insiderKeysChanged = accepted and log.indices().exists(i => foreign(i) and insidersOwnKeys(log[i]))
  /// The operator's passkey is the only one an accepted log lists for an insider: the owner is locked out.
  val insiderLockedOut = accepted and Insiders.exists(p => keysOf(log, p) == Set(OperatorKey))
  /// The honest admins remove an insider whose passkeys the operator changed, and the operator's passkey goes too.
  val insiderRemovedByQuorum = accepted and not(keysAt(log, now).contains(OperatorKey)) and log.indices().exists(i =>
    foreign(i) and insidersOwnKeys(log[i]) and log.indices().exists(j => i < j and not(foreign(j)) and
      (log[j].kind == Demote or log[j].kind == Revoke) and log[j].sub == log[i].sub))
  /// Entry `i` of the served log is the operator's, and after it the record of the insider it is for lists the
  /// operator's passkey alone: the insider is locked out.
  def locksOut(i: int): bool = {
    val records = recordsAt(log.slice(0, i + 1), log[i].at)
    foreign(i) and insidersOwnKeys(log[i]) and records.keys().contains(log[i].sub) and
      records.get(log[i].sub).keys == Set(OperatorKey)
  }
  /// The honest admins remove an insider after the operator locked them out.
  val lockedOutInsiderRemoved = accepted and log.indices().exists(i => locksOut(i) and log.indices().exists(j =>
    i < j and not(foreign(j)) and (log[j].kind == Demote or log[j].kind == Revoke) and log[j].sub == log[i].sub))
  /// Fewer admins than m have an active passkey in an accepted log: nothing but their own entries can be approved
  /// until every seat has lapsed and the recovery shareholders seat one admin, which leaves fewer than m again.
  val adminsBelowQuorum = accepted and keysAt(log, now) != Set() and
    keysAt(log, now).map(k => ownerOf(log, now, k)).size() < thresholdAfter(log, Quorum)
  /// An accepted log holds an entry logged while fewer admins than m, but at least one, had an active passkey: the
  /// premise of `belowQuorumApprovesOnlyOwnChanges`.
  val entryLoggedBelowQuorum = accepted and log.indices().exists(i => loggedBelowQuorum(log, i))
  /// The operator renews the seat of an insider it locked out, with its own passkey alone: the insider's record
  /// before the entry lists only the operator's passkey, and the entry ends later than that record.
  val lockedOutSeatRenewed = accepted and log.indices().exists(j => {
    val records = recordsAt(log.slice(0, j), log[j].at)
    foreign(j) and Insiders.contains(log[j].sub) and records.keys().contains(log[j].sub) and
      records.get(log[j].sub).keys == Set(OperatorKey) and approvals(log[j]) == Set(ByKey(OperatorKey)) and
      extendsSeat(log.slice(0, j), log[j])
  })
  /// The recovery shareholders seat an admin after the operator locked an insider out: the locked-out seat lapsed.
  val recoveredAfterLockout = accepted and log.indices().exists(i => locksOut(i) and log.indices().exists(j =>
    i < j and not(foreign(j)) and (match log[j].ev { | ByRecovery(_) => true | _ => false })))
  /// An accepted log holds a recovery, and now fewer admins than m, but at least one, have an active passkey.
  val belowQuorumAfterRecovery = adminsBelowQuorum and log.indices().exists(i => not(foreign(i)) and isRecovery(log[i]))
  /// An accepted log holds a recovery, m is 2 or more, and now at least m admins have an active passkey.
  val quorumRestoredAfterRecovery = accepted and log.indices().exists(i => not(foreign(i)) and isRecovery(log[i])) and
    thresholdAfter(log, Quorum) >= 2 and activeAdmins(log, now).size() >= thresholdAfter(log, Quorum)

  /// A verifier holds a head and rejects the valid log served now: a fork.
  val forkDetected = view.length() > 0 and log.length() > 0 and valid(log) and not(accepted)
  /// An accepted log changes m.
  val thresholdChanged = accepted and log.indices().exists(i => log[i].kind == Threshold)
  /// An accepted log holds a replacement of the recovery shares by the honest admins.
  val sharesReplaced = accepted and log.indices().exists(i => inList(honestLog, log[i]) and log[i].kind == Shares)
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

  /// A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders
  /// and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`.
  /// A module that never reaches it is no evidence for them.
  observation aLogIsAcceptedAboveTheCompromise = claimed and log.length() > 1

  // --- the state chart -------------------------------------------------------------------------------------------

  /// Where trust anchor person `p` stands in log `l` now: "none" before a credential seats them, "active" with a
  /// credential in force that lists a passkey, "no passkey" with one that lists none, "lapsed" once it expired,
  /// "removed" after a demotion or revocation.
  def standingIn(l: List[Entry], p: str): str =
    if (keysOf(l, p) != Set()) "active"
    else if (recordsAt(l, now).keys().contains(p))
      (if (recordsAt(l, now).get(p).iat <= now and now <= recordsAt(l, now).get(p).exp) "no passkey" else "lapsed")
    else if (l.indices().exists(j => l[j].sub == p or l[j].founders.exists(k => k.who == p))) "removed"
    else "none"

  /// The guarantees that do not hold in this state, by name.
  val broken: Set[str] = Set(
    ("acceptedLogIsHonest", acceptedLogIsHonest),
    ("acceptedLogDropsNothing", acceptedLogDropsNothing),
    ("acceptedLogIsComplete", acceptedLogIsComplete),
    ("acceptedStateIsHonest", acceptedStateIsHonest),
    ("operatorSeatsNoAdmin", operatorSeatsNoAdmin),
    ("operatorRemovesNoAdmin", operatorRemovesNoAdmin),
    ("operatorChangesNoThreshold", operatorChangesNoThreshold),
    ("operatorChangesNoShares", operatorChangesNoShares),
    ("recoverySharesBelowQuorumSeatNobody", recoverySharesBelowQuorumSeatNobody),
    ("replacedPasskeyApprovesNothing", replacedPasskeyApprovesNothing),
    ("quorumCountsAdmins", quorumCountsAdmins),
    ("belowQuorumApprovesOnlyOwnChanges", belowQuorumApprovesOnlyOwnChanges),
    ("nothingIsLoggedTwice", nothingIsLoggedTwice),
    ("pinnedVerifierRejectsFork", pinnedVerifierRejectsFork),
    ("removedAdminApprovesNothingNew", removedAdminApprovesNothingNew),
    ("unchangedQuorumKeepsLogHonest", unchangedQuorumKeepsLogHonest),
  ).filter(g => not(g._2)).map(g => g._1)

  /// What the state chart shows of a state: where every admin stands in the honest log, and what a verifier makes
  /// of the served log. It leaves out the clock, the counters and the entries themselves, so many states share one box.
  val chart = {
    admins: TrustAnchorPeople.mapBy(p => { standing: standingIn(honestLog, p), passkeys: keysOf(honestLog, p) }),
    m: thresholdAfter(honestLog, Quorum),
    verifier: if (log.length() == 0) "nothing served" else if (accepted) "accepts" else if (forkDetected) "rejects a fork" else "rejects",
    // What an accepting verifier derives from the served log, to compare with the honest log.
    acceptedAdmins: if (accepted) TrustAnchorPeople.union(Set(Operator)).mapBy(p => keysOf(log, p)) else Map(),
    acceptedM: if (accepted) thresholdAfter(log, Quorum) else 0,
    withheld: honestLog.length() - honestEntries(log, honestLog).length(),
    broken: broken,
    // What the design does not withstand: the admins lowered m to what the operator can sign with, the operator
    // renewed a seat, or fewer admins than m remain and nothing honest can seat another.
    beyond: Set(("loweredQuorumKeepsLogHonest", loweredQuorumKeepsLogHonest), ("operatorRenewsNoSeat", operatorRenewsNoSeat),
                ("quorumCanBeRestored", quorumCanBeRestored))
      .filter(g => not(g._2)).map(g => g._1),
  }
  /// Names `chart` for the translation to TLA+, which leaves out what no checked property reads.
  val chartIsNamed = chart.broken.size() >= 0
}

/// 2.0.0, and #18's head 82c4c76, whose key log rules are the same.
///
/// `LoggedOnce` is "No" here and in the other modules of the first review, although 2.0.0 refuses a `jti` logged
/// before. Without `Relogging` no step logs an entry again. The operator's own credentials carry `jti` 0 here and
/// stand for credentials with a fresh `jti` each, which 2.0.0 accepts, as the replay in `keylog.model.test.ts`
/// gives them. "Credentials" would refuse two such seats with the same `iat` that 2.0.0 accepts. Set in `logV200`
/// alone, it would make `logV200` and `logV200Pinned` differ in more than `Pinning`; set in every 2.0.0 module, it
/// would make `logV200PinnedSignedRemovals` and `logDesignNoAtCheck` differ in more than `Bootstrap`.
module logV200 {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// The fix with recovery keys: self-approval for the first entry only, which names the recovery keys; a later
/// re-bootstrap needs a recovery key; signed `passkey_revoked`; approver active at `iat` and `at`; pinned head.
module logDesignRecovery {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// After every admin key is gone, a recovery key seats a new admin.
  observation recoveryAfterAllAdminsLost = not(nobodySeatedIntoEmptyLog)
}

/// The fix without recovery keys: self-approval for the first entry only, ever.
module logDesignGenesisOnly {
  import keyLog(Bootstrap = "GenesisOnly", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// Once every admin key is gone, nobody is ever seated again.
  invariant noRecoveryAfterAllAdminsLost = nobodySeatedIntoEmptyLog
  /// The premise of `noRecoveryAfterAllAdminsLost`: an accepted log in which no admin passkey is active. Reached
  /// (measured). Its shortest run is not recorded, since the module has no chart; inferred: genesis and two ticks,
  /// after which the founder's credential has lapsed.
  observation everyAdminPasskeyIsGone = accepted and keysAt(log, now) == Set()
  /// The observation of `logDesignRecovery`, never reached here (planned): declared so that the pair of the two
  /// modules shows what `Bootstrap = "Recovery"` adds. It is the negation of `noRecoveryAfterAllAdminsLost`.
  observation recoveryAfterAllAdminsLost = not(nobodySeatedIntoEmptyLog)
}

/// The recovery fix without the check at `at`: only `iat` decides whether the approver was active.
module logDesignNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// 2.0.0 with a pinned head added: what still breaks without the other fixes.
module logV200Pinned {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// 2.0.0 with a pinned head and signed `passkey_revoked`: the bootstrap still reopens once no admin key is active.
/// It differs from `logDesignNoAtCheck` in `Bootstrap` alone.
module logV200PinnedSignedRemovals {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

// --- the combined design ------------------------------------------------------------------------------------------

/// Combined design, minimal: `logDesignRecovery` with one approver per entry and no witness.
module logCombinedMinimal {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = false, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = false, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = false, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = false, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = true, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = true, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = true, Colluders = 2, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = false, Colluders = 2, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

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
                Witness = true, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Negative control: `logCombinedFull` without the check at `at`.
module logCombinedFullNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

// --- every rule against every attacker capability ---------------------------------------------------------------

/// Every rule of the combined design against every attacker capability: m-of-n by person (2 of 2), signed removals,
/// the check at `at`, pinning, the witness, removal by an active passkey, every entry logged once and revocation
/// by holder. The operator holds former, replaced and removed passkeys, one insider's passkeys and one recovery
/// share, makes them sign any entry and logs entries again.
module logAll {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
  /// An admin adds a second passkey.
  observation aSecondPasskeyIsAdded = secondPasskeyAdded
  /// An admin replaces a lost first passkey through their second.
  observation aLostPasskeyIsReplacedBySecond = lostPasskeyReplacedBySecond
  /// An admin removes a passkey of their own.
  observation anAdminRemovesTheirOwnPasskey = ownPasskeyRemoved
  /// An admin's credential is renewed.
  observation anAdminCredentialIsRenewed = credentialRenewed
  /// The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing
  /// the insider's seat.
  observation theOperatorChangesAnInsidersPasskeys = insiderKeysChanged
  /// The operator ends up with the only passkey of an insider's seat.
  observation anInsiderIsLockedOut = insiderLockedOut
  /// The honest admins remove an insider whose passkeys the operator changed.
  observation anInsiderIsRemovedByTheQuorum = insiderRemovedByQuorum
  /// The honest admins remove an insider the operator locked out. Never reached: with as many admins as m, the
  /// others are fewer than m, and lowering m first takes a fourth entry.
  observation aLockedOutInsiderIsRemoved = lockedOutInsiderRemoved
  /// Fewer admins than m remain.
  observation fewerAdminsThanTheQuorumRemain = adminsBelowQuorum
  /// An entry is logged while fewer admins than m remain.
  observation anEntryIsLoggedBelowQuorum = entryLoggedBelowQuorum
  /// The operator renews a locked-out insider's seat with its own passkey alone. Reached: genesis, a tick, the
  /// lockout at time 1 dated 0, which keeps `exp` 1, and the renewal at time 1 by the operator's passkey alone.
  observation theOperatorRenewsALockedOutSeat = lockedOutSeatRenewed
  /// The locked-out seat lapses and the recovery shareholders seat an admin. Reached here as in
  /// `logAllRenewalNeedsQuorum`: genesis, a tick, the lockout at time 1 dated 0, which keeps `exp` 1, a tick and the
  /// recovery at time 2.
  observation recoveryFollowsALockout = recoveredAfterLockout
  /// A recovery leaves fewer admins than m. Reached: genesis, two ticks, the recovery at time 2.
  observation aRecoveryLeavesTheLogBelowQuorum = belowQuorumAfterRecovery
  /// m admins are active again after a recovery. Never reached: a recovery seats one admin, and below m nothing but
  /// an own entry passes.
  observation theQuorumIsRestoredAfterARecovery = quorumRestoredAfterRecovery
  /// The premise of `quorumCanBeRestored`. Reached: genesis and A2's removal of their only passkey.
  observation theHonestLogFallsBelowTheQuorum = honestBelowQuorum
  /// The premise of `operatorRenewsNoSeat`. Reached: genesis and an operator entry for A1 approved by A1's passkey.
  observation anOperatorCredentialIsAcceptedAboveTheCompromise = operatorCredentialAccepted
}

/// Candidate rule: `logAll` where recovery is open, for someone without an active passkey, while fewer admins than m
/// have one, and a recovery counts recovery shares alone.
module logAllRecoveryBelowQuorum {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = true,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
  /// An admin adds a second passkey.
  observation aSecondPasskeyIsAdded = secondPasskeyAdded
  /// An admin replaces a lost first passkey through their second.
  observation aLostPasskeyIsReplacedBySecond = lostPasskeyReplacedBySecond
  /// An admin removes a passkey of their own.
  observation anAdminRemovesTheirOwnPasskey = ownPasskeyRemoved
  /// An admin's credential is renewed.
  observation anAdminCredentialIsRenewed = credentialRenewed
  /// The operator changes the passkeys of an insider.
  observation theOperatorChangesAnInsidersPasskeys = insiderKeysChanged
  /// The operator ends up with the only passkey of an insider's seat.
  observation anInsiderIsLockedOut = insiderLockedOut
  /// The honest admins remove an insider whose passkeys the operator changed.
  observation anInsiderIsRemovedByTheQuorum = insiderRemovedByQuorum
  /// The honest admins remove an insider the operator locked out. Never reached, as in `logAll`: the locked-out
  /// insider still counts as an active admin, so recovery stays shut while the other admin is active.
  observation aLockedOutInsiderIsRemoved = lockedOutInsiderRemoved
  /// Fewer admins than m remain.
  observation fewerAdminsThanTheQuorumRemain = adminsBelowQuorum
  /// An entry is logged while fewer admins than m remain: an own entry, or here a recovery.
  observation anEntryIsLoggedBelowQuorum = entryLoggedBelowQuorum
  /// The operator renews a locked-out insider's seat with its own passkey alone. Reached by the same run as in
  /// `logAll`.
  observation theOperatorRenewsALockedOutSeat = lockedOutSeatRenewed
  /// The locked-out seat lapses and the recovery shareholders seat an admin. Reached by the same run as in `logAll`.
  observation recoveryFollowsALockout = recoveredAfterLockout
  /// A recovery leaves fewer admins than m. Reached: genesis, two ticks, the recovery of one admin at time 2.
  observation aRecoveryLeavesTheLogBelowQuorum = belowQuorumAfterRecovery
  /// m admins are active again after a recovery. Reached: genesis, A2 removes their only passkey, the shareholders
  /// seat A2 again, all at time 0.
  observation theQuorumIsRestoredAfterARecovery = quorumRestoredAfterRecovery
  /// The premise of `quorumCanBeRestored`. Reached by the same run as in `logAll`.
  observation theHonestLogFallsBelowTheQuorum = honestBelowQuorum
  /// The premise of `operatorRenewsNoSeat`. Reached by the same run as in `logAll`.
  observation anOperatorCredentialIsAcceptedAboveTheCompromise = operatorCredentialAccepted
}

/// Candidate rule: `logAll` where a renewal needs m approvals, the holder's own included. A change of passkeys that
/// keeps the holder's `exp` still needs the holder's approval alone.
module logAllRenewalNeedsQuorum {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// m-of-n admins change m.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
  /// An admin adds a second passkey.
  observation aSecondPasskeyIsAdded = secondPasskeyAdded
  /// An admin replaces a lost first passkey through their second.
  observation aLostPasskeyIsReplacedBySecond = lostPasskeyReplacedBySecond
  /// An admin removes a passkey of their own.
  observation anAdminRemovesTheirOwnPasskey = ownPasskeyRemoved
  /// An admin's credential is renewed, here by m admins.
  observation anAdminCredentialIsRenewed = credentialRenewed
  /// The operator changes the passkeys of an insider without renewing the seat.
  observation theOperatorChangesAnInsidersPasskeys = insiderKeysChanged
  /// The operator ends up with the only passkey of an insider's seat.
  observation anInsiderIsLockedOut = insiderLockedOut
  /// The honest admins remove an insider whose passkeys the operator changed.
  observation anInsiderIsRemovedByTheQuorum = insiderRemovedByQuorum
  /// The honest admins remove an insider the operator locked out. Never reached, as in `logAll`.
  observation aLockedOutInsiderIsRemoved = lockedOutInsiderRemoved
  /// Fewer admins than m remain.
  observation fewerAdminsThanTheQuorumRemain = adminsBelowQuorum
  /// An entry is logged while fewer admins than m remain: here an own change of passkeys that keeps `exp`.
  observation anEntryIsLoggedBelowQuorum = entryLoggedBelowQuorum
  /// The operator renews a locked-out insider's seat with its own passkey alone. Never reached: the renewal needs m.
  observation theOperatorRenewsALockedOutSeat = lockedOutSeatRenewed
  /// The locked-out seat lapses and the recovery shareholders seat an admin. Reached: genesis, a tick, the lockout at
  /// time 1 dated 0, a tick, the recovery at time 2.
  observation recoveryFollowsALockout = recoveredAfterLockout
  /// The premise of `quorumCanBeRestored`. Reached by the same run as in `logAll`.
  observation theHonestLogFallsBelowTheQuorum = honestBelowQuorum
  /// The premise of `operatorRenewsNoSeat`. Reached: genesis and an operator entry for A1 approved by A1's passkey,
  /// dated at A1's `iat` so that it keeps A1's `exp` and needs A1's approval alone.
  observation anOperatorCredentialIsAcceptedAboveTheCompromise = operatorCredentialAccepted
}

/// Control: `logAll` without the witness.
module logAllNoWitness {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = false, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` without the check at `at`.
module logAllNoAtCheck {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = false, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` with unsigned `passkey_revoked` entries, as in 2.0.0.
module logAllUnsignedPkRev {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = false, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` with the 2.0.0 bootstrap, self-approval whenever no admin key is active.
module logAllBootstrapWhileEmpty {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` without a pinned head.
module logAllNoPinning {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` with a quorum that counts passkeys, not admins.
module logAllQuorumByPasskey {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = false, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` with one approval for a `passkey_revoked` entry, whoever the passkey belongs to.
module logAllPkRevBySingle {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = false, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` with m = 1.
module logAllQuorum1 {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 1, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` with m-of-n for genesis, recovery and m only; one admin seats and removes.
module logAllQuorumSecurityLayerOnly {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = false,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` where a passkey no record lists still signs its own `passkey_revoked` entry.
module logAllRemovalByAnyKey {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = false, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` where only a `jti` is logged once, as in 2.0.0; an instruction can be logged again.
module logAllRelogInstructions {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "Credentials", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logAll` where a `revocation` removes only a record that still has the revoked `jti`, as in 2.0.0.
module logAllRevokeByJti {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Beyond the assumption: `logAll` with as many insiders as m.
module logAllTwoInsiders {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1", "A2"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Beyond the assumption: `logAll` with as many recovery shares in the operator's hands as m.
module logAllTwoShares {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1", "R2"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// 2.0.0 against the attacker capabilities that need no insider: former, replaced and removed passkeys that sign any
/// entry, and entries logged again. With m = 1 an insider or a recovery key in the operator's hands is a quorum.
module logV200AllAttacks {
  import keyLog(Bootstrap = "WhileEmpty", SignedPkRevoked = false, CheckAtLogTime = false, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = false, LoggedOnce = "Credentials", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

// --- an entry logged again, with a log long enough for it to matter -------------------------------------------------

/// An entry logged again, with a log long enough for it to matter: two admins lower m to 1 and raise it to 2 again, and
/// the operator logs the entry that lowered it a second time.
module logReplayThreshold {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 4, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = true, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// The admins raise m again after lowering it.
  observation theAdminsRaiseTheThresholdAgain = accepted and log.indices().exists(i => log[i].kind == Threshold and log[i].m == 2)
}

/// Control: `logReplayThreshold` where only a credential's `jti` is logged once (2.0.0).
module logReplayThresholdJtiOnly {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 4, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "Credentials", RevokeRemovesHolder = true, ThresholdRaises = true, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// An entry logged again (1 of 2): an admin is revoked and seated again, and the operator logs the revocation a
/// second time.
module logReplayRemoval {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 4, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 1, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// A revoked admin is seated again.
  observation aRemovedAdminIsSeatedAgain = accepted and log.indices().exists(i => log[i].kind == Revoke and log.indices().exists(j => i < j and log[j].kind == Seat and log[j].sub == log[i].sub and keysOf(log, log[j].sub) != Set()))
}

/// Control: `logReplayRemoval` where only a credential's `jti` is logged once (2.0.0).
module logReplayRemovalJtiOnly {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 4, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 1, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "Credentials", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logReplayRemovalJtiOnly` where a revocation removes only the record that still has the revoked `jti`
/// (2.0.0). The revocation logged again then removes nobody.
module logReplayRemovalByJti {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 4, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 1, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = false, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "Credentials", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// An entry logged again (one admin with a second passkey): the admin removes the second passkey and lists it again,
/// and the operator logs the `passkey_revoked` entry a second time.
module logReplayPasskey {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 5, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1"), RecoveryHolders = Set("R1", "R2"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// A removed passkey is listed again.
  observation aRemovedPasskeyIsListedAgain = accepted and log.indices().exists(i => log[i].kind == PkRev and keysOf(log, log[i].sub).contains(log[i].key))
}

/// Control: `logReplayPasskey` where only a credential's `jti` is logged once (2.0.0).
module logReplayPasskeyJtiOnly {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 2, MaxLog = 5, MaxOperatorMoves = 1,
                TrustAnchorPeople = Set("A1"), RecoveryHolders = Set("R1", "R2"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "Credentials", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*
}

/// Control: `logCombinedMinimal` without pinning, so the verifier holds neither a head nor a witnessed log.
module logCombinedMinimalNoPinning {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = false,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1"), MultiSig = false, Quorum = 1, QuorumAdminChanges = false,
                Witness = false, Colluders = 1, ShowForks = true,
                SecondPasskeys = false, QuorumByPerson = false, PkRevNeedsQuorum = false, RotatedOutKeys = false,
                ColludersSignAnything = false, Insiders = Set(), RecoveryColluders = Set(),
                Relogging = false, RemovalByActiveKey = false, LoggedOnce = "No", RevokeRemovesHolder = false, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = false,
                MinQuorum = 1, ShareRotation = false, RecoveryThreshold = false, AnchorChecks = false, FreshPasskeys = false).*

  /// After every admin key is gone, `Quorum` recovery shareholders seat a new admin.
  observation recoveryByShareholders = recoveredByShares
  /// A verifier that holds a head rejects a fork the operator serves.
  observation aForkIsDetected = forkDetected
}


/// The decided design (2026-12-15): `logAll` with every rule the decisions took. A renewal needs m approvals
/// (`RenewalNeedsQuorum`), recovery opens while fewer admins than m remain (`RecoveryBelowQuorum`) under a threshold
/// of its own (`RecoveryThreshold`), m is never below 2 (`MinQuorum`), m admins replace a lost or leaked recovery
/// share (`ShareRotation`), the honest parties build on the anchored log (`AnchorChecks`), and no honest entry lists a
/// passkey again once it is no longer active (`FreshPasskeys`). Two admins, the least the design allows.
module logDecided {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*

  /// While fewer admins than m remain, m recovery shareholders seat an admin.
  observation recoveryByShareholders = recoveredByShares
  /// m-of-n admins change m. Never reached: with two admins m stays 2, since it may be neither below 2 nor above the
  /// number of admins.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
  /// An admin adds a second passkey.
  observation aSecondPasskeyIsAdded = secondPasskeyAdded
  /// An admin replaces a lost first passkey through their second.
  observation aLostPasskeyIsReplacedBySecond = lostPasskeyReplacedBySecond
  /// An admin removes a passkey of their own.
  observation anAdminRemovesTheirOwnPasskey = ownPasskeyRemoved
  /// An admin's credential is renewed, by m admins.
  observation anAdminCredentialIsRenewed = credentialRenewed
  /// The operator changes the passkeys of an insider without renewing the seat.
  observation theOperatorChangesAnInsidersPasskeys = insiderKeysChanged
  /// The operator ends up with the only passkey of an insider's seat.
  observation anInsiderIsLockedOut = insiderLockedOut
  /// The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act
  /// has a seat that lists the operator's passkey.
  observation theKeyLogStalls = stalled and lockedOut.exists(p => keysOf(viewLog, p).exists(k => k.who == Operator))
  /// The honest admins remove an insider whose passkeys the operator changed.
  observation anInsiderIsRemovedByTheQuorum = insiderRemovedByQuorum
  /// The honest admins remove an insider the operator locked out. Never reached with two admins: the others are fewer than m.
  observation aLockedOutInsiderIsRemoved = lockedOutInsiderRemoved
  /// Fewer admins than m remain.
  observation fewerAdminsThanTheQuorumRemain = adminsBelowQuorum
  /// An entry is logged while fewer admins than m remain: an own change of passkeys that keeps `exp`, or a recovery.
  observation anEntryIsLoggedBelowQuorum = entryLoggedBelowQuorum
  /// The operator renews a locked-out insider's seat with its own passkey alone. Never reached: a renewal needs m.
  observation theOperatorRenewsALockedOutSeat = lockedOutSeatRenewed
  /// The locked-out seat lapses and the recovery shareholders seat an admin.
  observation recoveryFollowsALockout = recoveredAfterLockout
  /// A recovery leaves fewer admins than m: it seats one admin.
  observation aRecoveryLeavesTheLogBelowQuorum = belowQuorumAfterRecovery
  /// m admins are active again after a recovery.
  observation theQuorumIsRestoredAfterARecovery = quorumRestoredAfterRecovery
  /// The premise of `quorumCanBeRestored`.
  observation theHonestLogFallsBelowTheQuorum = honestBelowQuorum
  /// The premise of `operatorRenewsNoSeat`.
  observation anOperatorCredentialIsAcceptedAboveTheCompromise = operatorCredentialAccepted
  /// m admins replace a lost or leaked recovery share.
  observation aRecoveryShareIsReplaced = sharesReplaced
}

/// The decided design with three admins, m = 2: the other two remove a locked-out insider.
module logDecidedThreeAdmins {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2", "A3"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*

  /// While fewer admins than m remain, m recovery shareholders seat an admin.
  observation recoveryByShareholders = recoveredByShares
  /// m-of-n admins change m. Here the admins raise m to 3.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
  /// An admin adds a second passkey.
  observation aSecondPasskeyIsAdded = secondPasskeyAdded
  /// An admin replaces a lost first passkey through their second.
  observation aLostPasskeyIsReplacedBySecond = lostPasskeyReplacedBySecond
  /// An admin removes a passkey of their own.
  observation anAdminRemovesTheirOwnPasskey = ownPasskeyRemoved
  /// An admin's credential is renewed, by m admins.
  observation anAdminCredentialIsRenewed = credentialRenewed
  /// The operator changes the passkeys of an insider without renewing the seat.
  observation theOperatorChangesAnInsidersPasskeys = insiderKeysChanged
  /// The operator ends up with the only passkey of an insider's seat.
  observation anInsiderIsLockedOut = insiderLockedOut
  /// The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act
  /// has a seat that lists the operator's passkey.
  observation theKeyLogStalls = stalled and lockedOut.exists(p => keysOf(viewLog, p).exists(k => k.who == Operator))
  /// The honest admins remove an insider whose passkeys the operator changed.
  observation anInsiderIsRemovedByTheQuorum = insiderRemovedByQuorum
  /// The honest admins remove an insider the operator locked out. With three admins the other two are m.
  observation aLockedOutInsiderIsRemoved = lockedOutInsiderRemoved
  /// Fewer admins than m remain.
  observation fewerAdminsThanTheQuorumRemain = adminsBelowQuorum
  /// An entry is logged while fewer admins than m remain: an own change of passkeys that keeps `exp`, or a recovery.
  observation anEntryIsLoggedBelowQuorum = entryLoggedBelowQuorum
  /// The operator renews a locked-out insider's seat with its own passkey alone. Never reached: a renewal needs m.
  observation theOperatorRenewsALockedOutSeat = lockedOutSeatRenewed
  /// The locked-out seat lapses and the recovery shareholders seat an admin.
  observation recoveryFollowsALockout = recoveredAfterLockout
  /// A recovery leaves fewer admins than m: it seats one admin.
  observation aRecoveryLeavesTheLogBelowQuorum = belowQuorumAfterRecovery
  /// m admins are active again after a recovery.
  observation theQuorumIsRestoredAfterARecovery = quorumRestoredAfterRecovery
  /// The premise of `quorumCanBeRestored`.
  observation theHonestLogFallsBelowTheQuorum = honestBelowQuorum
  /// The premise of `operatorRenewsNoSeat`.
  observation anOperatorCredentialIsAcceptedAboveTheCompromise = operatorCredentialAccepted
  /// m admins replace a lost or leaked recovery share.
  observation aRecoveryShareIsReplaced = sharesReplaced
  /// After m is raised above the number of recovery shares, the shareholders still seat an admin.
  observation aRecoveryFollowsARaiseAboveTheShares = recoveredAboveTheShares
}

/// Control: `logDecided` where an admin's own entry renews their seat.
module logDecidedNoRenewalQuorum {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = false, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*
}

/// Control: `logDecided` where recovery opens only once no admin passkey is active.
module logDecidedRecoveryWhileEmpty {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = false,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*
}

/// Control: `logDecided` where the admins may lower m to 1.
module logDecidedNoQuorumFloor {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 1, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*
}

/// Control: `logDecided` where the first entry's recovery shares stay in force for good.
module logDecidedFixedShares {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = false, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*
}

/// Control: `logDecided` where the honest parties build on their own record and anchor an entry that fails on the
/// anchored log.
module logDecidedUncheckedAnchoring {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = false, FreshPasskeys = true).*
}

/// Control: `logDecided` where a quorum counts passkeys, not admins.
module logDecidedQuorumByPasskey {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = false, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*
}

/// Control: `logDecidedThreeAdmins` where recovery needs the m in force, not a threshold of its own.
module logDecidedThreeAdminsSharedThreshold {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2", "A3"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = false, AnchorChecks = true, FreshPasskeys = true).*
}

/// The decided design with four trust anchor admins and m = 2: the bounds and observations of
/// `logDecidedThreeAdmins`.
module logDecidedFourAdmins {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2", "A3", "A4"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = true).*

  /// While fewer admins than m remain, m recovery shareholders seat an admin.
  observation recoveryByShareholders = recoveredByShares
  /// m-of-n admins change m. Here the admins raise m to 3 or 4.
  observation aThresholdIsChanged = thresholdChanged
  /// An entry after a change of m is checked against the new m.
  observation aChangedThresholdApplies = changedThresholdApplies
  /// m-of-n admins seat an admin.
  observation aSeatIsApprovedByQuorum = quorumSeat
  /// An admin adds a second passkey.
  observation aSecondPasskeyIsAdded = secondPasskeyAdded
  /// An admin replaces a lost first passkey through their second.
  observation aLostPasskeyIsReplacedBySecond = lostPasskeyReplacedBySecond
  /// An admin removes a passkey of their own.
  observation anAdminRemovesTheirOwnPasskey = ownPasskeyRemoved
  /// An admin's credential is renewed, by m admins.
  observation anAdminCredentialIsRenewed = credentialRenewed
  /// The operator changes the passkeys of an insider without renewing the seat.
  observation theOperatorChangesAnInsidersPasskeys = insiderKeysChanged
  /// The operator ends up with the only passkey of an insider's seat.
  observation anInsiderIsLockedOut = insiderLockedOut
  /// The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act
  /// has a seat that lists the operator's passkey.
  observation theKeyLogStalls = stalled and lockedOut.exists(p => keysOf(viewLog, p).exists(k => k.who == Operator))
  /// The honest admins remove an insider whose passkeys the operator changed.
  observation anInsiderIsRemovedByTheQuorum = insiderRemovedByQuorum
  /// The honest admins remove an insider the operator locked out. With four admins the other three approve.
  observation aLockedOutInsiderIsRemoved = lockedOutInsiderRemoved
  /// Fewer admins than m remain.
  observation fewerAdminsThanTheQuorumRemain = adminsBelowQuorum
  /// An entry is logged while fewer admins than m remain: an own change of passkeys that keeps `exp`, or a recovery.
  observation anEntryIsLoggedBelowQuorum = entryLoggedBelowQuorum
  /// The operator renews a locked-out insider's seat with its own passkey alone. Never reached: a renewal needs m.
  observation theOperatorRenewsALockedOutSeat = lockedOutSeatRenewed
  /// The locked-out seat lapses and the recovery shareholders seat an admin.
  observation recoveryFollowsALockout = recoveredAfterLockout
  /// A recovery leaves fewer admins than m: it seats one admin.
  observation aRecoveryLeavesTheLogBelowQuorum = belowQuorumAfterRecovery
  /// m admins are active again after a recovery.
  observation theQuorumIsRestoredAfterARecovery = quorumRestoredAfterRecovery
  /// The premise of `quorumCanBeRestored`.
  observation theHonestLogFallsBelowTheQuorum = honestBelowQuorum
  /// The premise of `operatorRenewsNoSeat`.
  observation anOperatorCredentialIsAcceptedAboveTheCompromise = operatorCredentialAccepted
  /// m admins replace a lost or leaked recovery share.
  observation aRecoveryShareIsReplaced = sharesReplaced
  /// After m is raised above the number of recovery shares, the shareholders still seat an admin.
  observation aRecoveryFollowsARaiseAboveTheShares = recoveredAboveTheShares
}

/// Control: `logDecided` where the honest parties list a person's passkey again after it was removed or lapsed.
module logDecidedRelistsPasskeys {
  import keyLog(Bootstrap = "Recovery", SignedPkRevoked = true, CheckAtLogTime = true, Pinning = true,
                MaxTime = 2, Validity = 1, MaxLog = 3, MaxOperatorMoves = 2,
                TrustAnchorPeople = Set("A1", "A2"), RecoveryHolders = Set("R1", "R2"), MultiSig = true, Quorum = 2, QuorumAdminChanges = true,
                Witness = true, Colluders = 2, ShowForks = false,
                SecondPasskeys = true, QuorumByPerson = true, PkRevNeedsQuorum = true, RotatedOutKeys = true,
                ColludersSignAnything = true, Insiders = Set("A1"), RecoveryColluders = Set("R1"),
                Relogging = true, RemovalByActiveKey = true, LoggedOnce = "All", RevokeRemovesHolder = true, ThresholdRaises = false, RenewalNeedsQuorum = true, RecoveryBelowQuorum = true,
                MinQuorum = 2, ShareRotation = true, RecoveryThreshold = true, AnchorChecks = true, FreshPasskeys = false).*
}
