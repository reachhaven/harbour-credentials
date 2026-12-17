# Passkey evidence state charts

This page shows, state by state, what the operator can and cannot do to the passkey evidence of the design. Each
chart draws every state one family of modules reaches. Look for red boxes, where a guarantee breaks, and purple
boxes, where a limit the design admits is reached. Under each chart, every shortest run to such a box is drawn again
as a strip that reads from left to right. The [model page](passkey-evidence-model.md) holds the scenarios and the
rules, and it defines the [words for results](passkey-evidence-model.md#words-for-results) that this page uses. The
[specification](passkey-evidence.md) holds the credential model.

To follow one scenario, start at its group under
[How each attack is resolved](passkey-evidence-model.md#how-each-attack-is-resolved) or at the scenario's row in the
scenario table of the model page. The row links to the chart sections that draw it. A chart
section lists the scenarios it draws, and the strips under the chart name the scenario, the rule and the module whose
results are the evidence.

## An example path

Look at where the operator's move ends in the two strips below. The same move is allowed by the design in the first
and reaches a limit of the design in the second, because one tick of the clock comes before it.

The strips are runs of `logAll`, the design of
[the trust anchor key log against everything the operator can do](#the-trust-anchor-key-log-against-everything-the-operator-can-do).
Both start in box 1, before any entry: nobody is seated and nothing is served. The `genesis` step logs the first
entry. A1 and A2 are seated with one passkey each, m is 2, and the verifier accepts the log.

In the first strip the operator uses insider A1's passkey to log a credential for A1 that lists the operator's own
passkey X in place of A1's (`operatorLogsKeyChange`). The verifier accepts it and sees A1 with X. The box is yellow
in the chart: the design allows it, because an admin may change their own passkeys alone.

The second strip makes the same move one `tick` of the clock later. Now the new credential also extends A1's seat,
so the operator has renewed a seat. The box says `KNOWN LIMIT: the operator renewed a seat` and is purple in the
chart: the design admits this limit ([S54](passkey-evidence-model.md#s54)). The clock is not part of a box. So in the
chart both are orange `operatorLogsKeyChange` arrows out of the same box, one to a yellow box and one to a purple
box, and only the strip shows the tick that tells them apart.

<!-- mves:begin example -->
<details class="runs" open markdown>
<summary>Two runs of logAll, box by box</summary>

The operator changes insider A1's passkeys (`theOperatorChangesAnInsidersPasskeys`):

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 6 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |

The same move one tick later (`operatorRenewsNoSeat`):

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 8 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

</details>
<!-- mves:end example -->

## How to read a chart

Read a chart from box 1, where every run starts. What matters for the design is where the orange arrows of the
operator lead: to a red box, where a guarantee breaks, or to a purple box, where a limit the design admits is reached.

A chart shows one family of modules: a **design** and its **controls**. A control is the design with exactly one
constant changed: one rule switched off, or one more thing in the operator's hands. The check refuses a family in
which a control differs from its design in anything else.

### What a box says

A box groups the states of the design that agree on who is seated with which passkeys, on m, and on what a verifier
accepts. The clock, the counters and the positions in the logs are left out, so many states share one box. Every
line a box can show is in the tables below, and the check fails when a chart draws a line they do not explain.

<!-- mves:begin legend -->
**In a key log box**, one line per trust anchor admin, then m, then what the verifier makes of the served log:

| Line | Meaning |
| --- | --- |
| `1 START` | The box's number in reading order. START marks the box every run begins in: before the first entry. |
| `A1: none` | Trust anchor admin A1 is not seated yet. |
| `A1: active with A1, A1+` | A1 is seated, and the honest log lists these passkeys for them. |
| `A1: lapsed` | A1's credential has passed its `exp`. |
| `A1: no passkey` | A1 is still seated, but every passkey of theirs is removed. |
| `A1: removed` | A1 was demoted or revoked. |
| `m = 2` | The number of admins the honest log needs for an entry of the security layer. |
| `verifier: nothing served` | The operator has served no log yet. |
| `verifier: accepts` | A verifier that pinned the first entry accepts the served log, and derives from it what the honest log gives. |
| `verifier: accepts and sees A1 with X` | It accepts, and derives something other than the honest log: here X as A1's only passkey. `with none` is no passkey, `m = 1` another m. |
| `verifier: rejects` | It refuses the served log, or refuses it as a fork of the log it pinned. |
| `not served: 1 honest entry` | The served log leaves out this many entries of the honest log. |
| `KNOWN LIMIT: the operator renewed a seat` | A limit the design admits is reached. It is no failure: the model shows the attack is real. The three: the admins lowered m to what the operator can sign with (`loweredQuorumKeepsLogHonest`), the operator renewed a seat (`operatorRenewsNoSeat`), fewer admins than m cannot seat anyone (`quorumCanBeRestored`). |
| `only without: …` | First line of a box only a control reaches: the control's one difference from the design. |
| `operator, no change: forges, colludes` | The operator's moves that stay inside this box: they change nothing the box shows, so no arrow is drawn for them. `forges` is the model action `operatorForges`. |
| `BREAKS: acceptedLogIsHonest` | This guarantee breaks in this state. |

**In a credential chain box**, one line per party that is seated, then what the verifier accepts:

| Line | Meaning |
| --- | --- |
| `1 START` | The box's number in reading order. START marks the box every run begins in: before the first entry. |
| `trust anchor admin A: active` | Trust anchor admin A, with passkey A0: none (never seated), active (a passkey of theirs speaks for them), lapsed (seated, but no credential for them is in force), removed (every passkey of theirs is retired: their credential was revoked or they were removed). |
| `organisation O1: offboarded` | Organisation O1: not onboarded yet, onboarded, or offboarded (its organisation credential is revoked). |
| `admin B: active, passkey replaced` | O1's admin B, with passkey B0, recovery passkey B2, and B1 once B0 is replaced. Standing as for A, or `retired, O1 offboarded`: offboarding O1 retired B's passkeys and left B's credential as it is. |
| `admin E: active` | O1's second admin E, with passkey E0. Standing as for B. |
| `member C: removed` | Member C of O1, with passkey C0, and C1 once C0 is replaced. Standing as for A. |
| `removal accepted: O1, signed by A0` | The verifier accepts a revocation instruction for the credential of this holder (O1: the organisation credential), signed with this passkey. |
| `verifies unchecked: X as admin of O1 with X0, approved by B0` | A credential the issuer did not check verifies: its holder, role, organisation and passkey, and the passkey that approved it. `which spoke for nobody`: that passkey spoke for no role when it signed. |
| `only without: …` | First line of a box only a control reaches: the control's one difference from the design. |
| `operator, no change: forges, colludes` | The operator's moves that stay inside this box: they change nothing the box shows, so no arrow is drawn for them. `forges` is the model action `operatorForges`. |
| `BREAKS: noMemberWithoutOrgAdminPasskey` | This guarantee breaks in this state. |

The people and passkeys a line names are in the [names table](passkey-evidence-model.md#names-of-people-and-passkeys) of the model page.
<!-- mves:end legend -->

### Arrows and colours

- **Box 1** is where every run starts. It says `START` and has a thick border, and each chart's frame opens
  scrolled to it. The other numbers follow the arrows breadth-first from box 1.
- **A blue arrow** is a step of an honest party, of the clock (`tick`) or of the verifier. **An orange arrow** is a
  step of the operator. It includes steps where the operator uses a former admin's passkey. The label names the
  model actions. Arrows of one kind between the same two boxes share one line.
- **A dashed red arrow** is a step that only a control takes from that box. Its label ends with the control's one
  difference: `only without:` and the rule, or `only with:` and the one more thing in the operator's hands. A box
  with a dashed red border is a place only that control reaches. The chart follows a control one step out of the
  design's boxes. The control's strips under the chart follow it to the end.
- **A step that stays inside a box** is not drawn as an arrow. A box lists the operator's moves of that kind in its
  line `operator, no change:`. They change nothing the box shows.

**The fill of a box** follows the first of these that applies:

- **Red**: a guarantee breaks, and the box says `BREAKS`. A chain box names only the guarantees that `chain.qnt`
  puts in its chart value. The property tables at the end of the page cover every one.
- **Purple**: a limit the design admits is reached, and the box says `KNOWN LIMIT`. This is no failure: the model
  shows that the attack the limit admits is real.
- **Yellow**: a verifier accepts something the honest parties did not write, within what the design allows. The
  box says what the verifier sees, or `verifies unchecked`.
- **White**: none of these. A box that says `not served` stays white when the verifier rejects what it is served,
  or when the entries left out change no passkey and no m.

An arrow from box 3 to box 7 says that some state in box 3 has that step to some state in box 7. It does not say
that every state in box 3 has it. The property tables at the end of the page speak about every state.

### The clock and the strips

Look at the strips to see when a move happens. The clock is not part of a box, so one move can lead from one box to
two boxes, as in the example: a change of an insider's passkeys, and the same change after a tick, which also renews
the insider's seat. In the chart both are the same orange arrow label. That is why every shortest run is drawn again
as a strip. Each column of a strip is one step: the model action, the arrow and the box it leads to, with the box's
number in the chart. A strip shows every step, a `tick` and any other step that stays in a box included. A tick says
the time it reaches, and `unchanged` stands for a box the step did not leave. `only this control` marks a box the
design never reaches.

### Under each chart

Each chart section has these parts, in this order:

1. The scenarios the chart draws, with links to the model page, and who the insider is.
2. What holds in every state of the design, which limits it admits and reaches, and what holds without evidence.
3. Where no move of the operator leaves its box, a list of those moves.
4. The chart, in a frame that scrolls both ways and keeps the text searchable. The link under it opens the drawing
   alone. The frame works on the built site only. In a Markdown view such as GitHub's, the link opens the drawing.
5. **The shortest runs of the design**, as strips. Each says what it shows, its scenarios, and for a limit the
   candidate rule that closes it.
6. The controls, one row each. **The one difference from the design** is the rule the control switches off, with
   a link to the rule and its status, or the one more thing in the operator's hands. **Control** is the module.
   **What carries it in the credential model** is the field, claim or verifier check. **What then breaks** lists
   each guarantee that holds in the design and breaks in the control, with a link to the strip of its shortest run.
7. **The shortest runs of each control**, as strips.
8. **What the design shows**: every observation the design reaches, the shortest run to it and the box it ends in.
   Several runs end in the same box, because a box hides the clock and the length of the log.
9. **The boxes as text**, with the operator's moves that change nothing in each box. In a chart without orange
   arrows this column is the security result: every move of the operator is there, and none leaves its box.

## The trust anchor key log against everything the operator can do

<!-- mves:begin chart-keylog-attacks -->
**What to look at.** Follow the orange arrows, the operator's moves. A purple box is a state where a limit the design admits is reached. A dashed red arrow is a step only a control takes. **What it means.** In the design, 15 guarantees hold in every state, and the model reaches 3 limits the design admits. In 12 of the 14 recorded controls the one difference breaks a guarantee that holds in the design.

Two trust anchor admins, m = 2, two recovery shareholders, second passkeys. The operator holds every signing key, the log server, every former and replaced passkey, one misled admin's passkey and one recovery share.

Scenarios drawn here: [S01](passkey-evidence-model.md#s01), [S02](passkey-evidence-model.md#s02), [S03](passkey-evidence-model.md#s03), [S04](passkey-evidence-model.md#s04), [S05](passkey-evidence-model.md#s05), [S06](passkey-evidence-model.md#s06), [S13](passkey-evidence-model.md#s13), [S15](passkey-evidence-model.md#s15), [S16](passkey-evidence-model.md#s16), [S18](passkey-evidence-model.md#s18), [S20](passkey-evidence-model.md#s20), [S31](passkey-evidence-model.md#s31), [S32](passkey-evidence-model.md#s32), [S33](passkey-evidence-model.md#s33), [S34](passkey-evidence-model.md#s34), [S35](passkey-evidence-model.md#s35), [S36](passkey-evidence-model.md#s36), [S37](passkey-evidence-model.md#s37), [S38](passkey-evidence-model.md#s38), [S39](passkey-evidence-model.md#s39), [S41](passkey-evidence-model.md#s41), [S54](passkey-evidence-model.md#s54), [S55](passkey-evidence-model.md#s55), [S56](passkey-evidence-model.md#s56).

Insider: A1, whose passkeys sign what the operator shows them. Recovery shares the operator holds: R1.

Module `logAll` has 14013 reachable states and 22344 transitions, and every property is checked in each state. The chart draws them as 173 boxes and 409 arrows.

Not drawn: `logAllNoWitness` is too large to draw (a search of 7 minutes already reached 914 boxes, against 173 in the whole chart of `logAll`), so it is recorded without a chart: its verdicts come from that record, in its [table](#logallnowitness) below, and no run of it is drawn.

In every one of these states these 15 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)).
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).

The design admits these limits, and the model reaches each:

- The admins lowered m to what the operator can sign with ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)): [shortest run](#keylog-attacks-logAll-loweredQuorumKeepsLogHonest).
- The operator renewed a seat ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)): [shortest run](#keylog-attacks-logAll-operatorRenewsNoSeat).
- Fewer admins than m cannot seat anyone ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)): [shortest run](#keylog-attacks-logAll-quorumCanBeRestored).

<iframe src="../state-charts/keylog-attacks.svg" title="The trust anchor key log against everything the operator can do" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-attacks.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logAll, box by box</summary>

<a id="keylog-attacks-logAll-loweredQuorumKeepsLogHonest"></a>

- A limit the design admits: The admins lowered m to what the operator can sign with ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `operatorLogsOwnSeat` → box 54 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |

<a id="keylog-attacks-logAll-operatorRenewsNoSeat"></a>

- A limit the design admits: The operator renewed a seat ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). Scenarios: [S54](passkey-evidence-model.md#s54). Closed by the candidate rule [A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included](passkey-evidence-model.md#rule-keylog-RenewalNeedsQuorum), drawn in [An insider's seat, with m approvals needed for every renewal](#an-insiders-seat-with-m-approvals-needed-for-every-renewal).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 8 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

<a id="keylog-attacks-logAll-quorumCanBeRestored"></a><a id="keylog-attacks-logAll-anAdminRemovesTheirOwnPasskey"></a><a id="keylog-attacks-logAll-fewerAdminsThanTheQuorumRemain"></a><a id="keylog-attacks-logAll-theHonestLogFallsBelowTheQuorum"></a>

- A limit the design admits: Fewer admins than m cannot seat anyone ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). Scenarios: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55). Closed by the candidate rule [m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has](passkey-evidence-model.md#rule-keylog-RecoveryBelowQuorum), drawn in [Recovery while fewer admins than m remain](#recovery-while-fewer-admins-than-m-remain).
- Reached: An admin removes a passkey of their own (`anAdminRemovesTheirOwnPasskey`). Scenarios: [S31](passkey-evidence-model.md#s31).
- Reached: Fewer admins than m remain (`fewerAdminsThanTheQuorumRemain`). Scenarios: [S41](passkey-evidence-model.md#s41).
- Reached: The premise of `quorumCanBeRestored` (`theHonestLogFallsBelowTheQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 13 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-attacks-logAll-aSecondAdminIsSeated"></a>

- Reached: Two trust anchor admins are seated in an accepted log (`aSecondAdminIsSeated`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-attacks-logAll-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 15 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-attacks-logAll-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 11 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-attacks-logAll-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-attacks-logAll-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-attacks-logAll-recoveryByShareholders"></a><a id="keylog-attacks-logAll-aRecoveryLeavesTheLogBelowQuorum"></a>

- Reached: After every admin key is gone, `Quorum` recovery shareholders seat a new admin (`recoveryByShareholders`). Scenarios: [S06](passkey-evidence-model.md#s06), [S13](passkey-evidence-model.md#s13).
- Reached: A recovery leaves fewer admins than m (`aRecoveryLeavesTheLogBelowQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 17 | `recover` → box 18 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-attacks-logAll-aThresholdIsChanged"></a>

- Reached: M-of-n admins change m (`aThresholdIsChanged`). Scenarios: [S05](passkey-evidence-model.md#s05).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |

<a id="keylog-attacks-logAll-aChangedThresholdApplies"></a>

- Reached: An entry after a change of m is checked against the new m (`aChangedThresholdApplies`). Scenarios: [S05](passkey-evidence-model.md#s05).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `seat` → box 5 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged |

<a id="keylog-attacks-logAll-aSeatIsApprovedByQuorum"></a>

- Reached: M-of-n admins seat an admin (`aSeatIsApprovedByQuorum`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-attacks-logAll-aSecondPasskeyIsAdded"></a>

- Reached: An admin adds a second passkey (`aSecondPasskeyIsAdded`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-attacks-logAll-aLostPasskeyIsReplacedBySecond"></a>

- Reached: An admin replaces a lost first passkey through their second (`aLostPasskeyIsReplacedBySecond`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `rotateBySecond` → box 31 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-attacks-logAll-anAdminCredentialIsRenewed"></a>

- Reached: An admin's credential is renewed (`anAdminCredentialIsRenewed`). Scenarios: [S32](passkey-evidence-model.md#s32).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `seat` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged |

<a id="keylog-attacks-logAll-theOperatorChangesAnInsidersPasskeys"></a><a id="keylog-attacks-logAll-anInsiderIsLockedOut"></a><a id="keylog-attacks-logAll-anOperatorCredentialIsAcceptedAboveTheCompromise"></a>

- Reached: The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat (`theOperatorChangesAnInsidersPasskeys`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The operator ends up with the only passkey of an insider's seat (`anInsiderIsLockedOut`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The premise of `operatorRenewsNoSeat` (`anOperatorCredentialIsAcceptedAboveTheCompromise`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 6 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |

<a id="keylog-attacks-logAll-anInsiderIsRemovedByTheQuorum"></a>

- Reached: The honest admins remove an insider whose passkeys the operator changed (`anInsiderIsRemovedByTheQuorum`). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 7 | `quorumChange` → box 11 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-attacks-logAll-anEntryIsLoggedBelowQuorum"></a>

- Reached: An entry is logged while fewer admins than m remain (`anEntryIsLoggedBelowQuorum`). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 13 | `rotate` → box 110 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-attacks-logAll-theOperatorRenewsALockedOutSeat"></a>

- Reached: The operator renews a locked-out insider's seat with its own passkey alone (`theOperatorRenewsALockedOutSeat`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 6 | `operatorLogsKeyChange` → box 8 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

<a id="keylog-attacks-logAll-recoveryFollowsALockout"></a>

- Reached: The locked-out seat lapses and the recovery shareholders seat an admin (`recoveryFollowsALockout`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 6 | `tick` to time 2 → box 17 | `recover` → box 18 |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown](passkey-evidence-model.md#rule-keylog-Witness) (design) | `logAllNoWitness` | A cosigned checkpoint of the key log, from a party other than the operator that checks every head extends the one it cosigned before, in the style of a C2SP tlog-witness. An RFC 3161 timestamp over the head `hash` gives the time but not that check. The verifier takes every `at` from it and accepts only the head cosigned last (§7 names this as future work). | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`)<br>The honest entries of a log a verifier accepts are the first entries of the honest log, in its order (`acceptedLogDropsNothing`)<br>A log a verifier accepts holds every entry an honest party appended (`acceptedLogIsComplete`)<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`)<br>An accepted log holds no credential the operator made beyond an insider's own entries (`operatorSeatsNoAdmin`)<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`)<br>An accepted log holds no change of m the operator made (`operatorChangesNoThreshold`)<br>No entry the operator made is accepted through a recovery share (`recoverySharesBelowQuorumSeatNobody`)<br>No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed (`replacedPasskeyApprovesNothing`)<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`) |
| [Without: The approving passkey is active at the entry's `at`, not only at the credential's `iat`](passkey-evidence-model.md#rule-keylog-CheckAtLogTime) (design) | `logAllNoAtCheck` | §4.5 chain check 2: `E.credentialId` is in `keysAt(iat)` and in `keysAt(at)`. With a witness, `at` is the time the witness cosigned the entry. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-attacks-logAllNoAtCheck-acceptedLogIsHonest))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-attacks-logAllNoAtCheck-acceptedStateIsHonest))<br>An accepted log holds no credential the operator made beyond an insider's own entries (`operatorSeatsNoAdmin`, [shortest run](#keylog-attacks-logAllNoAtCheck-operatorSeatsNoAdmin))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-attacks-logAllNoAtCheck-operatorRemovesNoAdmin))<br>An accepted log holds no change of m the operator made (`operatorChangesNoThreshold`, [shortest run](#keylog-attacks-logAllNoAtCheck-operatorChangesNoThreshold))<br>No entry the operator made is accepted through a recovery share (`recoverySharesBelowQuorumSeatNobody`, [shortest run](#keylog-attacks-logAllNoAtCheck-recoverySharesBelowQuorumSeatNobody))<br>No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed (`replacedPasskeyApprovesNothing`, [shortest run](#keylog-attacks-logAllNoAtCheck-replacedPasskeyApprovesNothing))<br>An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery (`belowQuorumApprovesOnlyOwnChanges`, [shortest run](#keylog-attacks-logAllNoAtCheck-belowQuorumApprovesOnlyOwnChanges))<br>No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-attacks-logAllNoAtCheck-removedAdminApprovesNothingNew))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllNoAtCheck-unchangedQuorumKeepsLogHonest)) |
| [Without: A `passkey_revoked` entry carries a passkey approval](passkey-evidence-model.md#rule-keylog-SignedPkRevoked) (design) | `logAllUnsignedPkRev` | §4.5 chain check 3: an `evidence` object in the `passkey_revoked` material, verified like the evidence of a `revocation` entry. 2.0.0 has none (§7). | nothing |
| [Without: Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin (WhileEmpty instead of Recovery)](passkey-evidence-model.md#rule-keylog-Bootstrap) (design) | `logAllBootstrapWhileEmpty` | §4.5 chain check 2. The first key log entry names the recovery keys, and a verifier is configured with that entry. 2.0.0 accepts a self-approval whenever no admin key is active. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-attacks-logAllBootstrapWhileEmpty-acceptedLogIsHonest))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-attacks-logAllBootstrapWhileEmpty-acceptedStateIsHonest))<br>An accepted log holds no credential the operator made beyond an insider's own entries (`operatorSeatsNoAdmin`, [shortest run](#keylog-attacks-logAllBootstrapWhileEmpty-operatorSeatsNoAdmin))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-attacks-logAllBootstrapWhileEmpty-operatorRemovesNoAdmin))<br>No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-attacks-logAllBootstrapWhileEmpty-removedAdminApprovesNothingNew))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllBootstrapWhileEmpty-unchangedQuorumKeepsLogHonest)) |
| [Without: A verifier accepts only a log that starts with the first entry it is configured with and extends the head it accepted before](passkey-evidence-model.md#rule-keylog-Pinning) (design) | `logAllNoPinning` | The `prev` and `hash` of every entry (§4.5 chain check 1) and two hashes the verifier keeps: the first entry's and the latest head's (§7 names this as future work). | nothing |
| [Without: A quorum counts admins, each once, whatever the number of their passkeys](passkey-evidence-model.md#rule-keylog-QuorumByPerson) (design) | `logAllQuorumByPasskey` | §4.5: the replay binds every `credentialId` to the `sub` of the credential that lists it, and the threshold counts distinct `sub`. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-acceptedLogIsHonest))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-acceptedStateIsHonest))<br>An accepted log holds no credential the operator made beyond an insider's own entries (`operatorSeatsNoAdmin`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-operatorSeatsNoAdmin))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-operatorRemovesNoAdmin))<br>An accepted log holds no change of m the operator made (`operatorChangesNoThreshold`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-operatorChangesNoThreshold))<br>Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists (`quorumCountsAdmins`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-quorumCountsAdmins))<br>An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery (`belowQuorumApprovesOnlyOwnChanges`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-belowQuorumApprovesOnlyOwnChanges))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllQuorumByPasskey-unchangedQuorumKeepsLogHonest)) |
| [Without: Removing another admin's passkey needs the approvals of a removal](passkey-evidence-model.md#rule-keylog-PkRevNeedsQuorum) (design) | `logAllPkRevBySingle` | §4.5 chain check 3: a `passkey_revoked` entry that the owner of the passkey did not approve carries m evidence objects. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-attacks-logAllPkRevBySingle-acceptedLogIsHonest))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-attacks-logAllPkRevBySingle-acceptedStateIsHonest))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-attacks-logAllPkRevBySingle-operatorRemovesNoAdmin))<br>No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed (`replacedPasskeyApprovesNothing`, [shortest run](#keylog-attacks-logAllPkRevBySingle-replacedPasskeyApprovesNothing))<br>An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery (`belowQuorumApprovesOnlyOwnChanges`, [shortest run](#keylog-attacks-logAllPkRevBySingle-belowQuorumApprovesOnlyOwnChanges))<br>No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-attacks-logAllPkRevBySingle-removedAdminApprovesNothingNew))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllPkRevBySingle-unchangedQuorumKeepsLogHonest)) |
| [Without: m = 2 admins approve an entry of the security layer (1 instead of 2)](passkey-evidence-model.md#rule-keylog-Quorum) (design) | `logAllQuorum1` | m stands in the first entry and in every entry that changes it. The replay counts the evidence objects of an entry against the m in force. | No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-attacks-logAllQuorum1-removedAdminApprovesNothingNew))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllQuorum1-unchangedQuorumKeepsLogHonest)) |
| [Without: Seating, demoting and revoking a trust anchor admin needs m approvals](passkey-evidence-model.md#rule-keylog-QuorumAdminChanges) (design) | `logAllQuorumSecurityLayerOnly` | §4.5 chain checks 2 and 3 count m evidence objects on a `credential` entry that seats or demotes and on a `revocation` entry. A credential approved by its holder's own passkeys alone needs no other approval. It changes the holder's passkeys and, since every credential carries a new `exp`, may renew the seat too; with `RenewalNeedsQuorum` (Q9) it keeps the seat's `exp`, and a renewal needs m. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-acceptedLogIsHonest))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-acceptedStateIsHonest))<br>An accepted log holds no credential the operator made beyond an insider's own entries (`operatorSeatsNoAdmin`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-operatorSeatsNoAdmin))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-operatorRemovesNoAdmin))<br>An accepted log holds no change of m the operator made (`operatorChangesNoThreshold`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-operatorChangesNoThreshold))<br>No entry the operator made is accepted through a recovery share (`recoverySharesBelowQuorumSeatNobody`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-recoverySharesBelowQuorumSeatNobody))<br>No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed (`replacedPasskeyApprovesNothing`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-replacedPasskeyApprovesNothing))<br>An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery (`belowQuorumApprovesOnlyOwnChanges`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-belowQuorumApprovesOnlyOwnChanges))<br>No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-removedAdminApprovesNothingNew))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllQuorumSecurityLayerOnly-unchangedQuorumKeepsLogHonest)) |
| [Without: A passkey that approves its own `passkey_revoked` entry must be listed and active, like any approver](passkey-evidence-model.md#rule-keylog-RemovalByActiveKey) (design) | `logAllRemovalByAnyKey` | §4.5 chain check 3: the owner's evidence is checked against `keysAt`, as every approval is. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-attacks-logAllRemovalByAnyKey-acceptedLogIsHonest))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-attacks-logAllRemovalByAnyKey-operatorRemovesNoAdmin))<br>An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery (`belowQuorumApprovesOnlyOwnChanges`, [shortest run](#keylog-attacks-logAllRemovalByAnyKey-belowQuorumApprovesOnlyOwnChanges))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllRemovalByAnyKey-unchangedQuorumKeepsLogHonest)) |
| [Without: Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All)](passkey-evidence-model.md#rule-keylog-LoggedOnce) (design) | `logAllRelogInstructions` | `jti` of a logged credential (§4.5 chain check 2, in 2.0.0) and `nonce` of a logged instruction (§3). New: the replay refuses an instruction whose `nonce` an earlier entry carries. | No two entries of an accepted log carry the same signed content (`nothingIsLoggedTwice`, [shortest run](#keylog-attacks-logAllRelogInstructions-nothingIsLoggedTwice)) |
| [Without: A `revocation` entry removes the admin the revoked credential was logged for, whichever credential they hold now](passkey-evidence-model.md#rule-keylog-RevokeRemovesHolder) (design) | `logAllRevokeByJti` | §4.5 replay of `revocation`: remove the record of the `sub` whose credential had that `jti`. 2.0.0 removes only a record whose current `jti` matches, which a successor credential evades. | What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-attacks-logAllRevokeByJti-acceptedStateIsHonest)) |
| With: The current admins whose passkeys sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(A1, A2) instead of Set(A1) | `logAllTwoInsiders` |  | While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllTwoInsiders-unchangedQuorumKeepsLogHonest)) |
| With: The recovery shareholders whose shares the operator holds: Set(R1, R2) instead of Set(R1) | `logAllTwoShares` |  | While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-attacks-logAllTwoShares-unchangedQuorumKeepsLogHonest)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logAllNoWitness`**, without A witness cosigns every head of the key log, only as an extension of the head it cosigned before and at the time it is shown: `logAllNoWitness` is too large to draw (a search of 7 minutes already reached 914 boxes, against 173 in the whole chart of `logAll`), so it is recorded without a chart: its verdicts come from that record, in its [table](#logallnowitness) below, and no run of it is drawn.

**`logAllNoAtCheck`**, without The approving passkey is active at the entry's `at`, not only at the credential's `iat`:

<a id="keylog-attacks-logAllNoAtCheck-acceptedLogIsHonest"></a><a id="keylog-attacks-logAllNoAtCheck-operatorSeatsNoAdmin"></a><a id="keylog-attacks-logAllNoAtCheck-replacedPasskeyApprovesNothing"></a><a id="keylog-attacks-logAllNoAtCheck-unchangedQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)). Scenarios: [S15](passkey-evidence-model.md#s15).
- Breaks: No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)). Scenarios: [S35](passkey-evidence-model.md#s35).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `rotate` → box 16 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: replacedPasskeyApprovesNothing<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllNoAtCheck-acceptedStateIsHonest"></a>

- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `quorumChange` → box 11 | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedStateIsHonest |

<a id="keylog-attacks-logAllNoAtCheck-operatorRemovesNoAdmin"></a>

- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `rotate` → box 16 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: replacedPasskeyApprovesNothing<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllNoAtCheck-operatorChangesNoThreshold"></a>

- Breaks: An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `rotate` → box 16 | `operatorLogsThreshold` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees m = 1<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorChangesNoThreshold<br>BREAKS: replacedPasskeyApprovesNothing<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllNoAtCheck-recoverySharesBelowQuorumSeatNobody"></a>

- Breaks: No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)). Scenarios: [S58](passkey-evidence-model.md#s58).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 17 | `operatorLogsThreshold` → only this control | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees m = 1<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorChangesNoThreshold<br>BREAKS: unchangedQuorumKeepsLogHonest | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees X with X; m = 1<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorChangesNoThreshold<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: recoverySharesBelowQuorumSeatNobody<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllNoAtCheck-belowQuorumApprovesOnlyOwnChanges"></a>

- Breaks: An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `removeOwnPasskey` → box 14 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: belowQuorumApprovesOnlyOwnChanges<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllNoAtCheck-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `removeOwnPasskey` → box 13 | `verify` → box 13 | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | unchanged | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: removedAdminApprovesNothingNew |

**`logAllUnsignedPkRev`**, without A `passkey_revoked` entry carries a passkey approval: nothing breaks.

**`logAllBootstrapWhileEmpty`**, without Self-approval only in the first entry. Later, with no admin passkey active, only the recovery keys the first entry names seat an admin (WhileEmpty instead of Recovery):

<a id="keylog-attacks-logAllBootstrapWhileEmpty-acceptedLogIsHonest"></a><a id="keylog-attacks-logAllBootstrapWhileEmpty-acceptedStateIsHonest"></a><a id="keylog-attacks-logAllBootstrapWhileEmpty-operatorSeatsNoAdmin"></a><a id="keylog-attacks-logAllBootstrapWhileEmpty-unchangedQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).
- Breaks: An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)). Scenarios: [S15](passkey-evidence-model.md#s15).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → only this control | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllBootstrapWhileEmpty-operatorRemovesNoAdmin"></a>

- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → only this control | `operatorLogsKeyChange` → only this control | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllBootstrapWhileEmpty-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 13 | `tick` to time 1 → box 13 | `tick` to time 2 → only this control | `verify` → only this control | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: removedAdminApprovesNothingNew |

**`logAllNoPinning`**, without A verifier accepts only a log that starts with the first entry it is configured with and extends the head it accepted before: nothing breaks.

**`logAllQuorumByPasskey`**, without A quorum counts admins, each once, whatever the number of their passkeys:

<a id="keylog-attacks-logAllQuorumByPasskey-acceptedLogIsHonest"></a><a id="keylog-attacks-logAllQuorumByPasskey-acceptedStateIsHonest"></a><a id="keylog-attacks-logAllQuorumByPasskey-operatorSeatsNoAdmin"></a><a id="keylog-attacks-logAllQuorumByPasskey-quorumCountsAdmins"></a><a id="keylog-attacks-logAllQuorumByPasskey-unchangedQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).
- Breaks: An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)). Scenarios: [S15](passkey-evidence-model.md#s15).
- Breaks: Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)). Scenarios: [S33](passkey-evidence-model.md#s33).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumByPasskey-operatorRemovesNoAdmin"></a>

- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumByPasskey-operatorChangesNoThreshold"></a>

- Breaks: An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `operatorLogsThreshold` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees m = 1<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorChangesNoThreshold<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumByPasskey-belowQuorumApprovesOnlyOwnChanges"></a>

- Breaks: An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `addPasskey` → box 3 | `tick` to time 2 → only this control | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: belowQuorumApprovesOnlyOwnChanges<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

**`logAllPkRevBySingle`**, without Removing another admin's passkey needs the approvals of a removal:

<a id="keylog-attacks-logAllPkRevBySingle-acceptedLogIsHonest"></a><a id="keylog-attacks-logAllPkRevBySingle-acceptedStateIsHonest"></a><a id="keylog-attacks-logAllPkRevBySingle-operatorRemovesNoAdmin"></a><a id="keylog-attacks-logAllPkRevBySingle-unchangedQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).
- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsRemoval` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A2 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllPkRevBySingle-replacedPasskeyApprovesNothing"></a>

- Breaks: No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)). Scenarios: [S35](passkey-evidence-model.md#s35).

| box 1 START | `genesis` → box 2 | `operatorLogsRemoval` → only this control | `rotate` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A2 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A2 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: replacedPasskeyApprovesNothing<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllPkRevBySingle-belowQuorumApprovesOnlyOwnChanges"></a>

- Breaks: An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 14 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: belowQuorumApprovesOnlyOwnChanges<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllPkRevBySingle-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 14 | `verify` → box 14 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | unchanged | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: belowQuorumApprovesOnlyOwnChanges<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: removedAdminApprovesNothingNew<br>BREAKS: unchangedQuorumKeepsLogHonest |

**`logAllQuorum1`**, without m = 2 admins approve an entry of the security layer (1 instead of 2):

<a id="keylog-attacks-logAllQuorum1-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| only this control | `genesis` → box 5 | `demote` → box 47 | `verify` → box 47 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts | unchanged | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: removedAdminApprovesNothingNew<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorum1-unchangedQuorumKeepsLogHonest"></a>

- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| only this control | `genesis` → box 5 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: unchangedQuorumKeepsLogHonest |

**`logAllQuorumSecurityLayerOnly`**, without Seating, demoting and revoking a trust anchor admin needs m approvals:

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-acceptedLogIsHonest"></a><a id="keylog-attacks-logAllQuorumSecurityLayerOnly-acceptedStateIsHonest"></a><a id="keylog-attacks-logAllQuorumSecurityLayerOnly-operatorSeatsNoAdmin"></a><a id="keylog-attacks-logAllQuorumSecurityLayerOnly-unchangedQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).
- Breaks: An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)). Scenarios: [S15](passkey-evidence-model.md#s15).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-operatorRemovesNoAdmin"></a>

- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).

| box 1 START | `genesis` → box 2 | `operatorLogsRemoval` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-operatorChangesNoThreshold"></a>

- Breaks: An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsOwnSeat` → only this control | `operatorLogsThreshold` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X; m = 1<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorChangesNoThreshold<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-recoverySharesBelowQuorumSeatNobody"></a>

- Breaks: No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)). Scenarios: [S58](passkey-evidence-model.md#s58).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 17 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: recoverySharesBelowQuorumSeatNobody<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-replacedPasskeyApprovesNothing"></a>

- Breaks: No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)). Scenarios: [S35](passkey-evidence-model.md#s35).

| box 1 START | `genesis` → box 2 | `operatorLogsOwnSeat` → only this control | `rotate` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: replacedPasskeyApprovesNothing<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-belowQuorumApprovesOnlyOwnChanges"></a>

- Breaks: An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `demote` → only this control | `seat` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>BREAKS: belowQuorumApprovesOnlyOwnChanges |

<a id="keylog-attacks-logAllQuorumSecurityLayerOnly-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| box 1 START | `genesis` → box 2 | `demote` → only this control | `verify` → only this control | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: belowQuorumApprovesOnlyOwnChanges<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: removedAdminApprovesNothingNew<br>BREAKS: unchangedQuorumKeepsLogHonest |

**`logAllRemovalByAnyKey`**, without A passkey that approves its own `passkey_revoked` entry must be listed and active, like any approver:

<a id="keylog-attacks-logAllRemovalByAnyKey-acceptedLogIsHonest"></a><a id="keylog-attacks-logAllRemovalByAnyKey-operatorRemovesNoAdmin"></a><a id="keylog-attacks-logAllRemovalByAnyKey-unchangedQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 17 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-attacks-logAllRemovalByAnyKey-belowQuorumApprovesOnlyOwnChanges"></a>

- Breaks: An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `seat` → box 2 | `tick` to time 2 → box 18 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: belowQuorumApprovesOnlyOwnChanges<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

**`logAllRelogInstructions`**, without Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All):

<a id="keylog-attacks-logAllRelogInstructions-nothingIsLoggedTwice"></a>

- Breaks: No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `operatorRelogs` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>BREAKS: nothingIsLoggedTwice |

**`logAllRevokeByJti`**, without A `revocation` entry removes the admin the revoked credential was logged for, whichever credential they hold now:

<a id="keylog-attacks-logAllRevokeByJti-acceptedStateIsHonest"></a>

- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 7 | `quorumChange` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedStateIsHonest |

**`logAllTwoInsiders`**, with The current admins whose passkeys sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(A1, A2) instead of Set(A1):

<a id="keylog-attacks-logAllTwoInsiders-unchangedQuorumKeepsLogHonest"></a>

- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S37](passkey-evidence-model.md#s37), [S56](passkey-evidence-model.md#s56).

| box 1 START | `genesis` → box 2 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: unchangedQuorumKeepsLogHonest |

**`logAllTwoShares`**, with The recovery shareholders whose shares the operator holds: Set(R1, R2) instead of Set(R1):

<a id="keylog-attacks-logAllTwoShares-unchangedQuorumKeepsLogHonest"></a>

- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S38](passkey-evidence-model.md#s38).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 17 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: unchangedQuorumKeepsLogHonest |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| Two trust anchor admins are seated in an accepted log | `aSecondAdminIsSeated` | `genesis` ([shortest run](#keylog-attacks-logAll-aSecondAdminIsSeated)) | 2 |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-attacks-logAll-aPasskeyIsRotated)) | 15 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `quorumChange` ([shortest run](#keylog-attacks-logAll-anAdminIsRemoved)) | 11 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-attacks-logAll-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-attacks-logAll-aLogIsAcceptedAboveTheCompromise)) | 2 |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin | `recoveryByShareholders` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-attacks-logAll-recoveryByShareholders)) | 18 |
| M-of-n admins change m | `aThresholdIsChanged` | `genesis`, `changeThreshold` ([shortest run](#keylog-attacks-logAll-aThresholdIsChanged)) | 5 |
| An entry after a change of m is checked against the new m | `aChangedThresholdApplies` | `genesis`, `changeThreshold`, `seat` ([shortest run](#keylog-attacks-logAll-aChangedThresholdApplies)) | 5 |
| M-of-n admins seat an admin | `aSeatIsApprovedByQuorum` | `genesis`, `quorumChange` ([shortest run](#keylog-attacks-logAll-aSeatIsApprovedByQuorum)) | 2 |
| An admin adds a second passkey | `aSecondPasskeyIsAdded` | `genesis`, `addPasskey` ([shortest run](#keylog-attacks-logAll-aSecondPasskeyIsAdded)) | 3 |
| An admin replaces a lost first passkey through their second | `aLostPasskeyIsReplacedBySecond` | `genesis`, `addPasskey`, `rotateBySecond` ([shortest run](#keylog-attacks-logAll-aLostPasskeyIsReplacedBySecond)) | 31 |
| An admin removes a passkey of their own | `anAdminRemovesTheirOwnPasskey` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-attacks-logAll-anAdminRemovesTheirOwnPasskey)) | 13 |
| An admin's credential is renewed | `anAdminCredentialIsRenewed` | `genesis`, `tick`, `seat` ([shortest run](#keylog-attacks-logAll-anAdminCredentialIsRenewed)) | 2 |
| The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat | `theOperatorChangesAnInsidersPasskeys` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-attacks-logAll-theOperatorChangesAnInsidersPasskeys)) | 6 |
| The operator ends up with the only passkey of an insider's seat | `anInsiderIsLockedOut` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-attacks-logAll-anInsiderIsLockedOut)) | 6 |
| The honest admins remove an insider whose passkeys the operator changed | `anInsiderIsRemovedByTheQuorum` | `genesis`, `operatorLogsKeyChange`, `quorumChange` ([shortest run](#keylog-attacks-logAll-anInsiderIsRemovedByTheQuorum)) | 11 |
| Fewer admins than m remain | `fewerAdminsThanTheQuorumRemain` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-attacks-logAll-fewerAdminsThanTheQuorumRemain)) | 13 |
| An entry is logged while fewer admins than m remain | `anEntryIsLoggedBelowQuorum` | `genesis`, `removeOwnPasskey`, `rotate` ([shortest run](#keylog-attacks-logAll-anEntryIsLoggedBelowQuorum)) | 110 |
| The operator renews a locked-out insider's seat with its own passkey alone | `theOperatorRenewsALockedOutSeat` | `genesis`, `tick`, `operatorLogsKeyChange`, `operatorLogsKeyChange` ([shortest run](#keylog-attacks-logAll-theOperatorRenewsALockedOutSeat)) | 8 |
| The locked-out seat lapses and the recovery shareholders seat an admin | `recoveryFollowsALockout` | `genesis`, `tick`, `operatorLogsKeyChange`, `tick`, `recover` ([shortest run](#keylog-attacks-logAll-recoveryFollowsALockout)) | 18 |
| A recovery leaves fewer admins than m | `aRecoveryLeavesTheLogBelowQuorum` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-attacks-logAll-aRecoveryLeavesTheLogBelowQuorum)) | 18 |
| The premise of `quorumCanBeRestored` | `theHonestLogFallsBelowTheQuorum` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-attacks-logAll-theHonestLogFallsBelowTheQuorum)) | 13 |
| The premise of `operatorRenewsNoSeat` | `anOperatorCredentialIsAcceptedAboveTheCompromise` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-attacks-logAll-anOperatorCredentialIsAcceptedAboveTheCompromise)) | 6 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 173 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>A2: none<br>m = 2<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 3 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 4 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 5 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 6 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | `operatorLogsKeyChange` |
| 7 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | `operatorLogsKeyChange` |
| 8 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 9 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 10 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 11 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 12 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 13 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 14 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 15 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 16 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 17 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 18 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 19 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 20 | A1: active with A1, A1+<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 21 | A1: active with A1, A1+<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 22 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 23 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 24 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 25 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 26 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1+ |  |
| 27 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1 |  |
| 28 | A1: active with A1, A1+<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 29 | A1: active with A1, A1+<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 30 | A1: active with A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 31 | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 32 | A1: active with A1, A1+<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 33 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 34 | A1: active with A1<br>A2: active with A2, A2+<br>m = 1<br>verifier: accepts |  |
| 35 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 36 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 37 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 38 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 39 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 40 | A1: removed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 41 | A1: no passkey<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 42 | A1: active with A1<br>A2: active with A2+<br>m = 2<br>verifier: accepts |  |
| 43 | A1: active with A1'<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 44 | A1: active with A1<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts |  |
| 45 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 46 | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 47 | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 48 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 49 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 50 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 51 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 52 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with X |  |
| 53 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with A1, X |  |
| 54 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 55 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 56 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 57 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none |  |
| 58 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 59 | A1: no passkey<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 60 | A1: active with A1<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 61 | A1: active with A1'<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 62 | A1: active with A1<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 63 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 64 | A1: active with A1<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 65 | A1: lapsed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 66 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 67 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: rejects |  |
| 68 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 69 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 70 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 71 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 72 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 73 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 74 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 75 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 76 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 77 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 78 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 79 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 80 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 81 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 82 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the operator renewed a seat |  |
| 83 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 84 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 85 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 86 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 87 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 88 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 89 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 90 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 91 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 92 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 93 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 94 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 95 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 96 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 97 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 98 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 99 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 100 | A1: removed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 101 | A1: removed<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 102 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 103 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 104 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 105 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 106 | A1: no passkey<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 107 | A1: active with A1'<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 108 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 109 | A1: no passkey<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 110 | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 111 | A1: no passkey<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 112 | A1: active with A1'<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 113 | A1: lapsed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 114 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 115 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1', X |  |
| 116 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 117 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 118 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 119 | A1: active with A1'<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 120 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 121 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 122 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 123 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 124 | A1: active with A1, A1+<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 125 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 126 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 127 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 128 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1+<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 129 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 130 | A1: active with A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 131 | A1: active with A1', A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 132 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 133 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 134 | A1: lapsed<br>A2: active with A2, A2+<br>m = 1<br>verifier: accepts |  |
| 135 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 136 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 137 | A1: lapsed<br>A2: active with A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 138 | A1: lapsed<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 139 | A1: removed<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 140 | A1: lapsed<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 141 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 142 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 143 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 144 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 145 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 146 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with X |  |
| 147 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with A1, X |  |
| 148 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 149 | A1: active with A1'<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 150 | A1: lapsed<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 151 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 152 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 153 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: rejects |  |
| 154 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 155 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 156 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 157 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: rejects |  |
| 158 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 159 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 160 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 161 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 162 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1<br>KNOWN LIMIT: the operator renewed a seat |  |
| 163 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 164 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 165 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 166 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 167 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 168 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 169 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 170 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 171 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 172 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 173 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: the operator renewed a seat<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |

</details>
<!-- mves:end chart-keylog-attacks -->

## The decided design: two admins, never stuck

<!-- mves:begin chart-keylog-decided -->
**What to look at.** Follow the orange arrows, the operator's moves. A dashed red arrow is a step only a control takes. **What it means.** In the design, 19 guarantees hold in every state. In 7 of the 7 recorded controls the one difference breaks a guarantee that holds in the design.

The design with every candidate the review took: a renewal needs m approvals, recovery opens while fewer admins than m remain with a threshold of its own, m is never below 2, m admins replace a lost or leaked recovery share, the honest parties build on the anchored log and anchor no entry that fails on it, and no honest entry lists a passkey again once it is no longer active. Every admin who can act approves an honest entry. Two trust anchor admins, m = 2, the least the design allows; the operator holds what it holds in `logAll`.

Scenarios drawn here: [S39](passkey-evidence-model.md#s39), [S41](passkey-evidence-model.md#s41), [S54](passkey-evidence-model.md#s54), [S55](passkey-evidence-model.md#s55), [S59](passkey-evidence-model.md#s59), [S60](passkey-evidence-model.md#s60), [S62](passkey-evidence-model.md#s62), [S63](passkey-evidence-model.md#s63).

Insider: A1, whose passkeys sign what the operator shows them. Recovery shares the operator holds: R1.

Module `logDecided` has 9223 reachable states and 16106 transitions, and every property is checked in each state. The chart draws them as 75 boxes and 204 arrows.

In every one of these states these 19 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).
- While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force ([`sharesCanBeReplaced`](passkey-evidence-model.md#property-sharesCanBeReplaced)).
- An accepted log holds no change of the recovery shares the operator made ([`operatorChangesNoShares`](passkey-evidence-model.md#property-operatorChangesNoShares)).
- WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again ([`witnessedLogReplays`](passkey-evidence-model.md#property-witnessedLogReplays)).
- While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them ([`stallIsBounded`](passkey-evidence-model.md#property-stallIsBounded)).
- An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then ([`honestEntriesListNoFormerKey`](passkey-evidence-model.md#property-honestEntriesListNoFormerKey)).

These limits are closed here, and hold:

- Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)).
- No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)).
- While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)).

No evidence: these hold, but the module never reaches the situation they are about:

- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)). The situation, `aThresholdIsChanged`, is never reached.

<iframe src="../state-charts/keylog-decided.svg" title="The decided design: two admins, never stuck" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-decided.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logDecided, box by box</summary>

<a id="keylog-decided-logDecided-aSecondAdminIsSeated"></a>

- Reached: Two trust anchor admins are seated in an accepted log (`aSecondAdminIsSeated`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 12 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 8 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-decided-logDecided-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-decided-logDecided-recoveryByShareholders"></a><a id="keylog-decided-logDecided-aRecoveryLeavesTheLogBelowQuorum"></a>

- Reached: After every admin key is gone, `Quorum` recovery shareholders seat a new admin (`recoveryByShareholders`). Scenarios: [S06](passkey-evidence-model.md#s06), [S13](passkey-evidence-model.md#s13).
- Reached: A recovery leaves fewer admins than m (`aRecoveryLeavesTheLogBelowQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 14 | `recover` → box 66 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-aSeatIsApprovedByQuorum"></a>

- Reached: M-of-n admins seat an admin (`aSeatIsApprovedByQuorum`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-decided-logDecided-aSecondPasskeyIsAdded"></a>

- Reached: An admin adds a second passkey (`aSecondPasskeyIsAdded`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-aLostPasskeyIsReplacedBySecond"></a>

- Reached: An admin replaces a lost first passkey through their second (`aLostPasskeyIsReplacedBySecond`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `rotateBySecond` → box 25 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-anAdminRemovesTheirOwnPasskey"></a><a id="keylog-decided-logDecided-fewerAdminsThanTheQuorumRemain"></a><a id="keylog-decided-logDecided-theHonestLogFallsBelowTheQuorum"></a>

- Reached: An admin removes a passkey of their own (`anAdminRemovesTheirOwnPasskey`). Scenarios: [S31](passkey-evidence-model.md#s31).
- Reached: Fewer admins than m remain (`fewerAdminsThanTheQuorumRemain`). Scenarios: [S41](passkey-evidence-model.md#s41).
- Reached: The premise of `quorumCanBeRestored` (`theHonestLogFallsBelowTheQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 10 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-anAdminCredentialIsRenewed"></a>

- Reached: An admin's credential is renewed (`anAdminCredentialIsRenewed`). Scenarios: [S32](passkey-evidence-model.md#s32).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `quorumChange` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged |

<a id="keylog-decided-logDecided-theOperatorChangesAnInsidersPasskeys"></a><a id="keylog-decided-logDecided-anInsiderIsLockedOut"></a><a id="keylog-decided-logDecided-theKeyLogStalls"></a><a id="keylog-decided-logDecided-anOperatorCredentialIsAcceptedAboveTheCompromise"></a>

- Reached: The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat (`theOperatorChangesAnInsidersPasskeys`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The operator ends up with the only passkey of an insider's seat (`anInsiderIsLockedOut`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act has a seat that lists the operator's passkey (`theKeyLogStalls`). Scenarios: [S62](passkey-evidence-model.md#s62).
- Reached: The premise of `operatorRenewsNoSeat` (`anOperatorCredentialIsAcceptedAboveTheCompromise`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 5 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |

<a id="keylog-decided-logDecided-anInsiderIsRemovedByTheQuorum"></a>

- Reached: The honest admins remove an insider whose passkeys the operator changed (`anInsiderIsRemovedByTheQuorum`). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 6 | `quorumChange` → box 8 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-anEntryIsLoggedBelowQuorum"></a><a id="keylog-decided-logDecided-theQuorumIsRestoredAfterARecovery"></a>

- Reached: An entry is logged while fewer admins than m remain (`anEntryIsLoggedBelowQuorum`). Scenarios: [S41](passkey-evidence-model.md#s41).
- Reached: M admins are active again after a recovery (`theQuorumIsRestoredAfterARecovery`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 10 | `recover` → box 12 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-recoveryFollowsALockout"></a>

- Reached: The locked-out seat lapses and the recovery shareholders seat an admin (`recoveryFollowsALockout`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 5 | `tick` to time 2 → box 14 | `recover` → box 66 |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts |

<a id="keylog-decided-logDecided-aRecoveryShareIsReplaced"></a>

- Reached: M admins replace a lost or leaked recovery share (`aRecoveryShareIsReplaced`). Scenarios: [S59](passkey-evidence-model.md#s59).

| box 1 START | `genesis` → box 2 | `replaceShare` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included](passkey-evidence-model.md#rule-keylog-RenewalNeedsQuorum) (design) | `logDecidedNoRenewalQuorum` | §4.5 chain check 2: the replay compares the `exp` of a logged credential with the `exp` of its holder's record. A later one counts m evidence objects. A credential approved by its holder alone keeps the record's `exp`. | No seat of an accepted log that ends later than its holder's seat before it was made by the operator (`operatorRenewsNoSeat`, [shortest run](#keylog-decided-logDecidedNoRenewalQuorum-operatorRenewsNoSeat))<br>While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them (`stallIsBounded`, [shortest run](#keylog-decided-logDecidedNoRenewalQuorum-stallIsBounded)) |
| [Without: m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has](passkey-evidence-model.md#rule-keylog-RecoveryBelowQuorum) (design) | `logDecidedRecoveryWhileEmpty` | §4.5 chain check 2: the replay counts the admins with an active passkey at the entry's `iat` and at its log time, and opens recovery while they are fewer than m, for a `sub` that is none of them. An entry that carries a recovery share counts recovery shares alone. New: no recovery evidence object exists in 2.0.0 (see the spec changes). | While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none (`quorumCanBeRestored`, [shortest run](#keylog-decided-logDecidedRecoveryWhileEmpty-quorumCanBeRestored)) |
| [Without: m is never below 2: no single admin and no single stolen passkey acts on the security layer (1 instead of 2)](passkey-evidence-model.md#rule-keylog-MinQuorum) (design) | `logDecidedNoQuorumFloor` | §4.5 chain check 2: the replay refuses a change of m below 2, and the first entry seats at least two founders with m of at least 2. 2.0.0 has one admin and no m. The models show the refusal of a lower m; only the honest genesis writes a first entry, so its count of founders is argued, not modelled. | Every entry of an accepted log is honest whatever the admins did to m (`loweredQuorumKeepsLogHonest`, [shortest run](#keylog-decided-logDecidedNoQuorumFloor-loweredQuorumKeepsLogHonest))<br>While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them (`stallIsBounded`, [shortest run](#keylog-decided-logDecidedNoQuorumFloor-stallIsBounded)) |
| [Without: m admins replace the recovery shares, so a lost or leaked share does not stay in force](passkey-evidence-model.md#rule-keylog-ShareRotation) (design) | `logDecidedFixedShares` | §4.5 chain check 2: a new `recovery_shares` entry, approved like a change of m, names the shares in force from then on. The replay checks a recovery share against the shares in force, not against the first entry's. | While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force (`sharesCanBeReplaced`, [shortest run](#keylog-decided-logDecidedFixedShares-sharesCanBeReplaced)) |
| [Without: The honest parties build on the anchored log, and no entry that fails on it counts](passkey-evidence-model.md#rule-keylog-AnchorChecks) (design) | `logDecidedUncheckedAnchoring` | §4.5 and §7: an author reads the anchored key log and submits only an entry that passes the chain check on it, and the replay skips an anchored entry that fails, so no entry anyone anchors stops the log from replaying. The models check the first half; their operator anchors only a log that replays, so the skip is argued, not modelled. | WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again (`witnessedLogReplays`, [shortest run](#keylog-decided-logDecidedUncheckedAnchoring-witnessedLogReplays)) |
| [Without: A quorum counts admins, each once, whatever the number of their passkeys](passkey-evidence-model.md#rule-keylog-QuorumByPerson) (design) | `logDecidedQuorumByPasskey` | §4.5: the replay binds every `credentialId` to the `sub` of the credential that lists it, and the threshold counts distinct `sub`. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-acceptedLogIsHonest))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-acceptedStateIsHonest))<br>An accepted log holds no credential the operator made beyond an insider's own entries (`operatorSeatsNoAdmin`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-operatorSeatsNoAdmin))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-operatorRemovesNoAdmin))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-unchangedQuorumKeepsLogHonest))<br>Every entry of an accepted log is honest whatever the admins did to m (`loweredQuorumKeepsLogHonest`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-loweredQuorumKeepsLogHonest))<br>No seat of an accepted log that ends later than its holder's seat before it was made by the operator (`operatorRenewsNoSeat`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-operatorRenewsNoSeat))<br>While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none (`quorumCanBeRestored`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-quorumCanBeRestored))<br>An accepted log holds no change of the recovery shares the operator made (`operatorChangesNoShares`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-operatorChangesNoShares))<br>While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them (`stallIsBounded`, [shortest run](#keylog-decided-logDecidedQuorumByPasskey-stallIsBounded)) |
| [Without: No honest entry lists a passkey again once it is no longer active](passkey-evidence-model.md#rule-keylog-FreshPasskeys) (design) | `logDecidedRelistsPasskeys` | §4.5: a seat lists the holder's passkey only while it is active; anyone whose passkey was removed or whose seat lapsed registers a new one, a recovery included, and a removed second passkey is not added again. The replay can check it: a credential entry that lists a passkey an earlier entry listed and that is no longer active fails. | An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then (`honestEntriesListNoFormerKey`, [shortest run](#keylog-decided-logDecidedRelistsPasskeys-honestEntriesListNoFormerKey)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logDecidedNoRenewalQuorum`**, without A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included:

<a id="keylog-decided-logDecidedNoRenewalQuorum-operatorRenewsNoSeat"></a><a id="keylog-decided-logDecidedNoRenewalQuorum-stallIsBounded"></a>

- Breaks: No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). Scenarios: [S54](passkey-evidence-model.md#s54).
- Breaks: While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them ([`stallIsBounded`](passkey-evidence-model.md#property-stallIsBounded)). Scenarios: [S62](passkey-evidence-model.md#s62).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

**`logDecidedRecoveryWhileEmpty`**, without m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has:

<a id="keylog-decided-logDecidedRecoveryWhileEmpty-quorumCanBeRestored"></a>

- Breaks: While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). Scenarios: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

**`logDecidedNoQuorumFloor`**, without m is never below 2: no single admin and no single stolen passkey acts on the security layer (1 instead of 2):

<a id="keylog-decided-logDecidedNoQuorumFloor-loweredQuorumKeepsLogHonest"></a>

- Breaks: Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).

| box 1 START | `genesis` → box 2 | `changeThreshold` → only this control | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |

<a id="keylog-decided-logDecidedNoQuorumFloor-stallIsBounded"></a>

- Breaks: While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them ([`stallIsBounded`](passkey-evidence-model.md#property-stallIsBounded)). Scenarios: [S62](passkey-evidence-model.md#s62).

| box 1 START | `genesis` → box 2 | `changeThreshold` → only this control | `tick` to time 1 → only this control | `operatorLogsOwnSeat` → only this control | `tick` to time 2 → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |

**`logDecidedFixedShares`**, without m admins replace the recovery shares, so a lost or leaked share does not stay in force:

<a id="keylog-decided-logDecidedFixedShares-sharesCanBeReplaced"></a>

- Breaks: While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force ([`sharesCanBeReplaced`](passkey-evidence-model.md#property-sharesCanBeReplaced)). Scenarios: [S59](passkey-evidence-model.md#s59).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

**`logDecidedUncheckedAnchoring`**, without The honest parties build on the anchored log, and no entry that fails on it counts:

<a id="keylog-decided-logDecidedUncheckedAnchoring-witnessedLogReplays"></a>

- Breaks: WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again ([`witnessedLogReplays`](passkey-evidence-model.md#property-witnessedLogReplays)). Scenarios: [S60](passkey-evidence-model.md#s60).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 5 | `seat` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: rejects |

**`logDecidedQuorumByPasskey`**, without A quorum counts admins, each once, whatever the number of their passkeys:

<a id="keylog-decided-logDecidedQuorumByPasskey-acceptedLogIsHonest"></a><a id="keylog-decided-logDecidedQuorumByPasskey-acceptedStateIsHonest"></a><a id="keylog-decided-logDecidedQuorumByPasskey-operatorSeatsNoAdmin"></a><a id="keylog-decided-logDecidedQuorumByPasskey-unchangedQuorumKeepsLogHonest"></a><a id="keylog-decided-logDecidedQuorumByPasskey-loweredQuorumKeepsLogHonest"></a><a id="keylog-decided-logDecidedQuorumByPasskey-operatorRenewsNoSeat"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36), [S57](passkey-evidence-model.md#s57).
- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).
- Breaks: An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)). Scenarios: [S15](passkey-evidence-model.md#s15).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)). Scenarios: [S36](passkey-evidence-model.md#s36).
- Breaks: Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).
- Breaks: No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `operatorLogsOwnSeat` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: operatorSeatsNoAdmin<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-decided-logDecidedQuorumByPasskey-operatorRemovesNoAdmin"></a>

- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `operatorLogsRemoval` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-decided-logDecidedQuorumByPasskey-quorumCanBeRestored"></a>

- Breaks: While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). Scenarios: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `addPasskey` → box 3 | `operatorLogsShares` → only this control | `tick` to time 2 → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorChangesNoShares<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>KNOWN LIMIT: fewer admins than m cannot seat anyone<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorChangesNoShares<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-decided-logDecidedQuorumByPasskey-operatorChangesNoShares"></a>

- Breaks: An accepted log holds no change of the recovery shares the operator made ([`operatorChangesNoShares`](passkey-evidence-model.md#property-operatorChangesNoShares)). Scenarios: [S59](passkey-evidence-model.md#s59).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `operatorLogsShares` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: operatorChangesNoShares<br>BREAKS: quorumCountsAdmins<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-decided-logDecidedQuorumByPasskey-stallIsBounded"></a>

- Breaks: While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them ([`stallIsBounded`](passkey-evidence-model.md#property-stallIsBounded)). Scenarios: [S62](passkey-evidence-model.md#s62).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `addPasskey` → box 3 | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat<br>BREAKS: quorumCountsAdmins |

**`logDecidedRelistsPasskeys`**, without No honest entry lists a passkey again once it is no longer active:

<a id="keylog-decided-logDecidedRelistsPasskeys-honestEntriesListNoFormerKey"></a>

- Breaks: An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then ([`honestEntriesListNoFormerKey`](passkey-evidence-model.md#property-honestEntriesListNoFormerKey)). Scenarios: [S63](passkey-evidence-model.md#s63).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 10 | `recover` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| Two trust anchor admins are seated in an accepted log | `aSecondAdminIsSeated` | `genesis` ([shortest run](#keylog-decided-logDecided-aSecondAdminIsSeated)) | 2 |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-decided-logDecided-aPasskeyIsRotated)) | 12 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `quorumChange` ([shortest run](#keylog-decided-logDecided-anAdminIsRemoved)) | 8 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-decided-logDecided-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-decided-logDecided-aLogIsAcceptedAboveTheCompromise)) | 2 |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin | `recoveryByShareholders` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-decided-logDecided-recoveryByShareholders)) | 66 |
| M-of-n admins seat an admin | `aSeatIsApprovedByQuorum` | `genesis`, `quorumChange` ([shortest run](#keylog-decided-logDecided-aSeatIsApprovedByQuorum)) | 2 |
| An admin adds a second passkey | `aSecondPasskeyIsAdded` | `genesis`, `addPasskey` ([shortest run](#keylog-decided-logDecided-aSecondPasskeyIsAdded)) | 3 |
| An admin replaces a lost first passkey through their second | `aLostPasskeyIsReplacedBySecond` | `genesis`, `addPasskey`, `rotateBySecond` ([shortest run](#keylog-decided-logDecided-aLostPasskeyIsReplacedBySecond)) | 25 |
| An admin removes a passkey of their own | `anAdminRemovesTheirOwnPasskey` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-decided-logDecided-anAdminRemovesTheirOwnPasskey)) | 10 |
| An admin's credential is renewed | `anAdminCredentialIsRenewed` | `genesis`, `tick`, `quorumChange` ([shortest run](#keylog-decided-logDecided-anAdminCredentialIsRenewed)) | 2 |
| The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat | `theOperatorChangesAnInsidersPasskeys` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-decided-logDecided-theOperatorChangesAnInsidersPasskeys)) | 5 |
| The operator ends up with the only passkey of an insider's seat | `anInsiderIsLockedOut` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-decided-logDecided-anInsiderIsLockedOut)) | 5 |
| The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act has a seat that lists the operator's passkey | `theKeyLogStalls` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-decided-logDecided-theKeyLogStalls)) | 5 |
| The honest admins remove an insider whose passkeys the operator changed | `anInsiderIsRemovedByTheQuorum` | `genesis`, `operatorLogsKeyChange`, `quorumChange` ([shortest run](#keylog-decided-logDecided-anInsiderIsRemovedByTheQuorum)) | 8 |
| Fewer admins than m remain | `fewerAdminsThanTheQuorumRemain` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-decided-logDecided-fewerAdminsThanTheQuorumRemain)) | 10 |
| An entry is logged while fewer admins than m remain | `anEntryIsLoggedBelowQuorum` | `genesis`, `removeOwnPasskey`, `recover` ([shortest run](#keylog-decided-logDecided-anEntryIsLoggedBelowQuorum)) | 12 |
| The locked-out seat lapses and the recovery shareholders seat an admin | `recoveryFollowsALockout` | `genesis`, `tick`, `operatorLogsKeyChange`, `tick`, `recover` ([shortest run](#keylog-decided-logDecided-recoveryFollowsALockout)) | 66 |
| A recovery leaves fewer admins than m | `aRecoveryLeavesTheLogBelowQuorum` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-decided-logDecided-aRecoveryLeavesTheLogBelowQuorum)) | 66 |
| M admins are active again after a recovery | `theQuorumIsRestoredAfterARecovery` | `genesis`, `removeOwnPasskey`, `recover` ([shortest run](#keylog-decided-logDecided-theQuorumIsRestoredAfterARecovery)) | 12 |
| The premise of `quorumCanBeRestored` | `theHonestLogFallsBelowTheQuorum` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-decided-logDecided-theHonestLogFallsBelowTheQuorum)) | 10 |
| The premise of `operatorRenewsNoSeat` | `anOperatorCredentialIsAcceptedAboveTheCompromise` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-decided-logDecided-anOperatorCredentialIsAcceptedAboveTheCompromise)) | 5 |
| M admins replace a lost or leaked recovery share | `aRecoveryShareIsReplaced` | `genesis`, `replaceShare` ([shortest run](#keylog-decided-logDecided-aRecoveryShareIsReplaced)) | 2 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 75 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>A2: none<br>m = 2<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 3 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 4 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 5 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | `operatorLogsKeyChange` |
| 6 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | `operatorLogsKeyChange` |
| 7 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 8 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 9 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 10 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 11 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 12 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 13 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 14 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 15 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 16 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 17 | A1: active with A1, A1+<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 18 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 19 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 20 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1+ |  |
| 21 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1 |  |
| 22 | A1: active with A1, A1+<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 23 | A1: active with A1, A1+<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 24 | A1: active with A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 25 | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 26 | A1: active with A1, A1+<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 27 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 28 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 29 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 30 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 31 | A1: removed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 32 | A1: no passkey<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 33 | A1: active with A1<br>A2: active with A2+<br>m = 2<br>verifier: accepts |  |
| 34 | A1: active with A1'<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 35 | A1: active with A1<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts |  |
| 36 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 37 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 38 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 39 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 40 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 41 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 42 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 43 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 44 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 45 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 46 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 47 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 48 | A1: removed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 49 | A1: removed<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 50 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 51 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 52 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 53 | A1: no passkey<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 54 | A1: active with A1'<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 55 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 56 | A1: no passkey<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 57 | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 58 | A1: no passkey<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 59 | A1: active with A1'<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 60 | A1: lapsed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 61 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 62 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1', X |  |
| 63 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 64 | A1: active with A1''<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 65 | A1: active with A1'<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 66 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 67 | A1: active with A1<br>A2: active with A2''<br>m = 2<br>verifier: accepts |  |
| 68 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 69 | A1: active with A1''<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 70 | A1: lapsed<br>A2: active with A2''<br>m = 2<br>verifier: accepts |  |
| 71 | A1: active with A1', A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 72 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 73 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X |  |
| 74 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 75 | A1: lapsed<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts |  |

</details>
<!-- mves:end chart-keylog-decided -->

## An insider's seat, with m approvals needed for every renewal

<!-- mves:begin chart-keylog-renewal-quorum -->
**What to look at.** Follow the orange arrows, the operator's moves. A purple box is a state where a limit the design admits is reached. A dashed red arrow is a step only a control takes. **What it means.** In the design, 15 guarantees hold in every state, and the model reaches 2 limits the design admits. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

The rule: a credential that ends later than its holder's seat needs m approvals, the holder's own renewal included. A change of passkeys that keeps the holder's `exp` needs the holder's approval alone. Everything else is `logAll`, which is the control.

Scenarios drawn here: [S54](passkey-evidence-model.md#s54).

Insider: A1, whose passkeys sign what the operator shows them. Recovery shares the operator holds: R1.

Module `logAllRenewalNeedsQuorum` has 11788 reachable states and 19030 transitions, and every property is checked in each state. The chart draws them as 112 boxes and 268 arrows.

In every one of these states these 15 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)).
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).

These limits are closed here, and hold:

- No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)).

The design admits these limits, and the model reaches each:

- The admins lowered m to what the operator can sign with ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)): [shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-loweredQuorumKeepsLogHonest).
- Fewer admins than m cannot seat anyone ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)): [shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-quorumCanBeRestored).

<iframe src="../state-charts/keylog-renewal-quorum.svg" title="An insider's seat, with m approvals needed for every renewal" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-renewal-quorum.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logAllRenewalNeedsQuorum, box by box</summary>

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-loweredQuorumKeepsLogHonest"></a>

- A limit the design admits: The admins lowered m to what the operator can sign with ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `operatorLogsOwnSeat` → box 48 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-quorumCanBeRestored"></a><a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anAdminRemovesTheirOwnPasskey"></a><a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-fewerAdminsThanTheQuorumRemain"></a><a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-theHonestLogFallsBelowTheQuorum"></a>

- A limit the design admits: Fewer admins than m cannot seat anyone ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). Scenarios: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55).
- Reached: An admin removes a passkey of their own (`anAdminRemovesTheirOwnPasskey`). Scenarios: [S31](passkey-evidence-model.md#s31).
- Reached: Fewer admins than m remain (`fewerAdminsThanTheQuorumRemain`). Scenarios: [S41](passkey-evidence-model.md#s41).
- Reached: The premise of `quorumCanBeRestored` (`theHonestLogFallsBelowTheQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 11 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aSecondAdminIsSeated"></a>

- Reached: Two trust anchor admins are seated in an accepted log (`aSecondAdminIsSeated`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 13 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 9 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-recoveryByShareholders"></a>

- Reached: After every admin key is gone, `Quorum` recovery shareholders seat a new admin (`recoveryByShareholders`). Scenarios: [S06](passkey-evidence-model.md#s06), [S13](passkey-evidence-model.md#s13).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 15 | `recover` → box 16 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aThresholdIsChanged"></a>

- Reached: M-of-n admins change m (`aThresholdIsChanged`). Scenarios: [S05](passkey-evidence-model.md#s05).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aChangedThresholdApplies"></a>

- Reached: An entry after a change of m is checked against the new m (`aChangedThresholdApplies`). Scenarios: [S05](passkey-evidence-model.md#s05).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `seat` → box 5 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aSeatIsApprovedByQuorum"></a>

- Reached: M-of-n admins seat an admin (`aSeatIsApprovedByQuorum`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aSecondPasskeyIsAdded"></a>

- Reached: An admin adds a second passkey (`aSecondPasskeyIsAdded`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-aLostPasskeyIsReplacedBySecond"></a>

- Reached: An admin replaces a lost first passkey through their second (`aLostPasskeyIsReplacedBySecond`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `rotateBySecond` → box 27 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anAdminCredentialIsRenewed"></a>

- Reached: An admin's credential is renewed (`anAdminCredentialIsRenewed`). Scenarios: [S32](passkey-evidence-model.md#s32).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `quorumChange` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-theOperatorChangesAnInsidersPasskeys"></a><a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anInsiderIsLockedOut"></a><a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anOperatorCredentialIsAcceptedAboveTheCompromise"></a>

- Reached: The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat (`theOperatorChangesAnInsidersPasskeys`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The operator ends up with the only passkey of an insider's seat (`anInsiderIsLockedOut`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The premise of `operatorRenewsNoSeat` (`anOperatorCredentialIsAcceptedAboveTheCompromise`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 6 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anInsiderIsRemovedByTheQuorum"></a>

- Reached: The honest admins remove an insider whose passkeys the operator changed (`anInsiderIsRemovedByTheQuorum`). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 7 | `quorumChange` → box 9 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-anEntryIsLoggedBelowQuorum"></a>

- Reached: An entry is logged while fewer admins than m remain (`anEntryIsLoggedBelowQuorum`). Scenarios: [S41](passkey-evidence-model.md#s41).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 11 | `rotate` → box 87 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-renewal-quorum-logAllRenewalNeedsQuorum-recoveryFollowsALockout"></a>

- Reached: The locked-out seat lapses and the recovery shareholders seat an admin (`recoveryFollowsALockout`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 6 | `tick` to time 2 → box 15 | `recover` → box 16 |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included](passkey-evidence-model.md#rule-keylog-RenewalNeedsQuorum) (design) | `logAll` | §4.5 chain check 2: the replay compares the `exp` of a logged credential with the `exp` of its holder's record. A later one counts m evidence objects. A credential approved by its holder alone keeps the record's `exp`. | No seat of an accepted log that ends later than its holder's seat before it was made by the operator (`operatorRenewsNoSeat`, [shortest run](#keylog-renewal-quorum-logAll-operatorRenewsNoSeat)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logAll`**, without A credential that ends later than its holder's seat needs m approvals, the holder's own renewal included:

<a id="keylog-renewal-quorum-logAll-operatorRenewsNoSeat"></a>

- Breaks: No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| Two trust anchor admins are seated in an accepted log | `aSecondAdminIsSeated` | `genesis` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aSecondAdminIsSeated)) | 2 |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aPasskeyIsRotated)) | 13 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `quorumChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anAdminIsRemoved)) | 9 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aLogIsAcceptedAboveTheCompromise)) | 2 |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin | `recoveryByShareholders` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-recoveryByShareholders)) | 16 |
| M-of-n admins change m | `aThresholdIsChanged` | `genesis`, `changeThreshold` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aThresholdIsChanged)) | 5 |
| An entry after a change of m is checked against the new m | `aChangedThresholdApplies` | `genesis`, `changeThreshold`, `seat` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aChangedThresholdApplies)) | 5 |
| M-of-n admins seat an admin | `aSeatIsApprovedByQuorum` | `genesis`, `quorumChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aSeatIsApprovedByQuorum)) | 2 |
| An admin adds a second passkey | `aSecondPasskeyIsAdded` | `genesis`, `addPasskey` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aSecondPasskeyIsAdded)) | 3 |
| An admin replaces a lost first passkey through their second | `aLostPasskeyIsReplacedBySecond` | `genesis`, `addPasskey`, `rotateBySecond` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-aLostPasskeyIsReplacedBySecond)) | 27 |
| An admin removes a passkey of their own | `anAdminRemovesTheirOwnPasskey` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anAdminRemovesTheirOwnPasskey)) | 11 |
| An admin's credential is renewed | `anAdminCredentialIsRenewed` | `genesis`, `tick`, `quorumChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anAdminCredentialIsRenewed)) | 2 |
| The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat | `theOperatorChangesAnInsidersPasskeys` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-theOperatorChangesAnInsidersPasskeys)) | 6 |
| The operator ends up with the only passkey of an insider's seat | `anInsiderIsLockedOut` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anInsiderIsLockedOut)) | 6 |
| The honest admins remove an insider whose passkeys the operator changed | `anInsiderIsRemovedByTheQuorum` | `genesis`, `operatorLogsKeyChange`, `quorumChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anInsiderIsRemovedByTheQuorum)) | 9 |
| Fewer admins than m remain | `fewerAdminsThanTheQuorumRemain` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-fewerAdminsThanTheQuorumRemain)) | 11 |
| An entry is logged while fewer admins than m remain | `anEntryIsLoggedBelowQuorum` | `genesis`, `removeOwnPasskey`, `rotate` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anEntryIsLoggedBelowQuorum)) | 87 |
| The locked-out seat lapses and the recovery shareholders seat an admin | `recoveryFollowsALockout` | `genesis`, `tick`, `operatorLogsKeyChange`, `tick`, `recover` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-recoveryFollowsALockout)) | 16 |
| The premise of `quorumCanBeRestored` | `theHonestLogFallsBelowTheQuorum` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-theHonestLogFallsBelowTheQuorum)) | 11 |
| The premise of `operatorRenewsNoSeat` | `anOperatorCredentialIsAcceptedAboveTheCompromise` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-renewal-quorum-logAllRenewalNeedsQuorum-anOperatorCredentialIsAcceptedAboveTheCompromise)) | 6 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 112 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>A2: none<br>m = 2<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 3 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 4 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 5 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 6 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | `operatorLogsKeyChange` |
| 7 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | `operatorLogsKeyChange` |
| 8 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 9 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 10 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 11 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 12 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 13 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 14 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 15 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 16 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 17 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 18 | A1: active with A1, A1+<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 19 | A1: active with A1, A1+<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 20 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 21 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 22 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1+ |  |
| 23 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1 |  |
| 24 | A1: active with A1, A1+<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 25 | A1: active with A1, A1+<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 26 | A1: active with A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 27 | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 28 | A1: active with A1, A1+<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 29 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 30 | A1: active with A1<br>A2: active with A2, A2+<br>m = 1<br>verifier: accepts |  |
| 31 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 32 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 33 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 34 | A1: removed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 35 | A1: no passkey<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 36 | A1: active with A1<br>A2: active with A2+<br>m = 2<br>verifier: accepts |  |
| 37 | A1: active with A1'<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 38 | A1: active with A1<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts |  |
| 39 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 40 | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 41 | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 42 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 43 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 44 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 45 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 46 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with X |  |
| 47 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with A1, X |  |
| 48 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 49 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 50 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 51 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none |  |
| 52 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 53 | A1: no passkey<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 54 | A1: active with A1<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 55 | A1: active with A1'<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 56 | A1: active with A1<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 57 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 58 | A1: active with A1<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 59 | A1: lapsed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 60 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 61 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: rejects |  |
| 62 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 63 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 64 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 65 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 66 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 67 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 68 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 69 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 70 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 71 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 72 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 73 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 74 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 75 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 76 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 77 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 78 | A1: removed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 79 | A1: removed<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 80 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 81 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 82 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 83 | A1: no passkey<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 84 | A1: active with A1'<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 85 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 86 | A1: no passkey<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 87 | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 88 | A1: no passkey<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 89 | A1: active with A1'<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 90 | A1: lapsed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 91 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 92 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1', X |  |
| 93 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 94 | A1: active with A1'<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 95 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 96 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 97 | A1: removed<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 98 | A1: lapsed<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 99 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 100 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 101 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 102 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 103 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 104 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with X |  |
| 105 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with A1, X |  |
| 106 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 107 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 108 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: rejects |  |
| 109 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 110 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: rejects<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 111 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 112 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: rejects |  |

</details>
<!-- mves:end chart-keylog-renewal-quorum -->

## Recovery while fewer admins than m remain

<!-- mves:begin chart-keylog-recovery-below-quorum -->
**What to look at.** Follow the orange arrows, the operator's moves. A purple box is a state where a limit the design admits is reached. A dashed red arrow is a step only a control takes. **What it means.** In the design, 15 guarantees hold in every state, and the model reaches 2 limits the design admits. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

The rule: m recovery shareholders seat someone without an active passkey while fewer than m admins have one, not only once none has. An entry that carries a recovery share counts recovery shares alone. Everything else is `logAll`, which is the control.

Scenarios drawn here: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55).

Insider: A1, whose passkeys sign what the operator shows them. Recovery shares the operator holds: R1.

Module `logAllRecoveryBelowQuorum` has 13613 reachable states and 21862 transitions, and every property is checked in each state. The chart draws them as 171 boxes and 413 arrows.

In every one of these states these 15 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)).
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).

These limits are closed here, and hold:

- While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)).

The design admits these limits, and the model reaches each:

- The admins lowered m to what the operator can sign with ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)): [shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-loweredQuorumKeepsLogHonest).
- The operator renewed a seat ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)): [shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-operatorRenewsNoSeat).

<iframe src="../state-charts/keylog-recovery-below-quorum.svg" title="Recovery while fewer admins than m remain" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-recovery-below-quorum.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logAllRecoveryBelowQuorum, box by box</summary>

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-loweredQuorumKeepsLogHonest"></a>

- A limit the design admits: The admins lowered m to what the operator can sign with ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `operatorLogsOwnSeat` → box 52 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-operatorRenewsNoSeat"></a>

- A limit the design admits: The operator renewed a seat ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 8 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aSecondAdminIsSeated"></a>

- Reached: Two trust anchor admins are seated in an accepted log (`aSecondAdminIsSeated`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 15 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 11 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-recoveryByShareholders"></a><a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aRecoveryLeavesTheLogBelowQuorum"></a>

- Reached: After every admin key is gone, `Quorum` recovery shareholders seat a new admin (`recoveryByShareholders`). Scenarios: [S06](passkey-evidence-model.md#s06), [S13](passkey-evidence-model.md#s13).
- Reached: A recovery leaves fewer admins than m (`aRecoveryLeavesTheLogBelowQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 17 | `recover` → box 18 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aThresholdIsChanged"></a>

- Reached: M-of-n admins change m (`aThresholdIsChanged`). Scenarios: [S05](passkey-evidence-model.md#s05).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aChangedThresholdApplies"></a>

- Reached: An entry after a change of m is checked against the new m (`aChangedThresholdApplies`). Scenarios: [S05](passkey-evidence-model.md#s05).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 5 | `seat` → box 5 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aSeatIsApprovedByQuorum"></a>

- Reached: M-of-n admins seat an admin (`aSeatIsApprovedByQuorum`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aSecondPasskeyIsAdded"></a>

- Reached: An admin adds a second passkey (`aSecondPasskeyIsAdded`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aLostPasskeyIsReplacedBySecond"></a>

- Reached: An admin replaces a lost first passkey through their second (`aLostPasskeyIsReplacedBySecond`). Scenarios: [S31](passkey-evidence-model.md#s31).

| box 1 START | `genesis` → box 2 | `addPasskey` → box 3 | `rotateBySecond` → box 31 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anAdminRemovesTheirOwnPasskey"></a><a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-fewerAdminsThanTheQuorumRemain"></a><a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theHonestLogFallsBelowTheQuorum"></a>

- Reached: An admin removes a passkey of their own (`anAdminRemovesTheirOwnPasskey`). Scenarios: [S31](passkey-evidence-model.md#s31).
- Reached: Fewer admins than m remain (`fewerAdminsThanTheQuorumRemain`). Scenarios: [S41](passkey-evidence-model.md#s41).
- Reached: The premise of `quorumCanBeRestored` (`theHonestLogFallsBelowTheQuorum`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 13 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anAdminCredentialIsRenewed"></a>

- Reached: An admin's credential is renewed (`anAdminCredentialIsRenewed`). Scenarios: [S32](passkey-evidence-model.md#s32).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `seat` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theOperatorChangesAnInsidersPasskeys"></a><a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anInsiderIsLockedOut"></a><a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anOperatorCredentialIsAcceptedAboveTheCompromise"></a>

- Reached: The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat (`theOperatorChangesAnInsidersPasskeys`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The operator ends up with the only passkey of an insider's seat (`anInsiderIsLockedOut`). Scenarios: [S36](passkey-evidence-model.md#s36).
- Reached: The premise of `operatorRenewsNoSeat` (`anOperatorCredentialIsAcceptedAboveTheCompromise`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 6 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anInsiderIsRemovedByTheQuorum"></a>

- Reached: The honest admins remove an insider whose passkeys the operator changed (`anInsiderIsRemovedByTheQuorum`). Scenarios: [S36](passkey-evidence-model.md#s36).

| box 1 START | `genesis` → box 2 | `operatorLogsKeyChange` → box 7 | `quorumChange` → box 11 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anEntryIsLoggedBelowQuorum"></a><a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theQuorumIsRestoredAfterARecovery"></a>

- Reached: An entry is logged while fewer admins than m remain (`anEntryIsLoggedBelowQuorum`). Scenarios: [S41](passkey-evidence-model.md#s41).
- Reached: M admins are active again after a recovery (`theQuorumIsRestoredAfterARecovery`). Scenarios: [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 13 | `recover` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theOperatorRenewsALockedOutSeat"></a>

- Reached: The operator renews a locked-out insider's seat with its own passkey alone (`theOperatorRenewsALockedOutSeat`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 6 | `operatorLogsKeyChange` → box 8 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |

<a id="keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-recoveryFollowsALockout"></a>

- Reached: The locked-out seat lapses and the recovery shareholders seat an admin (`recoveryFollowsALockout`). Scenarios: [S54](passkey-evidence-model.md#s54).

| box 1 START | `genesis` → box 2 | `tick` to time 1 → box 2 | `operatorLogsKeyChange` → box 6 | `tick` to time 2 → box 17 | `recover` → box 18 |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has](passkey-evidence-model.md#rule-keylog-RecoveryBelowQuorum) (design) | `logAll` | §4.5 chain check 2: the replay counts the admins with an active passkey at the entry's `iat` and at its log time, and opens recovery while they are fewer than m, for a `sub` that is none of them. An entry that carries a recovery share counts recovery shares alone. New: no recovery evidence object exists in 2.0.0 (see the spec changes). | While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none (`quorumCanBeRestored`, [shortest run](#keylog-recovery-below-quorum-logAll-quorumCanBeRestored)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logAll`**, without m recovery shareholders seat someone without an active passkey while fewer admins than m have one, not only once none has:

<a id="keylog-recovery-below-quorum-logAll-quorumCanBeRestored"></a>

- Breaks: While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). Scenarios: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → only this control |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| Two trust anchor admins are seated in an accepted log | `aSecondAdminIsSeated` | `genesis` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aSecondAdminIsSeated)) | 2 |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aPasskeyIsRotated)) | 15 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `quorumChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anAdminIsRemoved)) | 11 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aLogIsAcceptedAboveTheCompromise)) | 2 |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin | `recoveryByShareholders` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-recoveryByShareholders)) | 18 |
| M-of-n admins change m | `aThresholdIsChanged` | `genesis`, `changeThreshold` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aThresholdIsChanged)) | 5 |
| An entry after a change of m is checked against the new m | `aChangedThresholdApplies` | `genesis`, `changeThreshold`, `seat` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aChangedThresholdApplies)) | 5 |
| M-of-n admins seat an admin | `aSeatIsApprovedByQuorum` | `genesis`, `quorumChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aSeatIsApprovedByQuorum)) | 2 |
| An admin adds a second passkey | `aSecondPasskeyIsAdded` | `genesis`, `addPasskey` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aSecondPasskeyIsAdded)) | 3 |
| An admin replaces a lost first passkey through their second | `aLostPasskeyIsReplacedBySecond` | `genesis`, `addPasskey`, `rotateBySecond` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aLostPasskeyIsReplacedBySecond)) | 31 |
| An admin removes a passkey of their own | `anAdminRemovesTheirOwnPasskey` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anAdminRemovesTheirOwnPasskey)) | 13 |
| An admin's credential is renewed | `anAdminCredentialIsRenewed` | `genesis`, `tick`, `seat` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anAdminCredentialIsRenewed)) | 2 |
| The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat | `theOperatorChangesAnInsidersPasskeys` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theOperatorChangesAnInsidersPasskeys)) | 6 |
| The operator ends up with the only passkey of an insider's seat | `anInsiderIsLockedOut` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anInsiderIsLockedOut)) | 6 |
| The honest admins remove an insider whose passkeys the operator changed | `anInsiderIsRemovedByTheQuorum` | `genesis`, `operatorLogsKeyChange`, `quorumChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anInsiderIsRemovedByTheQuorum)) | 11 |
| Fewer admins than m remain | `fewerAdminsThanTheQuorumRemain` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-fewerAdminsThanTheQuorumRemain)) | 13 |
| An entry is logged while fewer admins than m remain | `anEntryIsLoggedBelowQuorum` | `genesis`, `removeOwnPasskey`, `recover` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anEntryIsLoggedBelowQuorum)) | 2 |
| The operator renews a locked-out insider's seat with its own passkey alone | `theOperatorRenewsALockedOutSeat` | `genesis`, `tick`, `operatorLogsKeyChange`, `operatorLogsKeyChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theOperatorRenewsALockedOutSeat)) | 8 |
| The locked-out seat lapses and the recovery shareholders seat an admin | `recoveryFollowsALockout` | `genesis`, `tick`, `operatorLogsKeyChange`, `tick`, `recover` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-recoveryFollowsALockout)) | 18 |
| A recovery leaves fewer admins than m | `aRecoveryLeavesTheLogBelowQuorum` | `genesis`, `tick`, `tick`, `recover` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-aRecoveryLeavesTheLogBelowQuorum)) | 18 |
| M admins are active again after a recovery | `theQuorumIsRestoredAfterARecovery` | `genesis`, `removeOwnPasskey`, `recover` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theQuorumIsRestoredAfterARecovery)) | 2 |
| The premise of `quorumCanBeRestored` | `theHonestLogFallsBelowTheQuorum` | `genesis`, `removeOwnPasskey` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-theHonestLogFallsBelowTheQuorum)) | 13 |
| The premise of `operatorRenewsNoSeat` | `anOperatorCredentialIsAcceptedAboveTheCompromise` | `genesis`, `operatorLogsKeyChange` ([shortest run](#keylog-recovery-below-quorum-logAllRecoveryBelowQuorum-anOperatorCredentialIsAcceptedAboveTheCompromise)) | 6 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 171 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>A2: none<br>m = 2<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 3 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 4 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 5 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 6 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X | `operatorLogsKeyChange` |
| 7 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X | `operatorLogsKeyChange` |
| 8 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 9 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 10 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 11 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 12 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 13 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 14 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 15 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 16 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 17 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 18 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 19 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 20 | A1: active with A1, A1+<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 21 | A1: active with A1, A1+<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 22 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 23 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 24 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 25 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 26 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1+ |  |
| 27 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1 |  |
| 28 | A1: active with A1, A1+<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 29 | A1: active with A1, A1+<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 30 | A1: active with A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 31 | A1: active with A1', A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 32 | A1: active with A1, A1+<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 33 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 34 | A1: active with A1<br>A2: active with A2, A2+<br>m = 1<br>verifier: accepts |  |
| 35 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 36 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 37 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 38 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 39 | A1: active with A1<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 40 | A1: removed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 41 | A1: no passkey<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 42 | A1: active with A1<br>A2: active with A2+<br>m = 2<br>verifier: accepts |  |
| 43 | A1: active with A1'<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 44 | A1: active with A1<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts |  |
| 45 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts |  |
| 46 | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 47 | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 48 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with X |  |
| 49 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with A1, X |  |
| 50 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 51 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 52 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 53 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 54 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A2 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 55 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none |  |
| 56 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 57 | A1: no passkey<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 58 | A1: active with A1<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 59 | A1: active with A1'<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 60 | A1: active with A1<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 61 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 62 | A1: active with A1<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 63 | A1: lapsed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 64 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 65 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: rejects |  |
| 66 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 67 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 68 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: rejects |  |
| 69 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 70 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 71 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 72 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 73 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 74 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 75 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 76 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 77 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 78 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 79 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 80 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the operator renewed a seat |  |
| 81 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 82 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 83 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 84 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 85 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 86 | A1: active with A1, A1+<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 87 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 88 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 89 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 90 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 91 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 92 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 93 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 94 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat | `operatorLogsKeyChange` |
| 95 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 96 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 97 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 98 | A1: removed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 99 | A1: removed<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 100 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 101 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 102 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 103 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 104 | A1: no passkey<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 105 | A1: active with A1'<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 106 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 107 | A1: no passkey<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 108 | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 109 | A1: no passkey<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 110 | A1: active with A1'<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 111 | A1: lapsed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 112 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 113 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1', X |  |
| 114 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 115 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 116 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 117 | A1: active with A1'<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 118 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 119 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 120 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 121 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 122 | A1: active with A1, A1+<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 123 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 124 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 125 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X |  |
| 126 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1+ |  |
| 127 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1 |  |
| 128 | A1: active with A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 129 | A1: active with A1', A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts |  |
| 130 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 131 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 132 | A1: lapsed<br>A2: active with A2, A2+<br>m = 1<br>verifier: accepts |  |
| 133 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 134 | A1: lapsed<br>A2: active with A2, A2+<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 135 | A1: lapsed<br>A2: active with A2+<br>m = 2<br>verifier: accepts |  |
| 136 | A1: lapsed<br>A2: active with A2', A2+<br>m = 2<br>verifier: accepts |  |
| 137 | A1: removed<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 138 | A1: lapsed<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 139 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with X |  |
| 140 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with A1, X |  |
| 141 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A2 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 142 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 143 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A2 with A2, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 144 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees X with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 145 | A1: active with A1'<br>A2: lapsed<br>m = 1<br>verifier: accepts |  |
| 146 | A1: lapsed<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 147 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 148 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with |  |
| 149 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 150 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 151 | A1: lapsed<br>A2: lapsed<br>m = 1<br>verifier: rejects |  |
| 152 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 153 | A1: lapsed<br>A2: active with A2<br>m = 2<br>verifier: rejects |  |
| 154 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 155 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: rejects |  |
| 156 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: rejects |  |
| 157 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 158 | A1: active with A1, A1+<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 159 | A1: active with A1<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 160 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1<br>KNOWN LIMIT: the operator renewed a seat |  |
| 161 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 162 | A1: removed<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 163 | A1: lapsed<br>A2: active with A2'<br>m = 2<br>verifier: accepts and sees A1 with A1, X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 164 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: the operator renewed a seat |  |
| 165 | A1: lapsed<br>A2: removed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 166 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X |  |
| 167 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X |  |
| 168 | A1: lapsed<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 169 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with none |  |
| 170 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with X<br>KNOWN LIMIT: the operator renewed a seat |  |
| 171 | A1: active with A1'<br>A2: lapsed<br>m = 2<br>verifier: accepts and sees A1 with A1', X<br>KNOWN LIMIT: the operator renewed a seat |  |

</details>
<!-- mves:end chart-keylog-recovery-below-quorum -->

## A change of m logged again

<!-- mves:begin chart-keylog-replay-threshold -->
**What to look at.** Follow the orange arrows, the operator's moves. A purple box is a state where a limit the design admits is reached. A dashed red arrow is a step only a control takes. **What it means.** In the design, 13 guarantees hold in every state, and the model reaches 1 limit the design admits. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

The admins lower m and raise it again. The operator logs the old lowering a second time.

Scenarios drawn here: [S40](passkey-evidence-model.md#s40).

No insider. Recovery shares the operator holds: none.

Module `logReplayThreshold` has 88274 reachable states and 168515 transitions, and every property is checked in each state. The chart draws them as 32 boxes and 80 arrows.

In every one of these states these 13 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).

These limits are closed here, and hold:

- Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)).

The design admits these limits, and the model reaches each:

- Fewer admins than m cannot seat anyone ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)): [shortest run](#keylog-replay-threshold-logReplayThreshold-quorumCanBeRestored).

No evidence: these hold, but the module never reaches the situation they are about:

- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)). The situation, `aThresholdIsChanged`, is never reached.
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). The situation, `anEntryIsLoggedBelowQuorum`, is never reached.
- No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). The situation, `anOperatorCredentialIsAcceptedAboveTheCompromise`, is never reached.

<iframe src="../state-charts/keylog-replay-threshold.svg" title="A change of m logged again" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-replay-threshold.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logReplayThreshold, box by box</summary>

<a id="keylog-replay-threshold-logReplayThreshold-quorumCanBeRestored"></a>

- A limit the design admits: Fewer admins than m cannot seat anyone ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). Scenarios: [S41](passkey-evidence-model.md#s41), [S55](passkey-evidence-model.md#s55).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 6 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-replay-threshold-logReplayThreshold-aSecondAdminIsSeated"></a>

- Reached: Two trust anchor admins are seated in an accepted log (`aSecondAdminIsSeated`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-replay-threshold-logReplayThreshold-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 8 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |

<a id="keylog-replay-threshold-logReplayThreshold-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 4 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |

<a id="keylog-replay-threshold-logReplayThreshold-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-replay-threshold-logReplayThreshold-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | unchanged |

<a id="keylog-replay-threshold-logReplayThreshold-theAdminsRaiseTheThresholdAgain"></a>

- Reached: The admins raise m again after lowering it (`theAdminsRaiseTheThresholdAgain`). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 3 | `changeThreshold` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All)](passkey-evidence-model.md#rule-keylog-LoggedOnce) (design) | `logReplayThresholdJtiOnly` | `jti` of a logged credential (§4.5 chain check 2, in 2.0.0) and `nonce` of a logged instruction (§3). New: the replay refuses an instruction whose `nonce` an earlier entry carries. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedLogIsHonest))<br>The honest entries of a log a verifier accepts are the first entries of the honest log, in its order (`acceptedLogDropsNothing`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedLogDropsNothing))<br>A log a verifier accepts holds every entry an honest party appended (`acceptedLogIsComplete`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedLogIsComplete))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedStateIsHonest))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-operatorRemovesNoAdmin))<br>An accepted log holds no change of m the operator made (`operatorChangesNoThreshold`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-operatorChangesNoThreshold))<br>No two entries of an accepted log carry the same signed content (`nothingIsLoggedTwice`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-nothingIsLoggedTwice))<br>No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-removedAdminApprovesNothingNew))<br>Every entry of an accepted log is honest whatever the admins did to m (`loweredQuorumKeepsLogHonest`, [shortest run](#keylog-replay-threshold-logReplayThresholdJtiOnly-loweredQuorumKeepsLogHonest)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logReplayThresholdJtiOnly`**, without Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All):

<a id="keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedLogIsHonest"></a><a id="keylog-replay-threshold-logReplayThresholdJtiOnly-operatorChangesNoThreshold"></a><a id="keylog-replay-threshold-logReplayThresholdJtiOnly-loweredQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S57](passkey-evidence-model.md#s57).
- Breaks: An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- Breaks: Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 3 | `tick` to time 1 → box 3 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: nothingIsLoggedTwice<br>BREAKS: operatorChangesNoThreshold |

<a id="keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedLogDropsNothing"></a><a id="keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedLogIsComplete"></a><a id="keylog-replay-threshold-logReplayThresholdJtiOnly-nothingIsLoggedTwice"></a>

- Breaks: The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)). Scenarios: [S20](passkey-evidence-model.md#s20).
- Breaks: A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)). Scenarios: [S20](passkey-evidence-model.md#s20).
- Breaks: No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 3 | `operatorRelogs` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>BREAKS: acceptedLogDropsNothing<br>BREAKS: acceptedLogIsComplete<br>BREAKS: nothingIsLoggedTwice |

<a id="keylog-replay-threshold-logReplayThresholdJtiOnly-acceptedStateIsHonest"></a>

- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 3 | `changeThreshold` → box 2 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts and sees m = 1<br>BREAKS: acceptedLogDropsNothing<br>BREAKS: acceptedLogIsComplete<br>BREAKS: acceptedStateIsHonest<br>BREAKS: nothingIsLoggedTwice |

<a id="keylog-replay-threshold-logReplayThresholdJtiOnly-operatorRemovesNoAdmin"></a>

- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 3 | `quorumChange` → box 10 | `tick` to time 1 → box 10 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: nothingIsLoggedTwice<br>BREAKS: operatorRemovesNoAdmin |

<a id="keylog-replay-threshold-logReplayThresholdJtiOnly-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| box 1 START | `genesis` → box 2 | `changeThreshold` → box 3 | `demote` → box 10 | `tick` to time 1 → box 10 | `verify` → box 10 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 2<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | unchanged | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: nothingIsLoggedTwice<br>BREAKS: operatorChangesNoThreshold<br>BREAKS: removedAdminApprovesNothingNew |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| Two trust anchor admins are seated in an accepted log | `aSecondAdminIsSeated` | `genesis` ([shortest run](#keylog-replay-threshold-logReplayThreshold-aSecondAdminIsSeated)) | 2 |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-replay-threshold-logReplayThreshold-aPasskeyIsRotated)) | 8 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `quorumChange` ([shortest run](#keylog-replay-threshold-logReplayThreshold-anAdminIsRemoved)) | 4 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-replay-threshold-logReplayThreshold-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-replay-threshold-logReplayThreshold-aLogIsAcceptedAboveTheCompromise)) | 2 |
| The admins raise m again after lowering it | `theAdminsRaiseTheThresholdAgain` | `genesis`, `changeThreshold`, `changeThreshold` ([shortest run](#keylog-replay-threshold-logReplayThreshold-theAdminsRaiseTheThresholdAgain)) | 2 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 32 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>A2: none<br>m = 2<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 3 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 4 | A1: removed<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 5 | A1: active with A1<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 6 | A1: no passkey<br>A2: active with A2<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 7 | A1: active with A1<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 8 | A1: active with A1'<br>A2: active with A2<br>m = 2<br>verifier: accepts |  |
| 9 | A1: active with A1<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 10 | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 11 | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 12 | A1: no passkey<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 13 | A1: active with A1<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 14 | A1: active with A1'<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 15 | A1: active with A1<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 16 | A1: removed<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 17 | A1: removed<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 18 | A1: no passkey<br>A2: removed<br>m = 2<br>verifier: accepts |  |
| 19 | A1: active with A1'<br>A2: removed<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 20 | A1: no passkey<br>A2: no passkey<br>m = 2<br>verifier: accepts |  |
| 21 | A1: no passkey<br>A2: active with A2'<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 22 | A1: active with A1'<br>A2: no passkey<br>m = 2<br>verifier: accepts<br>KNOWN LIMIT: fewer admins than m cannot seat anyone |  |
| 23 | A1: active with A1'<br>A2: active with A2'<br>m = 2<br>verifier: accepts |  |
| 24 | A1: removed<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 25 | A1: removed<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 26 | A1: removed<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 27 | A1: no passkey<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 28 | A1: active with A1'<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 29 | A1: no passkey<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 30 | A1: no passkey<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 31 | A1: active with A1'<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 32 | A1: active with A1'<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |

</details>
<!-- mves:end chart-keylog-replay-threshold -->

## A revocation logged again

<!-- mves:begin chart-keylog-replay-removal -->
**What to look at.** Follow the orange arrows, the operator's moves. A dashed red arrow is a step only a control takes. **What it means.** In the design, 13 guarantees hold in every state. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

An admin is revoked and seated again. The operator logs the old revocation a second time.

Scenarios drawn here: [S04](passkey-evidence-model.md#s04), [S40](passkey-evidence-model.md#s40).

No insider. Recovery shares the operator holds: none.

Module `logReplayRemoval` has 230975 reachable states and 397559 transitions, and every property is checked in each state. The chart draws them as 17 boxes and 65 arrows.

In every one of these states these 13 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).

These limits are closed here, and hold:

- Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)).

No evidence: these hold, but the module never reaches the situation they are about:

- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)). The situation, `aThresholdIsChanged`, is never reached.
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). The situation, `anEntryIsLoggedBelowQuorum`, is never reached.
- No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). The situation, `anOperatorCredentialIsAcceptedAboveTheCompromise`, is never reached.
- While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). The situation, `theHonestLogFallsBelowTheQuorum`, is never reached.

<iframe src="../state-charts/keylog-replay-removal.svg" title="A revocation logged again" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-replay-removal.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logReplayRemoval, box by box</summary>

<a id="keylog-replay-removal-logReplayRemoval-aSecondAdminIsSeated"></a>

- Reached: Two trust anchor admins are seated in an accepted log (`aSecondAdminIsSeated`). Scenarios: [S02](passkey-evidence-model.md#s02).

| box 1 START | `genesis` → box 2 |
| --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |

<a id="keylog-replay-removal-logReplayRemoval-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 7 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1'<br>A2: active with A2<br>m = 1<br>verifier: accepts |

<a id="keylog-replay-removal-logReplayRemoval-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `demote` → box 3 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts |

<a id="keylog-replay-removal-logReplayRemoval-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-replay-removal-logReplayRemoval-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged |

<a id="keylog-replay-removal-logReplayRemoval-aRemovedAdminIsSeatedAgain"></a>

- Reached: A revoked admin is seated again (`aRemovedAdminIsSeatedAgain`). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `revoke` → box 3 | `seat` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All)](passkey-evidence-model.md#rule-keylog-LoggedOnce) (design) | `logReplayRemovalJtiOnly` | `jti` of a logged credential (§4.5 chain check 2, in 2.0.0) and `nonce` of a logged instruction (§3). New: the replay refuses an instruction whose `nonce` an earlier entry carries. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-acceptedLogIsHonest))<br>The honest entries of a log a verifier accepts are the first entries of the honest log, in its order (`acceptedLogDropsNothing`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-acceptedLogDropsNothing))<br>A log a verifier accepts holds every entry an honest party appended (`acceptedLogIsComplete`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-acceptedLogIsComplete))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-acceptedStateIsHonest))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-operatorRemovesNoAdmin))<br>No two entries of an accepted log carry the same signed content (`nothingIsLoggedTwice`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-nothingIsLoggedTwice))<br>No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed (`removedAdminApprovesNothingNew`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-removedAdminApprovesNothingNew))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-unchangedQuorumKeepsLogHonest))<br>Every entry of an accepted log is honest whatever the admins did to m (`loweredQuorumKeepsLogHonest`, [shortest run](#keylog-replay-removal-logReplayRemovalJtiOnly-loweredQuorumKeepsLogHonest)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logReplayRemovalJtiOnly`**, without Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All):

<a id="keylog-replay-removal-logReplayRemovalJtiOnly-acceptedLogIsHonest"></a><a id="keylog-replay-removal-logReplayRemovalJtiOnly-operatorRemovesNoAdmin"></a><a id="keylog-replay-removal-logReplayRemovalJtiOnly-unchangedQuorumKeepsLogHonest"></a><a id="keylog-replay-removal-logReplayRemovalJtiOnly-loweredQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S57](passkey-evidence-model.md#s57).
- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S34](passkey-evidence-model.md#s34), [S57](passkey-evidence-model.md#s57).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).
- Breaks: Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)). Scenarios: [S39](passkey-evidence-model.md#s39).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 3 | `tick` to time 1 → box 3 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: nothingIsLoggedTwice<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-replay-removal-logReplayRemovalJtiOnly-acceptedLogDropsNothing"></a><a id="keylog-replay-removal-logReplayRemovalJtiOnly-acceptedLogIsComplete"></a><a id="keylog-replay-removal-logReplayRemovalJtiOnly-nothingIsLoggedTwice"></a>

- Breaks: The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)). Scenarios: [S20](passkey-evidence-model.md#s20).
- Breaks: A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)). Scenarios: [S20](passkey-evidence-model.md#s20).
- Breaks: No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 3 | `operatorRelogs` → only this control |
| --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>BREAKS: acceptedLogDropsNothing<br>BREAKS: acceptedLogIsComplete<br>BREAKS: nothingIsLoggedTwice |

<a id="keylog-replay-removal-logReplayRemovalJtiOnly-acceptedStateIsHonest"></a>

- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).

| box 1 START | `genesis` → box 2 | `revoke` → box 3 | `seat` → box 2 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts and sees A1 with none<br>BREAKS: acceptedLogDropsNothing<br>BREAKS: acceptedLogIsComplete<br>BREAKS: acceptedStateIsHonest<br>BREAKS: nothingIsLoggedTwice |

<a id="keylog-replay-removal-logReplayRemovalJtiOnly-removedAdminApprovesNothingNew"></a>

- Breaks: No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)). Scenarios: [S18](passkey-evidence-model.md#s18).

| box 1 START | `genesis` → box 2 | `quorumChange` → box 3 | `tick` to time 1 → box 3 | `verify` → box 3 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>A2: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts | unchanged | unchanged | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: nothingIsLoggedTwice<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: removedAdminApprovesNothingNew<br>BREAKS: unchangedQuorumKeepsLogHonest |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| Two trust anchor admins are seated in an accepted log | `aSecondAdminIsSeated` | `genesis` ([shortest run](#keylog-replay-removal-logReplayRemoval-aSecondAdminIsSeated)) | 2 |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-replay-removal-logReplayRemoval-aPasskeyIsRotated)) | 7 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `demote` ([shortest run](#keylog-replay-removal-logReplayRemoval-anAdminIsRemoved)) | 3 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-replay-removal-logReplayRemoval-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-replay-removal-logReplayRemoval-aLogIsAcceptedAboveTheCompromise)) | 2 |
| A revoked admin is seated again | `aRemovedAdminIsSeatedAgain` | `genesis`, `revoke`, `seat` ([shortest run](#keylog-replay-removal-logReplayRemoval-aRemovedAdminIsSeatedAgain)) | 2 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 17 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>A2: none<br>m = 1<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 3 | A1: removed<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 4 | A1: active with A1<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 5 | A1: no passkey<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 6 | A1: active with A1<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 7 | A1: active with A1'<br>A2: active with A2<br>m = 1<br>verifier: accepts |  |
| 8 | A1: active with A1<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 9 | A1: removed<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 10 | A1: removed<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 11 | A1: removed<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 12 | A1: no passkey<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 13 | A1: active with A1'<br>A2: removed<br>m = 1<br>verifier: accepts |  |
| 14 | A1: no passkey<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 15 | A1: no passkey<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |
| 16 | A1: active with A1'<br>A2: no passkey<br>m = 1<br>verifier: accepts |  |
| 17 | A1: active with A1'<br>A2: active with A2'<br>m = 1<br>verifier: accepts |  |

</details>
<!-- mves:end chart-keylog-replay-removal -->

## A passkey removal logged again

<!-- mves:begin chart-keylog-replay-passkey -->
**What to look at.** Follow the orange arrows, the operator's moves. A dashed red arrow is a step only a control takes. **What it means.** In the design, 13 guarantees hold in every state. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

An admin removes a passkey of their own and lists it again. The operator logs the old removal a second time.

Scenarios drawn here: [S40](passkey-evidence-model.md#s40).

No insider. Recovery shares the operator holds: none.

Module `logReplayPasskey` has 44222 reachable states and 72203 transitions, and every property is checked in each state. The chart draws them as 8 boxes and 19 arrows.

In every one of these states these 13 guarantees hold:

- Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)).
- The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)).
- A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)).
- What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- An accepted log holds no credential the operator made beyond an insider's own entries ([`operatorSeatsNoAdmin`](passkey-evidence-model.md#property-operatorSeatsNoAdmin)).
- An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)).
- An accepted log holds no change of m the operator made ([`operatorChangesNoThreshold`](passkey-evidence-model.md#property-operatorChangesNoThreshold)).
- No entry the operator made is accepted through a recovery share ([`recoverySharesBelowQuorumSeatNobody`](passkey-evidence-model.md#property-recoverySharesBelowQuorumSeatNobody)).
- No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed ([`replacedPasskeyApprovesNothing`](passkey-evidence-model.md#property-replacedPasskeyApprovesNothing)).
- No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)).
- A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with ([`pinnedVerifierRejectsFork`](passkey-evidence-model.md#property-pinnedVerifierRejectsFork)).
- No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed ([`removedAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedAdminApprovesNothingNew)).
- While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).

These limits are closed here, and hold:

- Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)).

No evidence: these hold, but the module never reaches the situation they are about:

- Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists ([`quorumCountsAdmins`](passkey-evidence-model.md#property-quorumCountsAdmins)). The situation, `aThresholdIsChanged`, is never reached.
- An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery ([`belowQuorumApprovesOnlyOwnChanges`](passkey-evidence-model.md#property-belowQuorumApprovesOnlyOwnChanges)). The situation, `anEntryIsLoggedBelowQuorum`, is never reached.
- No seat of an accepted log that ends later than its holder's seat before it was made by the operator ([`operatorRenewsNoSeat`](passkey-evidence-model.md#property-operatorRenewsNoSeat)). The situation, `anOperatorCredentialIsAcceptedAboveTheCompromise`, is never reached.
- While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none ([`quorumCanBeRestored`](passkey-evidence-model.md#property-quorumCanBeRestored)). The situation, `theHonestLogFallsBelowTheQuorum`, is never reached.

<iframe src="../state-charts/keylog-replay-passkey.svg" title="A passkey removal logged again" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/keylog-replay-passkey.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of logReplayPasskey, box by box</summary>

<a id="keylog-replay-passkey-logReplayPasskey-aPasskeyIsRotated"></a>

- Reached: An admin's rotated passkey is active in an accepted log (`aPasskeyIsRotated`). Scenarios: [S03](passkey-evidence-model.md#s03).

| box 1 START | `genesis` → box 2 | `rotate` → box 6 |
| --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | A1: active with A1'<br>m = 1<br>verifier: accepts |

<a id="keylog-replay-passkey-logReplayPasskey-anAdminIsRemoved"></a>

- Reached: An accepted log demotes or revokes an admin while another stays seated (`anAdminIsRemoved`). Scenarios: [S04](passkey-evidence-model.md#s04).

| box 1 START | `genesis` → box 2 | `demote` → box 4 | `recover` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | A1: removed<br>m = 1<br>verifier: accepts | A1: active with A1<br>m = 1<br>verifier: accepts |

<a id="keylog-replay-passkey-logReplayPasskey-theVerifierFollowsTheLog"></a>

- Reached: The verifier accepted a log of three entries or more (`theVerifierFollowsTheLog`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 | `seat` → box 2 | `verify` → box 2 |
| --- | --- | --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | unchanged | unchanged | unchanged |

<a id="keylog-replay-passkey-logReplayPasskey-aLogIsAcceptedAboveTheCompromise"></a>

- Reached: A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` (`aLogIsAcceptedAboveTheCompromise`). Scenarios: [S01](passkey-evidence-model.md#s01).

| box 1 START | `genesis` → box 2 | `seat` → box 2 |
| --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | unchanged |

<a id="keylog-replay-passkey-logReplayPasskey-aRemovedPasskeyIsListedAgain"></a>

- Reached: A removed passkey is listed again (`aRemovedPasskeyIsListedAgain`). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `removeOwnPasskey` → box 5 | `recover` → box 2 |
| --- | --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | A1: no passkey<br>m = 1<br>verifier: accepts | A1: active with A1<br>m = 1<br>verifier: accepts |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All)](passkey-evidence-model.md#rule-keylog-LoggedOnce) (design) | `logReplayPasskeyJtiOnly` | `jti` of a logged credential (§4.5 chain check 2, in 2.0.0) and `nonce` of a logged instruction (§3). New: the replay refuses an instruction whose `nonce` an earlier entry carries. | Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat (`acceptedLogIsHonest`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedLogIsHonest))<br>The honest entries of a log a verifier accepts are the first entries of the honest log, in its order (`acceptedLogDropsNothing`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedLogDropsNothing))<br>A log a verifier accepts holds every entry an honest party appended (`acceptedLogIsComplete`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedLogIsComplete))<br>What a verifier derives from an accepted log is what the honest parties decided (`acceptedStateIsHonest`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedStateIsHonest))<br>An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries (`operatorRemovesNoAdmin`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-operatorRemovesNoAdmin))<br>No two entries of an accepted log carry the same signed content (`nothingIsLoggedTwice`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-nothingIsLoggedTwice))<br>While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry (`unchangedQuorumKeepsLogHonest`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-unchangedQuorumKeepsLogHonest))<br>Every entry of an accepted log is honest whatever the admins did to m (`loweredQuorumKeepsLogHonest`, [shortest run](#keylog-replay-passkey-logReplayPasskeyJtiOnly-loweredQuorumKeepsLogHonest)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`logReplayPasskeyJtiOnly`**, without Nothing signed is logged twice: a credential by its `jti`, an instruction by its `nonce` (Credentials instead of All):

<a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedLogIsHonest"></a><a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-operatorRemovesNoAdmin"></a><a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-unchangedQuorumKeepsLogHonest"></a><a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-loweredQuorumKeepsLogHonest"></a>

- Breaks: Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat ([`acceptedLogIsHonest`](passkey-evidence-model.md#property-acceptedLogIsHonest)). Scenarios: [S57](passkey-evidence-model.md#s57).
- Breaks: An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries ([`operatorRemovesNoAdmin`](passkey-evidence-model.md#property-operatorRemovesNoAdmin)). Scenarios: [S16](passkey-evidence-model.md#s16), [S57](passkey-evidence-model.md#s57).
- Breaks: While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry ([`unchangedQuorumKeepsLogHonest`](passkey-evidence-model.md#property-unchangedQuorumKeepsLogHonest)).
- Breaks: Every entry of an accepted log is honest whatever the admins did to m ([`loweredQuorumKeepsLogHonest`](passkey-evidence-model.md#property-loweredQuorumKeepsLogHonest)).

| box 1 START | `genesis` → box 2 | `revoke` → box 4 | `recover` → box 2 | `tick` to time 1 → box 2 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | A1: removed<br>m = 1<br>verifier: accepts | A1: active with A1<br>m = 1<br>verifier: accepts | unchanged | A1: active with A1<br>m = 1<br>verifier: accepts and sees A1 with none<br>KNOWN LIMIT: the admins lowered m to what the operator can sign with<br>BREAKS: acceptedLogIsHonest<br>BREAKS: acceptedStateIsHonest<br>BREAKS: nothingIsLoggedTwice<br>BREAKS: operatorRemovesNoAdmin<br>BREAKS: unchangedQuorumKeepsLogHonest |

<a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedLogDropsNothing"></a><a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedLogIsComplete"></a><a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-acceptedStateIsHonest"></a><a id="keylog-replay-passkey-logReplayPasskeyJtiOnly-nothingIsLoggedTwice"></a>

- Breaks: The honest entries of a log a verifier accepts are the first entries of the honest log, in its order ([`acceptedLogDropsNothing`](passkey-evidence-model.md#property-acceptedLogDropsNothing)). Scenarios: [S20](passkey-evidence-model.md#s20).
- Breaks: A log a verifier accepts holds every entry an honest party appended ([`acceptedLogIsComplete`](passkey-evidence-model.md#property-acceptedLogIsComplete)). Scenarios: [S20](passkey-evidence-model.md#s20).
- Breaks: What a verifier derives from an accepted log is what the honest parties decided ([`acceptedStateIsHonest`](passkey-evidence-model.md#property-acceptedStateIsHonest)).
- Breaks: No two entries of an accepted log carry the same signed content ([`nothingIsLoggedTwice`](passkey-evidence-model.md#property-nothingIsLoggedTwice)). Scenarios: [S40](passkey-evidence-model.md#s40).

| box 1 START | `genesis` → box 2 | `revoke` → box 4 | `recover` → box 2 | `operatorRelogs` → only this control |
| --- | --- | --- | --- | --- |
| A1: none<br>m = 1<br>verifier: nothing served | A1: active with A1<br>m = 1<br>verifier: accepts | A1: removed<br>m = 1<br>verifier: accepts | A1: active with A1<br>m = 1<br>verifier: accepts | A1: active with A1<br>m = 1<br>verifier: accepts and sees A1 with none<br>BREAKS: acceptedLogDropsNothing<br>BREAKS: acceptedLogIsComplete<br>BREAKS: acceptedStateIsHonest<br>BREAKS: nothingIsLoggedTwice |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| An admin's rotated passkey is active in an accepted log | `aPasskeyIsRotated` | `genesis`, `rotate` ([shortest run](#keylog-replay-passkey-logReplayPasskey-aPasskeyIsRotated)) | 6 |
| An accepted log demotes or revokes an admin while another stays seated | `anAdminIsRemoved` | `genesis`, `demote`, `recover` ([shortest run](#keylog-replay-passkey-logReplayPasskey-anAdminIsRemoved)) | 2 |
| The verifier accepted a log of three entries or more | `theVerifierFollowsTheLog` | `genesis`, `seat`, `seat`, `verify` ([shortest run](#keylog-replay-passkey-logReplayPasskey-theVerifierFollowsTheLog)) | 2 |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise` | `aLogIsAcceptedAboveTheCompromise` | `genesis`, `seat` ([shortest run](#keylog-replay-passkey-logReplayPasskey-aLogIsAcceptedAboveTheCompromise)) | 2 |
| A removed passkey is listed again | `aRemovedPasskeyIsListedAgain` | `genesis`, `removeOwnPasskey`, `recover` ([shortest run](#keylog-replay-passkey-logReplayPasskey-aRemovedPasskeyIsListedAgain)) | 2 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 8 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | A1: none<br>m = 1<br>verifier: nothing served |  |
| 2 | A1: active with A1<br>m = 1<br>verifier: accepts |  |
| 3 | A1: active with A1, A1+<br>m = 1<br>verifier: accepts |  |
| 4 | A1: removed<br>m = 1<br>verifier: accepts |  |
| 5 | A1: no passkey<br>m = 1<br>verifier: accepts |  |
| 6 | A1: active with A1'<br>m = 1<br>verifier: accepts |  |
| 7 | A1: active with A1+<br>m = 1<br>verifier: accepts |  |
| 8 | A1: active with A1', A1+<br>m = 1<br>verifier: accepts |  |

</details>
<!-- mves:end chart-keylog-replay-passkey -->

## Removals in the credential chain

<!-- mves:begin chart-chain-removals -->
**What to look at.** There are no orange arrows: no move of the operator changes what a verifier accepts. A dashed red arrow is a step only a control takes. **What it means.** In the design, 12 guarantees hold in every state. In 7 of the 7 recorded controls the one difference breaks a guarantee that holds in the design.

A trust anchor admin onboards organisation O1 with admin B, B approves member C. Removals are signed instructions the witness logs: an admin revokes a member, a trust anchor admin removes an organisation admin, a holder revokes their own credential, the trust anchor admin is removed.

Scenarios drawn here: [S07](passkey-evidence-model.md#s07), [S08](passkey-evidence-model.md#s08), [S22](passkey-evidence-model.md#s22), [S23](passkey-evidence-model.md#s23), [S26](passkey-evidence-model.md#s26), [S27](passkey-evidence-model.md#s27), [S42](passkey-evidence-model.md#s42), [S43](passkey-evidence-model.md#s43), [S44](passkey-evidence-model.md#s44).

No insider: no passkey signs what the operator shows it.

Module `chainRemovals` has 43852 reachable states and 43870 transitions, and every property is checked in each state. The chart draws them as 18 boxes and 22 arrows.

In every one of these states these 12 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. Each box lists the moves made in it in its line `operator, no change:`.

- The operator signs credential `c`, approved by a passkey it could use, and the witness logs it (`colludes`).
- The operator signs a credential without any valid passkey assertion (`forges`).
- The operator forges an admin credential of O1 for its own passkey and a member credential approved by it (`forgesApprover`).
- The operator logs an instruction of its own making; nothing else changes (`logsInstruction`).
- The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list, and the witness logs it (`logsJunkSuccessor`).

<iframe src="../state-charts/chain-removals.svg" title="Removals in the credential chain" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-removals.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainRemovals, box by box</summary>

<a id="chain-removals-chainRemovals-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-removals-chainRemovals-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-removals-chainRemovals-aHolderRevokes"></a><a id="chain-removals-chainRemovals-aHolderRevokesTheirOwnCredential"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).
- Reached: A holder revokes their own credential (`aHolderRevokesTheirOwnCredential`). Scenarios: [S42](passkey-evidence-model.md#s42).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 10 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

<a id="chain-removals-chainRemovals-anAdminRevokesAMember"></a>

- Reached: An admin revokes a member of their organisation (`anAdminRevokesAMember`). Scenarios: [S42](passkey-evidence-model.md#s42).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 9 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 |

<a id="chain-removals-chainRemovals-aTrustAnchorAdminRemovesAnOrgAdmin"></a>

- Reached: A trust anchor admin removes an organisation admin by a signed instruction (`aTrustAnchorAdminRemovesAnOrgAdmin`). Scenarios: [S42](passkey-evidence-model.md#s42).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 |

<a id="chain-removals-chainRemovals-anInstructionIsRefused"></a>

- Reached: The witness logs an instruction the verifier does not accept (`anInstructionIsRefused`). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorLogsInstruction` → box 2 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Rule (b): a witnessed removal retires the removed credential](passkey-evidence-model.md#rule-chain-WitnessedRemovals) (design) | `chainRemovalsNoRuleB` | §4.3 step 7 (new): a removal is a `haven:RevokeCredential` instruction the witness logs. An approval, endorsement or instruction through the credential it names, logged after it, is invalid. The instruction names the credential by `credential` (its `jti`) and `entry`. | Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-removals-chainRemovalsNoRuleB-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-removals-chainRemovalsNoRuleB-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-removals-chainRemovalsNoRuleB-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-removals-chainRemovalsNoRuleB-approvalsSignedWithAuthority))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-removals-chainRemovalsNoRuleB-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-removals-chainRemovalsNoRuleB-operatorCredentialsNeedInsider)) |
| [Without: Rules (b) and (c) count only a removal instruction that verifies](passkey-evidence-model.md#rule-chain-RemovalMustVerify) (design) | `chainRemovalsJunkCounted` | §4.3 "For an instruction": the logged instruction is verified, authority and target included, at its own witnessed position. | Every credential the honest issuer signed through an approver credential that verifies, verifies itself (`issuerSignedCredentialsVerify`, [shortest run](#chain-removals-chainRemovalsJunkCounted-issuerSignedCredentialsVerify))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-removals-chainRemovalsJunkCounted-everyIssuerCheckedCredentialVerifies))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-removals-chainRemovalsJunkCounted-removalsCountExactlyWhenAuthorised)) |
| [Without: A witness logs every credential and every removal instruction in order, and cosigns the key log heads](passkey-evidence-model.md#rule-chain-Witness) (design) | `chainRemovalsNoWitness` | A witness statement with each credential and each instruction: its position in the witnessed log and its witnessed time. The verifier checks an approval at that time as well as at `iat`. Where the statement travels is an open design question. | Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` (`trustAnchorAuthorityNeedsActiveAdmin`, [shortest run](#chain-removals-chainRemovalsNoWitness-trustAnchorAuthorityNeedsActiveAdmin))<br>Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-removals-chainRemovalsNoWitness-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-removals-chainRemovalsNoWitness-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-removals-chainRemovalsNoWitness-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-removals-chainRemovalsNoWitness-approvalsSignedWithAuthority))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-removals-chainRemovalsNoWitness-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-removals-chainRemovalsNoWitness-operatorCredentialsNeedInsider))<br>No verified credential the issuer did not check rests on a trust anchor passkey (`trustAnchorInsiderApprovesNothingAlone`, [shortest run](#chain-removals-chainRemovalsNoWitness-trustAnchorInsiderApprovesNothingAlone)) |
| [Without: The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal (Timestamp instead of Witness)](passkey-evidence-model.md#rule-chain-WitnessOrder) (design) | `chainRemovalsByTimestamp` | New: the witness statement of a credential or instruction names the key log head the witness had cosigned when it logged it. The verifier looks the approving passkey up in the log up to that head. | Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-removals-chainRemovalsByTimestamp-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-removals-chainRemovalsByTimestamp-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-removals-chainRemovalsByTimestamp-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-removals-chainRemovalsByTimestamp-approvalsSignedWithAuthority))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-removals-chainRemovalsByTimestamp-everyIssuerCheckedCredentialVerifies))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-removals-chainRemovalsByTimestamp-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-removals-chainRemovalsByTimestamp-operatorCredentialsNeedInsider)) |
| [Without: The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal (TimestampInclusive instead of Witness)](passkey-evidence-model.md#rule-chain-WitnessOrder) (design) | `chainRemovalsByTimestampInclusive` | New: the witness statement of a credential or instruction names the key log head the witness had cosigned when it logged it. The verifier looks the approving passkey up in the log up to that head. | Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` (`trustAnchorAuthorityNeedsActiveAdmin`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-trustAnchorAuthorityNeedsActiveAdmin))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-approvalsSignedWhileActive))<br>Every credential the honest issuer signed through an approver credential that verifies, verifies itself (`issuerSignedCredentialsVerify`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-issuerSignedCredentialsVerify))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-approvalsSignedWithAuthority))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-everyIssuerCheckedCredentialVerifies))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-operatorCredentialsNeedInsider))<br>No verified credential the issuer did not check rests on a trust anchor passkey (`trustAnchorInsiderApprovesNothingAlone`, [shortest run](#chain-removals-chainRemovalsByTimestampInclusive-trustAnchorInsiderApprovesNothingAlone)) |
| [Without: Trust anchor authority comes from the key log alone, never from an approver credential](passkey-evidence-model.md#rule-chain-TaViaCredential) (design) | `chainRemovalsTaViaCredential` | §4.3 step 7: "trust anchor admin" means step 5.1 only. 2.0.0 also accepts an approver credential of the trust anchor with role `admin`, which a removal in the key log does not touch. | Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` (`trustAnchorAuthorityNeedsActiveAdmin`, [shortest run](#chain-removals-chainRemovalsTaViaCredential-trustAnchorAuthorityNeedsActiveAdmin))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-removals-chainRemovalsTaViaCredential-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-removals-chainRemovalsTaViaCredential-approvalsSignedWithAuthority))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-removals-chainRemovalsTaViaCredential-operatorCredentialsNeedInsider))<br>No verified credential the issuer did not check rests on a trust anchor passkey (`trustAnchorInsiderApprovesNothingAlone`, [shortest run](#chain-removals-chainRemovalsTaViaCredential-trustAnchorInsiderApprovesNothingAlone)) |
| [Without: The verifier verifies the chain of every embedded approver credential up to the key log](passkey-evidence-model.md#rule-chain-VerifyApproverChain) (2.0.0) | `chainRemovalsUnverifiedApprover` | §4.3 step 8: repeat from step 1 with the approver credential, until a passkey of the key log. | Every member credential that verifies carries a real passkey assertion by someone other than the operator (`noMemberWithoutOrgAdminPasskey`, [shortest run](#chain-removals-chainRemovalsUnverifiedApprover-noMemberWithoutOrgAdminPasskey))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-removals-chainRemovalsUnverifiedApprover-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-removals-chainRemovalsUnverifiedApprover-operatorCredentialsNeedInsider))<br>A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation (`organisationInsiderStaysInOrganisation`, [shortest run](#chain-removals-chainRemovalsUnverifiedApprover-organisationInsiderStaysInOrganisation)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainRemovalsNoRuleB`**, without Rule (b): a witnessed removal retires the removed credential:

<a id="chain-removals-chainRemovalsNoRuleB-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: X as member of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-removals-chainRemovalsNoRuleB-retiredPasskeyEndorsesNothing"></a><a id="chain-removals-chainRemovalsNoRuleB-approvalsSignedWhileActive"></a><a id="chain-removals-chainRemovalsNoRuleB-approvalsSignedWithAuthority"></a><a id="chain-removals-chainRemovalsNoRuleB-operatorCredentialsNeedInsider"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-removals-chainRemovalsNoRuleB-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>removal accepted: B, signed by B0<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainRemovalsJunkCounted`**, without Rules (b) and (c) count only a removal instruction that verifies:

<a id="chain-removals-chainRemovalsJunkCounted-issuerSignedCredentialsVerify"></a><a id="chain-removals-chainRemovalsJunkCounted-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)). Scenarios: [S29](passkey-evidence-model.md#s29).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorLogsInstruction` → box 2 | `approveMember` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>BREAKS: everyIssuerCheckedCredentialVerifies |

<a id="chain-removals-chainRemovalsJunkCounted-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorLogsInstruction` → box 4 | `revokeBy` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainRemovalsNoWitness`**, without A witness logs every credential and every removal instruction in order, and cosigns the key log heads:

<a id="chain-removals-chainRemovalsNoWitness-trustAnchorAuthorityNeedsActiveAdmin"></a><a id="chain-removals-chainRemovalsNoWitness-approvalsSignedWhileActive"></a><a id="chain-removals-chainRemovalsNoWitness-approvalsSignedWithAuthority"></a><a id="chain-removals-chainRemovalsNoWitness-operatorCredentialsNeedInsider"></a><a id="chain-removals-chainRemovalsNoWitness-trustAnchorInsiderApprovesNothingAlone"></a>

- Breaks: Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)). Scenarios: [S23](passkey-evidence-model.md#s23).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

| box 1 START | `removeTrustAnchorAdmin` → box 3 | `operatorColludes` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

<a id="chain-removals-chainRemovalsNoWitness-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: X as member of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-removals-chainRemovalsNoWitness-retiredPasskeyEndorsesNothing"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-removals-chainRemovalsNoWitness-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `removeTrustAnchorAdmin` → box 5 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainRemovalsByTimestamp`**, without The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal (Timestamp instead of Witness):

<a id="chain-removals-chainRemovalsByTimestamp-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `tick` to time 1 → box 2 | `revokeBy` → box 6 | `removeTrustAnchorAdmin` → only this control | `operatorColludes` → only this control |
| --- | --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>BREAKS: removalsCountExactlyWhenAuthorised | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>verifies unchecked: X as member of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: removalsCountExactlyWhenAuthorised |

<a id="chain-removals-chainRemovalsByTimestamp-retiredPasskeyEndorsesNothing"></a><a id="chain-removals-chainRemovalsByTimestamp-approvalsSignedWhileActive"></a><a id="chain-removals-chainRemovalsByTimestamp-approvalsSignedWithAuthority"></a><a id="chain-removals-chainRemovalsByTimestamp-operatorCredentialsNeedInsider"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).

| box 1 START | `onboard` → box 2 | `tick` to time 1 → box 2 | `revokeBy` → box 6 | `removeTrustAnchorAdmin` → only this control | `operatorColludes` → only this control |
| --- | --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>BREAKS: removalsCountExactlyWhenAuthorised | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: removalsCountExactlyWhenAuthorised |

<a id="chain-removals-chainRemovalsByTimestamp-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `removeTrustAnchorAdmin` → only this control |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none<br>BREAKS: everyIssuerCheckedCredentialVerifies |

<a id="chain-removals-chainRemovalsByTimestamp-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `removeTrustAnchorAdmin` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>BREAKS: everyIssuerCheckedCredentialVerifies<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainRemovalsByTimestampInclusive`**, without The witness's order, not the timestamps, decides whether a trust anchor admin signed before their removal (TimestampInclusive instead of Witness):

<a id="chain-removals-chainRemovalsByTimestampInclusive-trustAnchorAuthorityNeedsActiveAdmin"></a><a id="chain-removals-chainRemovalsByTimestampInclusive-approvalsSignedWhileActive"></a><a id="chain-removals-chainRemovalsByTimestampInclusive-approvalsSignedWithAuthority"></a><a id="chain-removals-chainRemovalsByTimestampInclusive-operatorCredentialsNeedInsider"></a><a id="chain-removals-chainRemovalsByTimestampInclusive-trustAnchorInsiderApprovesNothingAlone"></a>

- Breaks: Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)). Scenarios: [S23](passkey-evidence-model.md#s23).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

| box 1 START | `removeTrustAnchorAdmin` → box 3 | `operatorColludes` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

<a id="chain-removals-chainRemovalsByTimestampInclusive-issuerSignedCredentialsVerify"></a><a id="chain-removals-chainRemovalsByTimestampInclusive-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)). Scenarios: [S29](passkey-evidence-model.md#s29).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `removeTrustAnchorAdmin` → box 5 | `operatorLogsInstruction` → only this control | `approveMember` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0<br>BREAKS: removalsCountExactlyWhenAuthorised | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0<br>BREAKS: everyIssuerCheckedCredentialVerifies<br>BREAKS: removalsCountExactlyWhenAuthorised |

<a id="chain-removals-chainRemovalsByTimestampInclusive-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `removeTrustAnchorAdmin` → box 5 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainRemovalsTaViaCredential`**, without Trust anchor authority comes from the key log alone, never from an approver credential:

<a id="chain-removals-chainRemovalsTaViaCredential-trustAnchorAuthorityNeedsActiveAdmin"></a><a id="chain-removals-chainRemovalsTaViaCredential-approvalsSignedWhileActive"></a><a id="chain-removals-chainRemovalsTaViaCredential-approvalsSignedWithAuthority"></a><a id="chain-removals-chainRemovalsTaViaCredential-operatorCredentialsNeedInsider"></a><a id="chain-removals-chainRemovalsTaViaCredential-trustAnchorInsiderApprovesNothingAlone"></a>

- Breaks: Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)). Scenarios: [S23](passkey-evidence-model.md#s23), [S27](passkey-evidence-model.md#s27).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

| box 1 START | `removeTrustAnchorAdmin` → box 3 | `operatorColludes` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

**`chainRemovalsUnverifiedApprover`**, without The verifier verifies the chain of every embedded approver credential up to the key log:

<a id="chain-removals-chainRemovalsUnverifiedApprover-noMemberWithoutOrgAdminPasskey"></a><a id="chain-removals-chainRemovalsUnverifiedApprover-approvalsSignedWhileActive"></a><a id="chain-removals-chainRemovalsUnverifiedApprover-operatorCredentialsNeedInsider"></a><a id="chain-removals-chainRemovalsUnverifiedApprover-organisationInsiderStaysInOrganisation"></a>

- Breaks: Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).

| box 1 START | `operatorForgesApprover` → only this control |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as member of O1 with X0, approved by X0<br>BREAKS: noMemberWithoutOrgAdminPasskey<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: organisationInsiderStaysInOrganisation |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-removals-chainRemovals-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-removals-chainRemovals-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-removals-chainRemovals-aHolderRevokes)) | 10 |
| An admin revokes a member of their organisation | `anAdminRevokesAMember` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-removals-chainRemovals-anAdminRevokesAMember)) | 9 |
| A trust anchor admin removes an organisation admin by a signed instruction | `aTrustAnchorAdminRemovesAnOrgAdmin` | `onboard`, `revokeBy` ([shortest run](#chain-removals-chainRemovals-aTrustAnchorAdminRemovesAnOrgAdmin)) | 6 |
| A holder revokes their own credential | `aHolderRevokesTheirOwnCredential` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-removals-chainRemovals-aHolderRevokesTheirOwnCredential)) | 10 |
| The witness logs an instruction the verifier does not accept | `anInstructionIsRefused` | `onboard`, `operatorLogsInstruction` ([shortest run](#chain-removals-chainRemovals-anInstructionIsRefused)) | 2 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 18 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorForges`, `operatorForgesApprover` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 15 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 16 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 18 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |

</details>
<!-- mves:end chart-chain-removals -->

## Replacing a passkey

<!-- mves:begin chart-chain-rotation -->
**What to look at.** There are no orange arrows: no move of the operator changes what a verifier accepts. A dashed red arrow is a step only a control takes. **What it means.** In the design, 12 guarantees hold in every state. In 2 of the 2 recorded controls the one difference breaks a guarantee that holds in the design.

Admin B replaces a lost passkey through their second passkey, member C replaces theirs by endorsement. The operator holds every replaced passkey.

Scenarios drawn here: [S09](passkey-evidence-model.md#s09), [S25](passkey-evidence-model.md#s25), [S28](passkey-evidence-model.md#s28), [S29](passkey-evidence-model.md#s29), [S43](passkey-evidence-model.md#s43), [S52](passkey-evidence-model.md#s52).

No insider: no passkey signs what the operator shows it.

Module `chainRotation` has 36494 reachable states and 36840 transitions, and every property is checked in each state. The chart draws them as 36 boxes and 52 arrows.

In every one of these states these 12 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. Each box lists the moves made in it in its line `operator, no change:`.

- The operator signs credential `c`, approved by a passkey it could use, and the witness logs it (`colludes`).
- The operator signs a credential without any valid passkey assertion (`forges`).
- The operator forges an admin credential of O1 for its own passkey and a member credential approved by it (`forgesApprover`).
- The operator logs an instruction of its own making; nothing else changes (`logsInstruction`).
- The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list, and the witness logs it (`logsJunkSuccessor`).

<iframe src="../state-charts/chain-rotation.svg" title="Replacing a passkey" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-rotation.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainRotation, box by box</summary>

<a id="chain-rotation-chainRotation-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-rotation-chainRotation-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-rotation-chainRotation-aPasskeyIsRotated"></a><a id="chain-rotation-chainRotation-aMemberReplacesTheirPasskey"></a>

- Reached: A member's rotated passkey verifies and the predecessor's entry is revoked (`aPasskeyIsRotated`). Scenarios: [S09](passkey-evidence-model.md#s09).
- Reached: Member C's replaced passkey verifies (`aMemberReplacesTheirPasskey`). Scenarios: [S52](passkey-evidence-model.md#s52).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `rotate` → box 12 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active, passkey replaced |

<a id="chain-rotation-chainRotation-aHolderRevokes"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 11 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

<a id="chain-rotation-chainRotation-anAdminReplacesALostPasskey"></a>

- Reached: O1's admin replaces a lost passkey through their recovery passkey (`anAdminReplacesALostPasskey`). Scenarios: [S52](passkey-evidence-model.md#s52).

| box 1 START | `onboard` → box 2 | `rotateByRecovery` → box 7 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Rule (a): a witnessed successor retires its predecessor](passkey-evidence-model.md#rule-chain-SuccessorRetires) (design) | `chainRotationNoRuleA` | §4.3 step 7 (new): an approval or endorsement through approver credential AC is invalid when the witness logged it after a successor of AC. The witnessed position of both decides. | Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-rotation-chainRotationNoRuleA-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-rotation-chainRotationNoRuleA-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-rotation-chainRotationNoRuleA-approvalsSignedWhileActive))<br>Every credential the honest issuer signed through an approver credential that verifies, verifies itself (`issuerSignedCredentialsVerify`, [shortest run](#chain-rotation-chainRotationNoRuleA-issuerSignedCredentialsVerify))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-rotation-chainRotationNoRuleA-approvalsSignedWithAuthority))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-rotation-chainRotationNoRuleA-everyIssuerCheckedCredentialVerifies))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-rotation-chainRotationNoRuleA-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-rotation-chainRotationNoRuleA-operatorCredentialsNeedInsider)) |
| [Without: Rule (a) counts only a successor whose own chain verifies](passkey-evidence-model.md#rule-chain-SuccessorMustVerify) (design) | `chainRotationJunkSuccessor` | §4.3 step 7 (new): the successor is verified as a credential, endorsement included, before it retires anything. | Every credential the honest issuer signed through an approver credential that verifies, verifies itself (`issuerSignedCredentialsVerify`, [shortest run](#chain-rotation-chainRotationJunkSuccessor-issuerSignedCredentialsVerify))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-rotation-chainRotationJunkSuccessor-everyIssuerCheckedCredentialVerifies))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-rotation-chainRotationJunkSuccessor-removalsCountExactlyWhenAuthorised)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainRotationNoRuleA`**, without Rule (a): a witnessed successor retires its predecessor:

<a id="chain-rotation-chainRotationNoRuleA-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `rotateByRecovery` → box 7 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>verifies unchecked: X as member of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-rotation-chainRotationNoRuleA-retiredPasskeyEndorsesNothing"></a><a id="chain-rotation-chainRotationNoRuleA-approvalsSignedWhileActive"></a><a id="chain-rotation-chainRotationNoRuleA-approvalsSignedWithAuthority"></a><a id="chain-rotation-chainRotationNoRuleA-operatorCredentialsNeedInsider"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).

| box 1 START | `onboard` → box 2 | `rotateByRecovery` → box 7 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-rotation-chainRotationNoRuleA-issuerSignedCredentialsVerify"></a><a id="chain-rotation-chainRotationNoRuleA-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `rotateByRecovery` → box 7 | `operatorLogsInstruction` → only this control | `approveMember` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>removal accepted: B, signed by B0<br>BREAKS: removalsCountExactlyWhenAuthorised | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: active<br>removal accepted: B, signed by B0<br>BREAKS: everyIssuerCheckedCredentialVerifies<br>BREAKS: removalsCountExactlyWhenAuthorised |

<a id="chain-rotation-chainRotationNoRuleA-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `rotateByRecovery` → box 7 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>removal accepted: B, signed by B0<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainRotationJunkSuccessor`**, without Rule (a) counts only a successor whose own chain verifies:

<a id="chain-rotation-chainRotationJunkSuccessor-issuerSignedCredentialsVerify"></a><a id="chain-rotation-chainRotationJunkSuccessor-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)). Scenarios: [S29](passkey-evidence-model.md#s29).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorLogsJunkSuccessor` → box 2 | `approveMember` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>BREAKS: everyIssuerCheckedCredentialVerifies |

<a id="chain-rotation-chainRotationJunkSuccessor-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorLogsJunkSuccessor` → box 4 | `revokeBy` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>BREAKS: removalsCountExactlyWhenAuthorised |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-rotation-chainRotation-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-rotation-chainRotation-aMemberIsApproved)) | 4 |
| A member's rotated passkey verifies and the predecessor's entry is revoked | `aPasskeyIsRotated` | `onboard`, `approveMember`, `rotate` ([shortest run](#chain-rotation-chainRotation-aPasskeyIsRotated)) | 12 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-rotation-chainRotation-aHolderRevokes)) | 11 |
| Member C's replaced passkey verifies | `aMemberReplacesTheirPasskey` | `onboard`, `approveMember`, `rotate` ([shortest run](#chain-rotation-chainRotation-aMemberReplacesTheirPasskey)) | 12 |
| O1's admin replaces a lost passkey through their recovery passkey | `anAdminReplacesALostPasskey` | `onboard`, `rotateByRecovery` ([shortest run](#chain-rotation-chainRotation-anAdminReplacesALostPasskey)) | 7 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 36 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorForges`, `operatorForgesApprover` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active, passkey replaced | `operatorLogsInstruction` |
| 13 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: active | `operatorLogsInstruction` |
| 14 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active, passkey replaced | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 15 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 16 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed, passkey replaced<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 18 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 19 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active, passkey replaced | `operatorLogsInstruction` |
| 20 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: active | `operatorLogsInstruction` |
| 21 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 22 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active, passkey replaced<br>removal accepted: B, signed by A0 |  |
| 23 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: removed<br>removal accepted: C, signed by B0 |  |
| 24 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: removed<br>removal accepted: C, signed by C0 |  |
| 25 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed, passkey replaced<br>removal accepted: C, signed by B0 |  |
| 26 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed, passkey replaced<br>removal accepted: C, signed by C1 |  |
| 27 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed, passkey replaced<br>member C: active<br>removal accepted: B, signed by A0 |  |
| 28 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: removed<br>removal accepted: C, signed by B1 |  |
| 29 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed, passkey replaced<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 30 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: removed<br>removal accepted: C, signed by B0 |  |
| 31 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: removed<br>removal accepted: C, signed by C0 |  |
| 32 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed, passkey replaced<br>removal accepted: C, signed by B0 |  |
| 33 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed, passkey replaced<br>removal accepted: C, signed by C1 |  |
| 34 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active, passkey replaced<br>member C: removed<br>removal accepted: C, signed by B1 |  |
| 35 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active, passkey replaced<br>removal accepted: B, signed by A0 |  |
| 36 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed, passkey replaced<br>member C: active<br>removal accepted: B, signed by A0 |  |

</details>
<!-- mves:end chart-chain-rotation -->

## Expiry and renewal

<!-- mves:begin chart-chain-expiry -->
**What to look at.** There are no orange arrows: no move of the operator changes what a verifier accepts. A dashed red arrow is a step only a control takes. **What it means.** In the design, 12 guarantees hold in every state. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

Credentials are valid for one clock step. An approver renews a credential that reached its end, or nobody does and it lapses.

Scenarios drawn here: [S43](passkey-evidence-model.md#s43), [S45](passkey-evidence-model.md#s45).

No insider: no passkey signs what the operator shows it.

Module `chainExpiry` has 22589 reachable states and 22641 transitions, and every property is checked in each state. The chart draws them as 28 boxes and 50 arrows.

In every one of these states these 12 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. Each box lists the moves made in it in its line `operator, no change:`.

- The operator signs credential `c`, approved by a passkey it could use, and the witness logs it (`colludes`).
- The operator signs a credential without any valid passkey assertion (`forges`).
- The operator forges an admin credential of O1 for its own passkey and a member credential approved by it (`forgesApprover`).
- The operator logs an instruction of its own making; nothing else changes (`logsInstruction`).
- The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list, and the witness logs it (`logsJunkSuccessor`).

<iframe src="../state-charts/chain-expiry.svg" title="Expiry and renewal" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-expiry.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainExpiry, box by box</summary>

<a id="chain-expiry-chainExpiry-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-expiry-chainExpiry-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-expiry-chainExpiry-aHolderRevokes"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 11 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

<a id="chain-expiry-chainExpiry-anotherOrganisationIsRefused"></a>

- Reached: An admin of another organisation is refused (`anotherOrganisationIsRefused`).

| box 1 START | `onboard` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 7 | `operatorLogsInstruction` → box 7 |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed | unchanged |

<a id="chain-expiry-chainExpiry-anAdminCredentialIsRenewed"></a>

- Reached: O1's admin credential is renewed (`anAdminCredentialIsRenewed`). Scenarios: [S45](passkey-evidence-model.md#s45).

| box 1 START | `onboard` → box 2 | `tick` to time 1 → box 2 | `renewOrgAdmin` → box 2 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | unchanged |

<a id="chain-expiry-chainExpiry-anAdminCredentialLapses"></a>

- Reached: O1's admin credential lapses without a renewal (`anAdminCredentialLapses`). Scenarios: [S45](passkey-evidence-model.md#s45).

| box 1 START | `onboard` → box 2 | `tick` to time 1 → box 2 | `tick` to time 2 → box 7 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: A witness logs every credential and every removal instruction in order, and cosigns the key log heads](passkey-evidence-model.md#rule-chain-Witness) (design) | `chainExpiryNoWitness` | A witness statement with each credential and each instruction: its position in the witnessed log and its witnessed time. The verifier checks an approval at that time as well as at `iat`. Where the statement travels is an open design question. | Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` (`trustAnchorAuthorityNeedsActiveAdmin`, [shortest run](#chain-expiry-chainExpiryNoWitness-trustAnchorAuthorityNeedsActiveAdmin))<br>Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-expiry-chainExpiryNoWitness-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-expiry-chainExpiryNoWitness-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-expiry-chainExpiryNoWitness-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-expiry-chainExpiryNoWitness-approvalsSignedWithAuthority))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-expiry-chainExpiryNoWitness-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-expiry-chainExpiryNoWitness-operatorCredentialsNeedInsider))<br>No verified credential the issuer did not check rests on a trust anchor passkey (`trustAnchorInsiderApprovesNothingAlone`, [shortest run](#chain-expiry-chainExpiryNoWitness-trustAnchorInsiderApprovesNothingAlone)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainExpiryNoWitness`**, without A witness logs every credential and every removal instruction in order, and cosigns the key log heads:

<a id="chain-expiry-chainExpiryNoWitness-trustAnchorAuthorityNeedsActiveAdmin"></a><a id="chain-expiry-chainExpiryNoWitness-approvalsSignedWhileActive"></a><a id="chain-expiry-chainExpiryNoWitness-approvalsSignedWithAuthority"></a><a id="chain-expiry-chainExpiryNoWitness-operatorCredentialsNeedInsider"></a><a id="chain-expiry-chainExpiryNoWitness-trustAnchorInsiderApprovesNothingAlone"></a>

- Breaks: Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)). Scenarios: [S23](passkey-evidence-model.md#s23).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

| box 1 START | `removeTrustAnchorAdmin` → box 3 | `operatorColludes` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none | trust anchor admin A: removed<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

<a id="chain-expiry-chainExpiryNoWitness-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: X as member of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-expiry-chainExpiryNoWitness-retiredPasskeyEndorsesNothing"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-expiry-chainExpiryNoWitness-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `removeTrustAnchorAdmin` → box 5 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0<br>BREAKS: removalsCountExactlyWhenAuthorised |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-expiry-chainExpiry-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-expiry-chainExpiry-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-expiry-chainExpiry-aHolderRevokes)) | 11 |
| An admin of another organisation is refused | `anotherOrganisationIsRefused` | `onboard`, `tick`, `tick`, `operatorLogsInstruction` ([shortest run](#chain-expiry-chainExpiry-anotherOrganisationIsRefused)) | 7 |
| O1's admin credential is renewed | `anAdminCredentialIsRenewed` | `onboard`, `tick`, `renewOrgAdmin` ([shortest run](#chain-expiry-chainExpiry-anAdminCredentialIsRenewed)) | 2 |
| O1's admin credential lapses without a renewal | `anAdminCredentialLapses` | `onboard`, `tick`, `tick` ([shortest run](#chain-expiry-chainExpiry-anAdminCredentialLapses)) | 7 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 28 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: lapsed | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: lapsed | `operatorLogsInstruction` |
| 15 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: lapsed | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 16 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 18 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 19 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: lapsed | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 20 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 21 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: lapsed | `operatorLogsInstruction` |
| 22 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 23 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: lapsed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 24 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 25 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 26 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 27 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: lapsed<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 28 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: lapsed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |

</details>
<!-- mves:end chart-chain-expiry -->

## Two admins of one organisation

<!-- mves:begin chart-chain-two-admins -->
**What to look at.** There are no orange arrows: no move of the operator changes what a verifier accepts. A dashed red arrow is a step only a control takes. **What it means.** In the design, 12 guarantees hold in every state. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

B seats a second admin E. Either approves members, and either removes the other. Drawn with the clock cut to one tick (`MaxTime` 1): at their own bounds these modules do not finish within the run limit.

Scenarios drawn here: [S46](passkey-evidence-model.md#s46).

No insider: no passkey signs what the operator shows it.

Module `chainTwoAdminsOneTick` has 247773 reachable states and 247933 transitions, and every property is checked in each state. The chart draws them as 54 boxes and 90 arrows.

In every one of these states these 12 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. Each box lists the moves made in it in its line `operator, no change:`.

- The operator signs credential `c`, approved by a passkey it could use, and the witness logs it (`colludes`).
- The operator signs a credential without any valid passkey assertion (`forges`).
- The operator forges an admin credential of O1 for its own passkey and a member credential approved by it (`forgesApprover`).
- The operator logs an instruction of its own making; nothing else changes (`logsInstruction`).
- The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list, and the witness logs it (`logsJunkSuccessor`).

<iframe src="../state-charts/chain-two-admins.svg" title="Two admins of one organisation" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-two-admins.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainTwoAdminsOneTick, box by box</summary>

<a id="chain-two-admins-chainTwoAdminsOneTick-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-two-admins-chainTwoAdminsOneTick-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-two-admins-chainTwoAdminsOneTick-aHolderRevokes"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 11 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

<a id="chain-two-admins-chainTwoAdminsOneTick-aSecondAdminIsSeated"></a>

- Reached: O1's first admin seats a second (`aSecondAdminIsSeated`). Scenarios: [S46](passkey-evidence-model.md#s46).

| box 1 START | `onboard` → box 2 | `seatSecondAdmin` → box 7 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active |

<a id="chain-two-admins-chainTwoAdminsOneTick-aSecondAdminApprovesAMember"></a>

- Reached: The second admin approves a member (`aSecondAdminApprovesAMember`). Scenarios: [S46](passkey-evidence-model.md#s46).

| box 1 START | `onboard` → box 2 | `seatSecondAdmin` → box 7 | `approveMemberBySecondAdmin` → box 12 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: active |

<a id="chain-two-admins-chainTwoAdminsOneTick-anAdminRemovesAnotherAdmin"></a>

- Reached: One admin of O1 removes the other (`anAdminRemovesAnotherAdmin`). Scenarios: [S46](passkey-evidence-model.md#s46).

| box 1 START | `onboard` → box 2 | `seatSecondAdmin` → box 7 | `revokeBy` → box 16 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>removal accepted: E, signed by B0 |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Rule (b): a witnessed removal retires the removed credential](passkey-evidence-model.md#rule-chain-WitnessedRemovals) (design) | `chainTwoAdminsNoRuleBOneTick` | §4.3 step 7 (new): a removal is a `haven:RevokeCredential` instruction the witness logs. An approval, endorsement or instruction through the credential it names, logged after it, is invalid. The instruction names the credential by `credential` (its `jti`) and `entry`. | Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-two-admins-chainTwoAdminsNoRuleBOneTick-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-two-admins-chainTwoAdminsNoRuleBOneTick-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-two-admins-chainTwoAdminsNoRuleBOneTick-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-two-admins-chainTwoAdminsNoRuleBOneTick-approvalsSignedWithAuthority))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-two-admins-chainTwoAdminsNoRuleBOneTick-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-two-admins-chainTwoAdminsNoRuleBOneTick-operatorCredentialsNeedInsider)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainTwoAdminsNoRuleBOneTick`**, without Rule (b): a witnessed removal retires the removed credential:

<a id="chain-two-admins-chainTwoAdminsNoRuleBOneTick-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: X as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-two-admins-chainTwoAdminsNoRuleBOneTick-retiredPasskeyEndorsesNothing"></a><a id="chain-two-admins-chainTwoAdminsNoRuleBOneTick-approvalsSignedWhileActive"></a><a id="chain-two-admins-chainTwoAdminsNoRuleBOneTick-approvalsSignedWithAuthority"></a><a id="chain-two-admins-chainTwoAdminsNoRuleBOneTick-operatorCredentialsNeedInsider"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-two-admins-chainTwoAdminsNoRuleBOneTick-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>removal accepted: B, signed by B0<br>BREAKS: removalsCountExactlyWhenAuthorised |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-two-admins-chainTwoAdminsOneTick-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-two-admins-chainTwoAdminsOneTick-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-two-admins-chainTwoAdminsOneTick-aHolderRevokes)) | 11 |
| O1's first admin seats a second | `aSecondAdminIsSeated` | `onboard`, `seatSecondAdmin` ([shortest run](#chain-two-admins-chainTwoAdminsOneTick-aSecondAdminIsSeated)) | 7 |
| The second admin approves a member | `aSecondAdminApprovesAMember` | `onboard`, `seatSecondAdmin`, `approveMemberBySecondAdmin` ([shortest run](#chain-two-admins-chainTwoAdminsOneTick-aSecondAdminApprovesAMember)) | 12 |
| One admin of O1 removes the other | `anAdminRemovesAnotherAdmin` | `onboard`, `seatSecondAdmin`, `revokeBy` ([shortest run](#chain-two-admins-chainTwoAdminsOneTick-anAdminRemovesAnotherAdmin)) | 16 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 54 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorForges`, `operatorForgesApprover` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: active | `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 15 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 16 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>removal accepted: B, signed by E0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 18 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 19 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 20 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 21 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 22 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 23 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 24 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 25 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 26 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 27 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>member C: active<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 28 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: active<br>removal accepted: B, signed by E0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 29 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 30 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>removal accepted: B, signed by E0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 31 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 32 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: removed<br>removal accepted: B, signed by A0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 33 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 34 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 35 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>member C: active<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 36 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: active<br>removal accepted: B, signed by E0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 37 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 38 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 39 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 40 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>member C: removed<br>removal accepted: C, signed by B0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 41 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by E0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 42 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 43 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>member C: removed<br>removal accepted: C, signed by C0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 44 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by E0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 45 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 46 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>admin E: removed<br>member C: active<br>removal accepted: B, signed by A0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 47 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: removed<br>removal accepted: B, signed by A0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 48 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>member C: removed<br>removal accepted: C, signed by B0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 49 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by E0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 50 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>admin E: removed<br>member C: removed<br>removal accepted: C, signed by C0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 51 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by E0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 52 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 53 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: active<br>member C: removed<br>removal accepted: B, signed by A0<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 54 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>admin E: removed<br>member C: active<br>removal accepted: B, signed by A0<br>removal accepted: E, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |

</details>
<!-- mves:end chart-chain-two-admins -->

## Offboarding an organisation

<!-- mves:begin chart-chain-offboarding -->
**What to look at.** There are no orange arrows: no move of the operator changes what a verifier accepts. A dashed red arrow is a step only a control takes. **What it means.** In the design, 13 guarantees hold in every state. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

A trust anchor admin revokes O1's organisation credential. O1's admins and members keep their own credentials, but by rule (c) the passkeys of O1's admins stop speaking for O1 at once: a box shows such an admin as "retired, O1 offboarded".

Scenarios drawn here: [S43](passkey-evidence-model.md#s43), [S47](passkey-evidence-model.md#s47), [S48](passkey-evidence-model.md#s48).

No insider: no passkey signs what the operator shows it.

Module `chainOffboarding` has 24253 reachable states and 24271 transitions, and every property is checked in each state. The chart draws them as 18 boxes and 20 arrows.

In every one of these states these 13 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).
- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. Each box lists the moves made in it in its line `operator, no change:`.

- The operator signs credential `c`, approved by a passkey it could use, and the witness logs it (`colludes`).
- The operator signs a credential without any valid passkey assertion (`forges`).
- The operator forges an admin credential of O1 for its own passkey and a member credential approved by it (`forgesApprover`).
- The operator logs an instruction of its own making; nothing else changes (`logsInstruction`).
- The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list, and the witness logs it (`logsJunkSuccessor`).

<iframe src="../state-charts/chain-offboarding.svg" title="Offboarding an organisation" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-offboarding.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainOffboarding, box by box</summary>

<a id="chain-offboarding-chainOffboarding-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-offboarding-chainOffboarding-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-offboarding-chainOffboarding-aHolderRevokes"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 12 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

<a id="chain-offboarding-chainOffboarding-anOrganisationIsOffboarded"></a>

- Reached: A trust anchor admin offboards O1 (`anOrganisationIsOffboarded`). Scenarios: [S47](passkey-evidence-model.md#s47).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0 |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: Rule (c): a witnessed removal of an organisation credential retires every approver credential of that organisation](passkey-evidence-model.md#rule-chain-OrgRemovalRetires) (design) | `chainOffboardingNoRuleC` | New: the logged removal records the kind and the subject of its target. A verifier of a member chain never sees the organisation credential, so the instruction alone has to say that it removes organisation O. | Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-offboarding-chainOffboardingNoRuleC-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-offboarding-chainOffboardingNoRuleC-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-offboarding-chainOffboardingNoRuleC-approvalsSignedWhileActive))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-offboarding-chainOffboardingNoRuleC-approvalsSignedWithAuthority))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-offboarding-chainOffboardingNoRuleC-operatorCredentialsNeedInsider))<br>Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 (`offboardedOrganisationApprovesNothingNew`, [shortest run](#chain-offboarding-chainOffboardingNoRuleC-offboardedOrganisationApprovesNothingNew)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainOffboardingNoRuleC`**, without Rule (c): a witnessed removal of an organisation credential retires every approver credential of that organisation:

<a id="chain-offboarding-chainOffboardingNoRuleC-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0 | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0<br>verifies unchecked: X as member of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: offboardedOrganisationApprovesNothingNew<br>BREAKS: operatorCredentialsNeedInsider |

<a id="chain-offboarding-chainOffboardingNoRuleC-retiredPasskeyEndorsesNothing"></a><a id="chain-offboarding-chainOffboardingNoRuleC-approvalsSignedWhileActive"></a><a id="chain-offboarding-chainOffboardingNoRuleC-approvalsSignedWithAuthority"></a><a id="chain-offboarding-chainOffboardingNoRuleC-operatorCredentialsNeedInsider"></a><a id="chain-offboarding-chainOffboardingNoRuleC-offboardedOrganisationApprovesNothingNew"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).
- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17).
- Breaks: Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). Scenarios: [S48](passkey-evidence-model.md#s48).

| box 1 START | `onboard` → box 2 | `revokeBy` → box 6 | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0 | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0<br>verifies unchecked: B as admin of O1 with X0, approved by B0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: offboardedOrganisationApprovesNothingNew<br>BREAKS: operatorCredentialsNeedInsider |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-offboarding-chainOffboarding-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-offboarding-chainOffboarding-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-offboarding-chainOffboarding-aHolderRevokes)) | 12 |
| A trust anchor admin offboards O1 | `anOrganisationIsOffboarded` | `onboard`, `revokeBy` ([shortest run](#chain-offboarding-chainOffboarding-anOrganisationIsOffboarded)) | 6 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 18 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorForges`, `operatorForgesApprover` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>member C: active<br>removal accepted: O1, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: removed<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>removal accepted: O1, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 15 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 16 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: removed<br>organisation O1: offboarded<br>admin B: retired, O1 offboarded<br>member C: active<br>removal accepted: O1, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 18 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |

</details>
<!-- mves:end chart-chain-offboarding -->

## One passkey that signs what the operator shows it

<!-- mves:begin chart-chain-insiders -->
**What to look at.** There are no orange arrows: no move of the operator changes what a verifier accepts. A dashed red arrow is a step only a control takes. **What it means.** In the design, 12 guarantees hold in every state. In 3 of the 4 recorded controls the one difference breaks a guarantee that holds in the design.

The design without an insider, and with one: an admin of O1, an admin of another organisation, a member of O1, a trust anchor admin. An insider is misled by the approval screen or a batch, robbed, or disloyal. Drawn with the clock cut to one tick (`MaxTime` 1): at their own bounds these modules do not finish within the run limit.

Scenarios drawn here: [S17](passkey-evidence-model.md#s17), [S49](passkey-evidence-model.md#s49), [S53](passkey-evidence-model.md#s53).

No insider: no passkey signs what the operator shows it.

Module `chainInsiderNoneOneTick` has 180662 reachable states and 180903 transitions, and every property is checked in each state. The chart draws them as 14 boxes and 16 arrows.

In every one of these states these 12 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

No move of the operator leaves its box, so none changes what a verifier accepts, and every arrow below is an honest step. Each box lists the moves made in it in its line `operator, no change:`.

- The operator signs credential `c`, approved by a passkey it could use, and the witness logs it (`colludes`).
- The operator signs a credential without any valid passkey assertion (`forges`).
- The operator forges an admin credential of O1 for its own passkey and a member credential approved by it (`forgesApprover`).
- The operator logs an instruction of its own making; nothing else changes (`logsInstruction`).
- The operator signs a successor of O1's admin credential endorsed by a passkey the credential does not list, and the witness logs it (`logsJunkSuccessor`).

<iframe src="../state-charts/chain-insiders.svg" title="One passkey that signs what the operator shows it" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-insiders.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainInsiderNoneOneTick, box by box</summary>

<a id="chain-insiders-chainInsiderNoneOneTick-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-insiders-chainInsiderNoneOneTick-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-insiders-chainInsiderNoneOneTick-aHolderRevokes"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 10 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| With: The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(B0) instead of Set() | `chainInsiderOrgAdminOneTick` |  | Every member credential that verifies carries a real passkey assertion by someone other than the operator (`noMemberWithoutOrgAdminPasskey`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-noMemberWithoutOrgAdminPasskey))<br>Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey (`removedOrgAdminApprovesNothingNew`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-removedOrgAdminApprovesNothingNew))<br>A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-approvalsSignedWhileActive))<br>Every credential the honest issuer signed through an approver credential that verifies, verifies itself (`issuerSignedCredentialsVerify`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-issuerSignedCredentialsVerify))<br>Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force (`approvalsSignedWithAuthority`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-approvalsSignedWithAuthority))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-everyIssuerCheckedCredentialVerifies))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-removalsCountExactlyWhenAuthorised))<br>Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it (`operatorCredentialsNeedInsider`, [shortest run](#chain-insiders-chainInsiderOrgAdminOneTick-operatorCredentialsNeedInsider)) |
| With: The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(D0) instead of Set() | `chainInsiderOtherOrganisationOneTick` |  | nothing |
| With: The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(C0) instead of Set() | `chainInsiderMemberOneTick` |  | A passkey retired by a rotation endorses nothing dated after the rotation (`retiredPasskeyEndorsesNothing`, [shortest run](#chain-insiders-chainInsiderMemberOneTick-retiredPasskeyEndorsesNothing))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-insiders-chainInsiderMemberOneTick-approvalsSignedWhileActive))<br>The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder (`removalsCountExactlyWhenAuthorised`, [shortest run](#chain-insiders-chainInsiderMemberOneTick-removalsCountExactlyWhenAuthorised)) |
| With: The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(A0) instead of Set() | `chainInsiderTrustAnchorOneTick` |  | Every member credential that verifies carries a real passkey assertion by someone other than the operator (`noMemberWithoutOrgAdminPasskey`, [shortest run](#chain-insiders-chainInsiderTrustAnchorOneTick-noMemberWithoutOrgAdminPasskey))<br>Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` (`trustAnchorAuthorityNeedsActiveAdmin`, [shortest run](#chain-insiders-chainInsiderTrustAnchorOneTick-trustAnchorAuthorityNeedsActiveAdmin))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-insiders-chainInsiderTrustAnchorOneTick-approvalsSignedWhileActive))<br>Every credential the honest issuer signed through an approver credential that verifies, verifies itself (`issuerSignedCredentialsVerify`, [shortest run](#chain-insiders-chainInsiderTrustAnchorOneTick-issuerSignedCredentialsVerify))<br>Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying (`everyIssuerCheckedCredentialVerifies`, [shortest run](#chain-insiders-chainInsiderTrustAnchorOneTick-everyIssuerCheckedCredentialVerifies))<br>No verified credential the issuer did not check rests on a trust anchor passkey (`trustAnchorInsiderApprovesNothingAlone`, [shortest run](#chain-insiders-chainInsiderTrustAnchorOneTick-trustAnchorInsiderApprovesNothingAlone)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainInsiderOrgAdminOneTick`**, with The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(B0) instead of Set():

<a id="chain-insiders-chainInsiderOrgAdminOneTick-noMemberWithoutOrgAdminPasskey"></a>

- Breaks: Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)). Scenarios: [S17](passkey-evidence-model.md#s17).

| box 1 START | `onboard` → box 2 | `operatorColludes` → only this control | `operatorColludes` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: X as admin of O1 with X0, approved by B0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: X as admin of O1 with X0, approved by B0<br>verifies unchecked: Y as member of O1 with X0, approved by X0, which spoke for nobody<br>BREAKS: noMemberWithoutOrgAdminPasskey |

<a id="chain-insiders-chainInsiderOrgAdminOneTick-removedOrgAdminApprovesNothingNew"></a>

- Breaks: Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)). Scenarios: [S26](passkey-evidence-model.md#s26).

| box 1 START | `onboard` → box 2 | `operatorColludes` → only this control | `revokeBy` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: X as admin of O1 with X0, approved by B0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: X as admin of O1 with X0, approved by B0 |

<a id="chain-insiders-chainInsiderOrgAdminOneTick-retiredPasskeyEndorsesNothing"></a><a id="chain-insiders-chainInsiderOrgAdminOneTick-approvalsSignedWhileActive"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).

| box 1 START | `onboard` → box 2 | `operatorColludes` → only this control | `revokeBy` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: B as admin of O1 with X0, approved by B0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0<br>verifies unchecked: B as admin of O1 with X0, approved by B0 |

<a id="chain-insiders-chainInsiderOrgAdminOneTick-issuerSignedCredentialsVerify"></a><a id="chain-insiders-chainInsiderOrgAdminOneTick-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)). Scenarios: [S29](passkey-evidence-model.md#s29).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorColludes` → only this control | `approveMember` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: B as admin of O1 with X0, approved by B0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: B as admin of O1 with X0, approved by B0<br>BREAKS: everyIssuerCheckedCredentialVerifies |

<a id="chain-insiders-chainInsiderOrgAdminOneTick-approvalsSignedWithAuthority"></a><a id="chain-insiders-chainInsiderOrgAdminOneTick-operatorCredentialsNeedInsider"></a>

- Breaks: Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)). Scenarios: [S43](passkey-evidence-model.md#s43).
- Breaks: Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)). Scenarios: [S17](passkey-evidence-model.md#s17), [S49](passkey-evidence-model.md#s49).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorColludes` → only this control | `revokeBy` → only this control | `operatorColludes` → only this control |
| --- | --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: B as admin of O1 with X0, approved by B0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>verifies unchecked: B as admin of O1 with X0, approved by B0<br>BREAKS: removalsCountExactlyWhenAuthorised | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>verifies unchecked: B as admin of O1 with X0, approved by B0<br>verifies unchecked: C as member of O1 with X0, approved by C0, which spoke for nobody<br>BREAKS: approvalsSignedWithAuthority<br>BREAKS: operatorCredentialsNeedInsider<br>BREAKS: removalsCountExactlyWhenAuthorised |

<a id="chain-insiders-chainInsiderOrgAdminOneTick-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorColludes` → only this control | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: B as admin of O1 with X0, approved by B0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>verifies unchecked: B as admin of O1 with X0, approved by B0<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainInsiderOtherOrganisationOneTick`**, with The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(D0) instead of Set(): nothing breaks.

**`chainInsiderMemberOneTick`**, with The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(C0) instead of Set():

<a id="chain-insiders-chainInsiderMemberOneTick-retiredPasskeyEndorsesNothing"></a><a id="chain-insiders-chainInsiderMemberOneTick-approvalsSignedWhileActive"></a>

- Breaks: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorColludes` → only this control | `revokeBy` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0<br>verifies unchecked: C as member of O1 with X0, approved by C0 |

<a id="chain-insiders-chainInsiderMemberOneTick-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44), [S50](passkey-evidence-model.md#s50).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorColludes` → only this control | `revokeBy` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>verifies unchecked: C as member of O1 with X0, approved by C0<br>BREAKS: removalsCountExactlyWhenAuthorised |

**`chainInsiderTrustAnchorOneTick`**, with The passkeys of current role holders that sign what the operator shows them: misled by the approval screen or a batch, robbed, or disloyal: Set(A0) instead of Set():

<a id="chain-insiders-chainInsiderTrustAnchorOneTick-noMemberWithoutOrgAdminPasskey"></a>

- Breaks: Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)). Scenarios: [S17](passkey-evidence-model.md#s17).

| box 1 START | `operatorColludes` → only this control | `operatorColludes` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>verifies unchecked: Y as member of O1 with X0, approved by X0, which spoke for nobody<br>BREAKS: noMemberWithoutOrgAdminPasskey<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

<a id="chain-insiders-chainInsiderTrustAnchorOneTick-trustAnchorAuthorityNeedsActiveAdmin"></a><a id="chain-insiders-chainInsiderTrustAnchorOneTick-approvalsSignedWhileActive"></a>

- Breaks: Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)). Scenarios: [S23](passkey-evidence-model.md#s23).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).

| box 1 START | `operatorColludes` → only this control | `removeTrustAnchorAdmin` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone | trust anchor admin A: removed<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

<a id="chain-insiders-chainInsiderTrustAnchorOneTick-issuerSignedCredentialsVerify"></a><a id="chain-insiders-chainInsiderTrustAnchorOneTick-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)). Scenarios: [S29](passkey-evidence-model.md#s29).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorLogsInstruction` → only this control | `approveMember` → only this control |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0<br>BREAKS: everyIssuerCheckedCredentialVerifies |

<a id="chain-insiders-chainInsiderTrustAnchorOneTick-trustAnchorInsiderApprovesNothingAlone"></a>

- Breaks: No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)). Scenarios: [S51](passkey-evidence-model.md#s51).

| box 1 START | `operatorColludes` → only this control |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-insiders-chainInsiderNoneOneTick-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-insiders-chainInsiderNoneOneTick-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-insiders-chainInsiderNoneOneTick-aHolderRevokes)) | 10 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 14 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |

</details>
<!-- mves:end chart-chain-insiders -->

## An insider among the trust anchor admins, with two approvals needed

<!-- mves:begin chart-chain-insider-trust-anchor -->
**What to look at.** Follow the orange arrows, the operator's moves. A red box is a state where a guarantee breaks. A dashed red arrow is a step only a control takes. **What it means.** In the design, 10 guarantees hold in every state, 2 break. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

The rule: two trust anchor admins approve an organisation credential and an organisation admin's seat. Drawn with the clock cut to one tick and one operator move (`MaxTime` 1, `MaxOperatorMoves` 1): at their own bounds these modules do not finish within the run limit, and with one tick only the quorum module does not either.

Scenarios drawn here: [S51](passkey-evidence-model.md#s51).

Insider passkey: A0. It signs what the operator shows it.

Module `chainInsiderTrustAnchorQuorumOneTickOneMove` has 9621 reachable states and 9629 transitions, and every property is checked in each state. The chart draws them as 22 boxes and 25 arrows.

In every one of these states these 10 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).
- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)).

These guarantees break:

- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)): [shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-issuerSignedCredentialsVerify).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)): [shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-everyIssuerCheckedCredentialVerifies).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

<iframe src="../state-charts/chain-insider-trust-anchor.svg" title="An insider among the trust anchor admins, with two approvals needed" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-insider-trust-anchor.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainInsiderTrustAnchorQuorumOneTickOneMove, box by box</summary>

<a id="chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-issuerSignedCredentialsVerify"></a><a id="chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-everyIssuerCheckedCredentialVerifies"></a>

- Breaks: Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)). Scenarios: [S29](passkey-evidence-model.md#s29).
- Breaks: Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)). Scenarios: [S44](passkey-evidence-model.md#s44).

| box 1 START | `onboard` → box 2 | `operatorLogsInstruction` → box 5 | `approveMember` → box 14 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0<br>BREAKS: everyIssuerCheckedCredentialVerifies |

<a id="chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-aHolderRevokes"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 13 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: m trust anchor admins, two in the models, approve an organisation credential and an organisation admin's seat (1 instead of 2)](passkey-evidence-model.md#rule-chain-TaQuorum) (design) | `chainInsiderTrustAnchorOneTickOneMove` | §4.1: `evidence` of a credential that needs trust anchor authority holds m objects by different admins of the key log, the m of the key log (Q10); the models set two. 2.0.0 allows exactly one. | Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` (`trustAnchorAuthorityNeedsActiveAdmin`, [shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorOneTickOneMove-trustAnchorAuthorityNeedsActiveAdmin))<br>Every verified credential was approved by a passkey active when it really signed (`approvalsSignedWhileActive`, [shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorOneTickOneMove-approvalsSignedWhileActive))<br>No verified credential the issuer did not check rests on a trust anchor passkey (`trustAnchorInsiderApprovesNothingAlone`, [shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorOneTickOneMove-trustAnchorInsiderApprovesNothingAlone)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainInsiderTrustAnchorOneTickOneMove`**, without m trust anchor admins, two in the models, approve an organisation credential and an organisation admin's seat (1 instead of 2):

<a id="chain-insider-trust-anchor-chainInsiderTrustAnchorOneTickOneMove-trustAnchorAuthorityNeedsActiveAdmin"></a><a id="chain-insider-trust-anchor-chainInsiderTrustAnchorOneTickOneMove-approvalsSignedWhileActive"></a>

- Breaks: Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)). Scenarios: [S23](passkey-evidence-model.md#s23).
- Breaks: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).

| box 1 START | `operatorColludes` → only this control | `removeTrustAnchorAdmin` → only this control |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone | trust anchor admin A: removed<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

<a id="chain-insider-trust-anchor-chainInsiderTrustAnchorOneTickOneMove-trustAnchorInsiderApprovesNothingAlone"></a>

- Breaks: No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)). Scenarios: [S51](passkey-evidence-model.md#s51).

| box 1 START | `operatorColludes` → only this control |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: none<br>verifies unchecked: X as admin of O1 with X0, approved by A0<br>BREAKS: trustAnchorInsiderApprovesNothingAlone |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-insider-trust-anchor-chainInsiderTrustAnchorQuorumOneTickOneMove-aHolderRevokes)) | 13 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 22 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0 |  |
| 6 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0 |  |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: C, signed by A0 |  |
| 10 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0<br>BREAKS: everyIssuerCheckedCredentialVerifies |  |
| 15 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>removal accepted: B, signed by A0 |  |
| 16 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0 |  |
| 18 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: C, signed by A0 |  |
| 19 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 20 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 21 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 22 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: B, signed by A0<br>BREAKS: everyIssuerCheckedCredentialVerifies |  |

</details>
<!-- mves:end chart-chain-insider-trust-anchor -->

## A member who signs what the operator shows them

<!-- mves:begin chart-chain-insider-member -->
**What to look at.** Follow the orange arrows, the operator's moves. A red box is a state where a guarantee breaks. A purple box is a state where a limit the design admits is reached. A dashed red arrow is a step only a control takes. **What it means.** In the design, 11 guarantees hold in every state, 1 breaks, and the model reaches 2 limits the design admits. In 1 of the 1 recorded controls the one difference breaks a guarantee that holds in the design.

Member C's passkey signs a revocation instruction for a forged credential that names C as its holder. Drawn with the clock cut to one tick (`MaxTime` 1): at their own bounds these modules do not finish within the run limit.

Scenarios drawn here: [S50](passkey-evidence-model.md#s50).

Insider passkey: C0. It signs what the operator shows it.

Module `chainInsiderMemberOneTick` has 219069 reachable states and 219310 transitions, and every property is checked in each state. The chart draws them as 28 boxes and 40 arrows.

In every one of these states these 11 guarantees hold:

- Every member credential that verifies carries a real passkey assertion by someone other than the operator ([`noMemberWithoutOrgAdminPasskey`](passkey-evidence-model.md#property-noMemberWithoutOrgAdminPasskey)).
- Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone ([`noOrganisationWithoutTrustAnchorPasskey`](passkey-evidence-model.md#property-noOrganisationWithoutTrustAnchorPasskey)).
- Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat` ([`trustAnchorAuthorityNeedsActiveAdmin`](passkey-evidence-model.md#property-trustAnchorAuthorityNeedsActiveAdmin)).
- A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti` ([`endorsementChangesOnlyKeysAndStatus`](passkey-evidence-model.md#property-endorsementChangesOnlyKeysAndStatus)).
- An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)).
- Every credential the honest issuer signed through an approver credential that verifies, verifies itself ([`issuerSignedCredentialsVerify`](passkey-evidence-model.md#property-issuerSignedCredentialsVerify)).
- Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force ([`approvalsSignedWithAuthority`](passkey-evidence-model.md#property-approvalsSignedWithAuthority)).
- Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying ([`everyIssuerCheckedCredentialVerifies`](passkey-evidence-model.md#property-everyIssuerCheckedCredentialVerifies)).
- Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it ([`operatorCredentialsNeedInsider`](passkey-evidence-model.md#property-operatorCredentialsNeedInsider)).
- A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation ([`organisationInsiderStaysInOrganisation`](passkey-evidence-model.md#property-organisationInsiderStaysInOrganisation)).
- No verified credential the issuer did not check rests on a trust anchor passkey ([`trustAnchorInsiderApprovesNothingAlone`](passkey-evidence-model.md#property-trustAnchorInsiderApprovesNothingAlone)).

These limits are closed here, and hold:

- Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey ([`removedOrgAdminApprovesNothingNew`](passkey-evidence-model.md#property-removedOrgAdminApprovesNothingNew)).

The design admits these limits, and the model reaches each:

- A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)): [shortest run](#chain-insider-member-chainInsiderMemberOneTick-retiredPasskeyEndorsesNothing).
- Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)): [shortest run](#chain-insider-member-chainInsiderMemberOneTick-approvalsSignedWhileActive).

These guarantees break:

- The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)): [shortest run](#chain-insider-member-chainInsiderMemberOneTick-removalsCountExactlyWhenAuthorised).

No evidence: these hold, but the module never reaches the situation they are about:

- Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1 ([`offboardedOrganisationApprovesNothingNew`](passkey-evidence-model.md#property-offboardedOrganisationApprovesNothingNew)). The situation, `anOrganisationIsOffboarded`, is never reached.

<iframe src="../state-charts/chain-insider-member.svg" title="A member who signs what the operator shows them" loading="lazy" onload="const w = this.contentWindow, b = this.contentDocument.getElementById('box1').getBoundingClientRect(); w.scrollTo(b.left + w.scrollX - (w.innerWidth - b.width) / 2, b.top + w.scrollY - 16)" style="width: 100%; height: 80vh; border: 1px solid #ccc; background: #fff"></iframe>

[open full size](state-charts/chain-insider-member.svg){target=_blank}

<details class="runs" markdown>
<summary>The shortest runs of chainInsiderMemberOneTick, box by box</summary>

<a id="chain-insider-member-chainInsiderMemberOneTick-retiredPasskeyEndorsesNothing"></a><a id="chain-insider-member-chainInsiderMemberOneTick-approvalsSignedWhileActive"></a>

- A limit the design admits: A passkey retired by a rotation endorses nothing dated after the rotation ([`retiredPasskeyEndorsesNothing`](passkey-evidence-model.md#property-retiredPasskeyEndorsesNothing)). Scenarios: [S25](passkey-evidence-model.md#s25).
- A limit the design admits: Every verified credential was approved by a passkey active when it really signed ([`approvalsSignedWhileActive`](passkey-evidence-model.md#property-approvalsSignedWhileActive)). Scenarios: [S22](passkey-evidence-model.md#s22).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorColludes` → box 7 | `revokeBy` → box 18 |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0<br>verifies unchecked: C as member of O1 with X0, approved by C0 |

<a id="chain-insider-member-chainInsiderMemberOneTick-removalsCountExactlyWhenAuthorised"></a>

- Breaks: The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder ([`removalsCountExactlyWhenAuthorised`](passkey-evidence-model.md#property-removalsCountExactlyWhenAuthorised)). Scenarios: [S44](passkey-evidence-model.md#s44), [S50](passkey-evidence-model.md#s50).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorColludes` → box 7 | `revokeBy` → box 19 |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>verifies unchecked: C as member of O1 with X0, approved by C0<br>BREAKS: removalsCountExactlyWhenAuthorised |

<a id="chain-insider-member-chainInsiderMemberOneTick-anOrganisationIsOnboarded"></a>

- Reached: O1 is onboarded: its organisation credential and its first admin's credential verify (`anOrganisationIsOnboarded`). Scenarios: [S07](passkey-evidence-model.md#s07).

| box 1 START | `onboard` → box 2 |
| --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active |

<a id="chain-insider-member-chainInsiderMemberOneTick-aMemberIsApproved"></a>

- Reached: A member approved by their organisation's admin verifies (`aMemberIsApproved`). Scenarios: [S08](passkey-evidence-model.md#s08).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 |
| --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active |

<a id="chain-insider-member-chainInsiderMemberOneTick-aHolderRevokes"></a><a id="chain-insider-member-chainInsiderMemberOneTick-theInsiderRevokesTheirOwnCredential"></a>

- Reached: A holder revokes their own credential (`aHolderRevokes`).
- Reached: The insider's passkey revokes the insider's own credential (`theInsiderRevokesTheirOwnCredential`). Scenarios: [S50](passkey-evidence-model.md#s50).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `revokeBy` → box 13 |
| --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 |

<a id="chain-insider-member-chainInsiderMemberOneTick-aForgedCopyIsShown"></a><a id="chain-insider-member-chainInsiderMemberOneTick-removingAForgedCopyRetiresNobody"></a>

- Reached: The insider's passkey signs a removal that shows a forged copy (`aForgedCopyIsShown`). Scenarios: [S50](passkey-evidence-model.md#s50).
- Reached: The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force (`removingAForgedCopyRetiresNobody`). Scenarios: [S50](passkey-evidence-model.md#s50).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorForges` → box 4 | `operatorLogsInstruction` → box 4 |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | unchanged | unchanged |

</details>

| The one difference from the design | Control | What carries it in the credential model | What then breaks |
| --- | --- | --- | --- |
| [Without: A revocation instruction needs an authorised signer and a target credential whose own chain verifies (AuthorityOnly instead of Full)](passkey-evidence-model.md#rule-chain-InstructionRules) (2.0.0) | `chainInsiderMemberNoTargetCheckOneTick` | §4.3 "For an instruction", steps 4 and 6: the target is verified as a credential, and its `jti` and status entry must be the ones the instruction names. | An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer (`instructionNeedsAuthority`, [shortest run](#chain-insider-member-chainInsiderMemberNoTargetCheckOneTick-instructionNeedsAuthority)) |

<details class="runs" markdown>
<summary>The shortest runs of each control, box by box</summary>

**`chainInsiderMemberNoTargetCheckOneTick`**, without A revocation instruction needs an authorised signer and a target credential whose own chain verifies (AuthorityOnly instead of Full):

<a id="chain-insider-member-chainInsiderMemberNoTargetCheckOneTick-instructionNeedsAuthority"></a>

- Breaks: An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer ([`instructionNeedsAuthority`](passkey-evidence-model.md#property-instructionNeedsAuthority)). Scenarios: [S50](passkey-evidence-model.md#s50).

| box 1 START | `onboard` → box 2 | `approveMember` → box 4 | `operatorForges` → box 4 | `operatorLogsInstruction` → only this control |
| --- | --- | --- | --- | --- |
| trust anchor admin A: active<br>organisation O1: none | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | unchanged | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: C, signed by C0<br>BREAKS: removalsCountExactlyWhenAuthorised |

</details>

<details class="runs" markdown>
<summary>What the design shows, and the shortest run to it</summary>

| What is reached | Observation | Shortest run | Ends in box |
| --- | --- | --- | --- |
| O1 is onboarded: its organisation credential and its first admin's credential verify | `anOrganisationIsOnboarded` | `onboard` ([shortest run](#chain-insider-member-chainInsiderMemberOneTick-anOrganisationIsOnboarded)) | 2 |
| A member approved by their organisation's admin verifies | `aMemberIsApproved` | `onboard`, `approveMember` ([shortest run](#chain-insider-member-chainInsiderMemberOneTick-aMemberIsApproved)) | 4 |
| A holder revokes their own credential | `aHolderRevokes` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-insider-member-chainInsiderMemberOneTick-aHolderRevokes)) | 13 |
| The insider's passkey revokes the insider's own credential | `theInsiderRevokesTheirOwnCredential` | `onboard`, `approveMember`, `revokeBy` ([shortest run](#chain-insider-member-chainInsiderMemberOneTick-theInsiderRevokesTheirOwnCredential)) | 13 |
| The insider's passkey signs a removal that shows a forged copy | `aForgedCopyIsShown` | `onboard`, `approveMember`, `operatorForges`, `operatorLogsInstruction` ([shortest run](#chain-insider-member-chainInsiderMemberOneTick-aForgedCopyIsShown)) | 4 |
| The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force | `removingAForgedCopyRetiresNobody` | `onboard`, `approveMember`, `operatorForges`, `operatorLogsInstruction` ([shortest run](#chain-insider-member-chainInsiderMemberOneTick-removingAForgedCopyRetiresNobody)) | 4 |

Several runs end in the same box: a box hides the clock and the length of the log.

</details>

<details class="runs" markdown>
<summary>The 28 boxes as text</summary>

| Box | What it shows | Operator moves that change nothing here |
| --- | --- | --- |
| 1 | trust anchor admin A: active<br>organisation O1: none | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction` |
| 2 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active | `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 3 | trust anchor admin A: removed<br>organisation O1: none | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction` |
| 4 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 5 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 6 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 7 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 8 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 9 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>BREAKS: removalsCountExactlyWhenAuthorised | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 10 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 11 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 12 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 13 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 14 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 15 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0<br>BREAKS: removalsCountExactlyWhenAuthorised |  |
| 16 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0 | `operatorColludes`, `operatorForges`, `operatorLogsInstruction`, `operatorLogsJunkSuccessor` |
| 17 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0<br>verifies unchecked: C as member of O1 with X0, approved by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 18 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0<br>verifies unchecked: C as member of O1 with X0, approved by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 19 | trust anchor admin A: active<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>verifies unchecked: C as member of O1 with X0, approved by C0<br>BREAKS: removalsCountExactlyWhenAuthorised | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 20 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 21 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>BREAKS: removalsCountExactlyWhenAuthorised | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 22 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 23 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by C0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 24 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0 | `operatorColludes`, `operatorForges`, `operatorForgesApprover`, `operatorLogsJunkSuccessor` |
| 25 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: active<br>verifies unchecked: C as member of O1 with X0, approved by C0<br>BREAKS: removalsCountExactlyWhenAuthorised |  |
| 26 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>removal accepted: C, signed by B0<br>verifies unchecked: C as member of O1 with X0, approved by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 27 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: active<br>member C: removed<br>verifies unchecked: C as member of O1 with X0, approved by C0<br>BREAKS: removalsCountExactlyWhenAuthorised | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |
| 28 | trust anchor admin A: removed<br>organisation O1: onboarded<br>admin B: removed<br>member C: active<br>removal accepted: B, signed by A0<br>verifies unchecked: C as member of O1 with X0, approved by C0 | `operatorColludes`, `operatorForges`, `operatorLogsJunkSuccessor` |

</details>
<!-- mves:end chart-chain-insider-member -->

## Every module, property by property

Look at the Result column. In a design, every guarantee holds and every limit the design admits breaks. In a control,
a guarantee that breaks is what the control's one difference costs. Each table lists every property checked in one
module: what it says, its name, its kind and its result, in the
[words for results](passkey-evidence-model.md#words-for-results).

### `logAll`

<!-- mves:begin logAll -->
Module `logAll`: 14013 reachable states and 22344 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | holds |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | holds |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
| An admin adds a second passkey. | `aSecondPasskeyIsAdded` | observation | reached |
| An admin replaces a lost first passkey through their second. | `aLostPasskeyIsReplacedBySecond` | observation | reached |
| An admin removes a passkey of their own. | `anAdminRemovesTheirOwnPasskey` | observation | reached |
| An admin's credential is renewed. | `anAdminCredentialIsRenewed` | observation | reached |
| The operator changes the passkeys of an insider, the one thing an insider's passkey lets it do besides renewing the insider's seat. | `theOperatorChangesAnInsidersPasskeys` | observation | reached |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached |
| The honest admins remove an insider the operator locked out. Never reached: with as many admins as m, the others are fewer than m, and lowering m first takes a fourth entry. | `aLockedOutInsiderIsRemoved` | observation | never reached |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached |
| An entry is logged while fewer admins than m remain. | `anEntryIsLoggedBelowQuorum` | observation | reached |
| The operator renews a locked-out insider's seat with its own passkey alone. Reached: genesis, a tick, the lockout at time 1 dated 0, which keeps `exp` 1, and the renewal at time 1 by the operator's passkey alone. | `theOperatorRenewsALockedOutSeat` | observation | reached |
| The locked-out seat lapses and the recovery shareholders seat an admin. Reached here as in `logAllRenewalNeedsQuorum`: genesis, a tick, the lockout at time 1 dated 0, which keeps `exp` 1, a tick and the recovery at time 2. | `recoveryFollowsALockout` | observation | reached |
| A recovery leaves fewer admins than m. Reached: genesis, two ticks, the recovery at time 2. | `aRecoveryLeavesTheLogBelowQuorum` | observation | reached |
| M admins are active again after a recovery. Never reached: a recovery seats one admin, and below m nothing but an own entry passes. | `theQuorumIsRestoredAfterARecovery` | observation | never reached |
| The premise of `quorumCanBeRestored`. Reached: genesis and A2's removal of their only passkey. | `theHonestLogFallsBelowTheQuorum` | observation | reached |
| The premise of `operatorRenewsNoSeat`. Reached: genesis and an operator entry for A1 approved by A1's passkey. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAll -->

### `logAllNoWitness`

<!-- mves:begin logAllNoWitness -->
Module `logAllNoWitness`: 648253 reachable states and 1436375 transitions. Every property is checked in every one of these states. It is recorded without a state chart, because the chart would be too large to follow: a search of 7 minutes already reached 914 boxes, against 173 in the whole chart of `logAll`.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | breaks |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | breaks |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | breaks |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | breaks |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | breaks |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllNoWitness -->

### `logAllNoAtCheck`

<!-- mves:begin logAllNoAtCheck -->
Module `logAllNoAtCheck`: 23543 reachable states and 35651 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | breaks |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | breaks |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | breaks |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | breaks |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllNoAtCheck -->

### `logAllUnsignedPkRev`

<!-- mves:begin logAllUnsignedPkRev -->
Module `logAllUnsignedPkRev`: 12585 reachable states and 21283 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllUnsignedPkRev -->

### `logAllBootstrapWhileEmpty`

<!-- mves:begin logAllBootstrapWhileEmpty -->
Module `logAllBootstrapWhileEmpty`: 14109 reachable states and 22368 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllBootstrapWhileEmpty -->

### `logAllNoPinning`

<!-- mves:begin logAllNoPinning -->
Module `logAllNoPinning`: 14013 reachable states and 33594 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllNoPinning -->

### `logAllQuorumByPasskey`

<!-- mves:begin logAllQuorumByPasskey -->
Module `logAllQuorumByPasskey`: 14832 reachable states and 23532 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | breaks |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | breaks |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | breaks |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllQuorumByPasskey -->

### `logAllPkRevBySingle`

<!-- mves:begin logAllPkRevBySingle -->
Module `logAllPkRevBySingle`: 22794 reachable states and 35357 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | breaks |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | breaks |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllPkRevBySingle -->

### `logAllQuorum1`

<!-- mves:begin logAllQuorum1 -->
Module `logAllQuorum1`: 177763 reachable states and 260161 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | never reached |
<!-- mves:end logAllQuorum1 -->

### `logAllQuorumSecurityLayerOnly`

<!-- mves:begin logAllQuorumSecurityLayerOnly -->
Module `logAllQuorumSecurityLayerOnly`: 157315 reachable states and 233967 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | breaks |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | breaks |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | breaks |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | breaks |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllQuorumSecurityLayerOnly -->

### `logAllRemovalByAnyKey`

<!-- mves:begin logAllRemovalByAnyKey -->
Module `logAllRemovalByAnyKey`: 15559 reachable states and 24556 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | breaks |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllRemovalByAnyKey -->

### `logAllRelogInstructions`

<!-- mves:begin logAllRelogInstructions -->
Module `logAllRelogInstructions`: 14049 reachable states and 22397 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllRelogInstructions -->

### `logAllRevokeByJti`

<!-- mves:begin logAllRevokeByJti -->
Module `logAllRevokeByJti`: 14013 reachable states and 22344 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllRevokeByJti -->

### `logAllTwoInsiders`

<!-- mves:begin logAllTwoInsiders -->
Module `logAllTwoInsiders`: 55417 reachable states and 84281 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | never reached |
<!-- mves:end logAllTwoInsiders -->

### `logAllTwoShares`

<!-- mves:begin logAllTwoShares -->
Module `logAllTwoShares`: 15354 reachable states and 24226 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | no evidence: `aLogIsAcceptedAboveTheCompromise` never reached |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | never reached |
<!-- mves:end logAllTwoShares -->

### `logAllRenewalNeedsQuorum`

<!-- mves:begin logAllRenewalNeedsQuorum -->
Module `logAllRenewalNeedsQuorum`: 11788 reachable states and 19030 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | holds |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | holds |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | holds |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
| An admin adds a second passkey. | `aSecondPasskeyIsAdded` | observation | reached |
| An admin replaces a lost first passkey through their second. | `aLostPasskeyIsReplacedBySecond` | observation | reached |
| An admin removes a passkey of their own. | `anAdminRemovesTheirOwnPasskey` | observation | reached |
| An admin's credential is renewed, here by m admins. | `anAdminCredentialIsRenewed` | observation | reached |
| The operator changes the passkeys of an insider without renewing the seat. | `theOperatorChangesAnInsidersPasskeys` | observation | reached |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached |
| The honest admins remove an insider the operator locked out. Never reached, as in `logAll`. | `aLockedOutInsiderIsRemoved` | observation | never reached |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached |
| An entry is logged while fewer admins than m remain: here an own change of passkeys that keeps `exp`. | `anEntryIsLoggedBelowQuorum` | observation | reached |
| The operator renews a locked-out insider's seat with its own passkey alone. Never reached: the renewal needs m. | `theOperatorRenewsALockedOutSeat` | observation | never reached |
| The locked-out seat lapses and the recovery shareholders seat an admin. Reached: genesis, a tick, the lockout at time 1 dated 0, a tick, the recovery at time 2. | `recoveryFollowsALockout` | observation | reached |
| The premise of `quorumCanBeRestored`. Reached by the same run as in `logAll`. | `theHonestLogFallsBelowTheQuorum` | observation | reached |
| The premise of `operatorRenewsNoSeat`. Reached: genesis and an operator entry for A1 approved by A1's passkey, dated at A1's `iat` so that it keeps A1's `exp` and needs A1's approval alone. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllRenewalNeedsQuorum -->

### `logAllRecoveryBelowQuorum`

<!-- mves:begin logAllRecoveryBelowQuorum -->
Module `logAllRecoveryBelowQuorum`: 13613 reachable states and 21862 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | holds |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | holds |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| After every admin key is gone, `Quorum` recovery shareholders seat a new admin. | `recoveryByShareholders` | observation | reached |
| M-of-n admins change m. | `aThresholdIsChanged` | observation | reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
| An admin adds a second passkey. | `aSecondPasskeyIsAdded` | observation | reached |
| An admin replaces a lost first passkey through their second. | `aLostPasskeyIsReplacedBySecond` | observation | reached |
| An admin removes a passkey of their own. | `anAdminRemovesTheirOwnPasskey` | observation | reached |
| An admin's credential is renewed. | `anAdminCredentialIsRenewed` | observation | reached |
| The operator changes the passkeys of an insider. | `theOperatorChangesAnInsidersPasskeys` | observation | reached |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached |
| The honest admins remove an insider the operator locked out. Never reached, as in `logAll`: the locked-out insider still counts as an active admin, so recovery stays shut while the other admin is active. | `aLockedOutInsiderIsRemoved` | observation | never reached |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached |
| An entry is logged while fewer admins than m remain: an own entry, or here a recovery. | `anEntryIsLoggedBelowQuorum` | observation | reached |
| The operator renews a locked-out insider's seat with its own passkey alone. Reached by the same run as in `logAll`. | `theOperatorRenewsALockedOutSeat` | observation | reached |
| The locked-out seat lapses and the recovery shareholders seat an admin. Reached by the same run as in `logAll`. | `recoveryFollowsALockout` | observation | reached |
| A recovery leaves fewer admins than m. Reached: genesis, two ticks, the recovery of one admin at time 2. | `aRecoveryLeavesTheLogBelowQuorum` | observation | reached |
| M admins are active again after a recovery. Reached: genesis, A2 removes their only passkey, the shareholders seat A2 again, all at time 0. | `theQuorumIsRestoredAfterARecovery` | observation | reached |
| The premise of `quorumCanBeRestored`. Reached by the same run as in `logAll`. | `theHonestLogFallsBelowTheQuorum` | observation | reached |
| The premise of `operatorRenewsNoSeat`. Reached by the same run as in `logAll`. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logAllRecoveryBelowQuorum -->

### `logV200AllAttacks`

<!-- mves:begin logV200AllAttacks -->
Module `logV200AllAttacks`: 21963 reachable states and 262586 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | breaks |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | breaks |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | breaks |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | breaks |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logV200AllAttacks -->

### `logReplayThreshold`

<!-- mves:begin logReplayThreshold -->
Module `logReplayThreshold`: 88274 reachable states and 168515 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| The admins raise m again after lowering it. | `theAdminsRaiseTheThresholdAgain` | observation | reached |
<!-- mves:end logReplayThreshold -->

### `logReplayThresholdJtiOnly`

<!-- mves:begin logReplayThresholdJtiOnly -->
Module `logReplayThresholdJtiOnly`: 93107 reachable states and 176599 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | breaks |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | breaks |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | breaks |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logReplayThresholdJtiOnly -->

### `logReplayRemoval`

<!-- mves:begin logReplayRemoval -->
Module `logReplayRemoval`: 230975 reachable states and 397559 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| A revoked admin is seated again. | `aRemovedAdminIsSeatedAgain` | observation | reached |
<!-- mves:end logReplayRemoval -->

### `logReplayRemovalJtiOnly`

<!-- mves:begin logReplayRemovalJtiOnly -->
Module `logReplayRemovalJtiOnly`: 236939 reachable states and 407271 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | breaks |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | breaks |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logReplayRemovalJtiOnly -->

### `logReplayRemovalByJti`

<!-- mves:begin logReplayRemovalByJti -->
Module `logReplayRemovalByJti`: 236939 reachable states and 407271 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | breaks |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | breaks |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | breaks |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logReplayRemovalByJti -->

### `logReplayPasskey`

<!-- mves:begin logReplayPasskey -->
Module `logReplayPasskey`: 44222 reachable states and 72203 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | never reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| A removed passkey is listed again. | `aRemovedPasskeyIsListedAgain` | observation | reached |
<!-- mves:end logReplayPasskey -->

### `logReplayPasskeyJtiOnly`

<!-- mves:begin logReplayPasskeyJtiOnly -->
Module `logReplayPasskeyJtiOnly`: 48199 reachable states and 78102 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | breaks |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | breaks |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | breaks |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | never reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logReplayPasskeyJtiOnly -->

### `logDecided`

<!-- mves:begin logDecided -->
Module `logDecided`: 9223 reachable states and 16106 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` never reached |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | holds |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | holds |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | holds |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | holds |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
| While fewer admins than m remain, m recovery shareholders seat an admin. | `recoveryByShareholders` | observation | reached |
| M-of-n admins change m. Never reached: with two admins m stays 2, since it may be neither below 2 nor above the number of admins. | `aThresholdIsChanged` | observation | never reached |
| An entry after a change of m is checked against the new m. | `aChangedThresholdApplies` | observation | never reached |
| M-of-n admins seat an admin. | `aSeatIsApprovedByQuorum` | observation | reached |
| An admin adds a second passkey. | `aSecondPasskeyIsAdded` | observation | reached |
| An admin replaces a lost first passkey through their second. | `aLostPasskeyIsReplacedBySecond` | observation | reached |
| An admin removes a passkey of their own. | `anAdminRemovesTheirOwnPasskey` | observation | reached |
| An admin's credential is renewed, by m admins. | `anAdminCredentialIsRenewed` | observation | reached |
| The operator changes the passkeys of an insider without renewing the seat. | `theOperatorChangesAnInsidersPasskeys` | observation | reached |
| The operator ends up with the only passkey of an insider's seat. | `anInsiderIsLockedOut` | observation | reached |
| The key log stalls because the operator holds a seat: the replay counts m admins, but an admin who cannot act has a seat that lists the operator's passkey. | `theKeyLogStalls` | observation | reached |
| The honest admins remove an insider whose passkeys the operator changed. | `anInsiderIsRemovedByTheQuorum` | observation | reached |
| The honest admins remove an insider the operator locked out. Never reached with two admins: the others are fewer than m. | `aLockedOutInsiderIsRemoved` | observation | never reached |
| Fewer admins than m remain. | `fewerAdminsThanTheQuorumRemain` | observation | reached |
| An entry is logged while fewer admins than m remain: an own change of passkeys that keeps `exp`, or a recovery. | `anEntryIsLoggedBelowQuorum` | observation | reached |
| The operator renews a locked-out insider's seat with its own passkey alone. Never reached: a renewal needs m. | `theOperatorRenewsALockedOutSeat` | observation | never reached |
| The locked-out seat lapses and the recovery shareholders seat an admin. | `recoveryFollowsALockout` | observation | reached |
| A recovery leaves fewer admins than m: it seats one admin. | `aRecoveryLeavesTheLogBelowQuorum` | observation | reached |
| M admins are active again after a recovery. | `theQuorumIsRestoredAfterARecovery` | observation | reached |
| The premise of `quorumCanBeRestored`. | `theHonestLogFallsBelowTheQuorum` | observation | reached |
| The premise of `operatorRenewsNoSeat`. | `anOperatorCredentialIsAcceptedAboveTheCompromise` | observation | reached |
| M admins replace a lost or leaked recovery share. | `aRecoveryShareIsReplaced` | observation | reached |
<!-- mves:end logDecided -->

### `logDecidedNoRenewalQuorum`

<!-- mves:begin logDecidedNoRenewalQuorum -->
Module `logDecidedNoRenewalQuorum`: 11446 reachable states and 19510 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | breaks |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedNoRenewalQuorum -->

### `logDecidedRecoveryWhileEmpty`

<!-- mves:begin logDecidedRecoveryWhileEmpty -->
Module `logDecidedRecoveryWhileEmpty`: 8950 reachable states and 15596 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | no evidence: `theKeyLogStalls` not in this record |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedRecoveryWhileEmpty -->

### `logDecidedNoQuorumFloor`

<!-- mves:begin logDecidedNoQuorumFloor -->
Module `logDecidedNoQuorumFloor`: 11899 reachable states and 21094 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | breaks |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedNoQuorumFloor -->

### `logDecidedFixedShares`

<!-- mves:begin logDecidedFixedShares -->
Module `logDecidedFixedShares`: 8293 reachable states and 13334 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | breaks |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | no evidence: `theKeyLogStalls` not in this record |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedFixedShares -->

### `logDecidedUncheckedAnchoring`

<!-- mves:begin logDecidedUncheckedAnchoring -->
Module `logDecidedUncheckedAnchoring`: 9742 reachable states and 16810 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | breaks |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | no evidence: `theKeyLogStalls` not in this record |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedUncheckedAnchoring -->

### `logDecidedQuorumByPasskey`

<!-- mves:begin logDecidedQuorumByPasskey -->
Module `logDecidedQuorumByPasskey`: 9970 reachable states and 17296 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | breaks |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | breaks |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | breaks |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | breaks |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | breaks |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | breaks |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | breaks |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | breaks |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | breaks |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | breaks |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | breaks |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | holds |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedQuorumByPasskey -->

### `logDecidedRelistsPasskeys`

<!-- mves:begin logDecidedRelistsPasskeys -->
Module `logDecidedRelistsPasskeys`: 9163 reachable states and 15988 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry, which changes the insider's passkeys and may renew their seat. Whatever former passkeys and recovery shares below the quorum the operator can use, it seats no admin, removes none, changes no m and logs nothing twice. | `acceptedLogIsHonest` | guarantee | holds |
| The honest entries of a log a verifier accepts are the first entries of the honest log, in its order. The operator drops none from the middle, reorders none and repeats none. | `acceptedLogDropsNothing` | guarantee | holds |
| A log a verifier accepts holds every entry an honest party appended. Without a witness the operator can withhold the last ones. | `acceptedLogIsComplete` | guarantee | holds |
| What a verifier derives from an accepted log is what the honest parties decided. Every admin who is not an insider has the passkeys the honest log gives them, the operator has none, m is the m of the honest log, and an insider the honest parties removed is removed. | `acceptedStateIsHonest` | guarantee | holds |
| An accepted log holds no credential the operator made beyond an insider's own entries. | `operatorSeatsNoAdmin` | guarantee | holds |
| An accepted log holds no demotion, revocation or `passkey_revoked` entry the operator made beyond an insider's own entries. | `operatorRemovesNoAdmin` | guarantee | holds |
| An accepted log holds no change of m the operator made. | `operatorChangesNoThreshold` | guarantee | holds |
| No entry the operator made is accepted through a recovery share. | `recoverySharesBelowQuorumSeatNobody` | guarantee | holds |
| No entry the operator made is accepted through a passkey its owner had replaced or removed when it signed. | `replacedPasskeyApprovesNothing` | guarantee | holds |
| Every entry of an accepted log that needs m approvals carries passing evidence of m different admins, each counted once however many passkeys their record lists. | `quorumCountsAdmins` | guarantee | no evidence: `aThresholdIsChanged` not in this record |
| An entry of an accepted log that was logged while fewer admins than m, but at least one, had an active passkey is an own entry of the admin who approved it, or a recovery. An own entry is a rotation or renewal of their seat, or the removal of an own passkey, for an admin whose own passkey is active, so it seats nobody new. Seating, removing and changing m wait for recovery (`quorumCanBeRestored`). An own entry renews, so the remaining admins keep their seats for as long as they renew them, and an insider's seat for as long as the operator renews it (`operatorRenewsNoSeat`). A recovery is admitted too: below m it passes only with `RecoveryBelowQuorum`, which opens it there by its rule. | `belowQuorumApprovesOnlyOwnChanges` | guarantee | no evidence: `anEntryIsLoggedBelowQuorum` not in this record |
| No two entries of an accepted log carry the same signed content. | `nothingIsLoggedTwice` | guarantee | holds |
| A verifier only accepts a log that extends the head it accepted before, and the first entry is the one it was configured with. | `pinnedVerifierRejectsFork` | guarantee | holds |
| No entry of an accepted log is approved, after a removal of its passkey (demotion, revocation, `passkey_revoked`) that the verifier has accepted and that stands before it in the log, by that passkey when it was not active in the honest log at the time it really signed. A removal the verifier has not yet seen is not covered: the operator can withhold it (see `removalNotYetSeenIsWithheld`). | `removedAdminApprovesNothingNew` | guarantee | holds |
| While the admins have not changed m, every entry of a log a verifier accepts was appended by an honest party, or is an insider's own entry. It assumes nothing about the number of insiders and of recovery shares the operator holds, so it breaks once that number reaches m. | `unchangedQuorumKeepsLogHonest` | guarantee | holds |
| Every entry of an accepted log is honest whatever the admins did to m. Breaks once the admins lower m to the number of insiders or of recovery shares the operator holds: the operator then has a quorum of its own. | `loweredQuorumKeepsLogHonest` | limit | holds |
| No seat of an accepted log that ends later than its holder's seat before it was made by the operator. An insider's own entry renews as well as changing passkeys, and it needs only the insider's approval. So the operator renews the insider's seat with the insider's passkey and, once the insider's record lists the operator's passkey, with that passkey alone, for as long as it likes, and the seat never lapses. Breaks in the design; with `RenewalNeedsQuorum` a renewal needs m approvals. A seat for someone who holds none counts as ending later too (`extendsSeat`), so any new seat the operator gets accepted breaks it as well. Where `operatorSeatsNoAdmin` holds, every seat the operator made is an insider's own entry, and only the renewals are left. | `operatorRenewsNoSeat` | limit | no evidence: `anOperatorCredentialIsAcceptedAboveTheCompromise` not in this record |
| While fewer admins than m have an active passkey in the log the honest parties build on, the honest parties together can get a seat accepted for someone who has none. In the design a recovery share passes only while no admin passkey is active, and below m nothing but an admin's own entry passes (`belowQuorumApprovesOnlyOwnChanges`), so it breaks as soon as one admin but fewer than m remain, after a recovery too. With `RecoveryBelowQuorum` it holds by that rule, as long as recovery needs no more shares than are in force: with a raised m and no `RecoveryThreshold` it breaks again (S61). It checks the chain check of the one entry, not the length of the log. | `quorumCanBeRestored` | limit | no evidence: `theHonestLogFallsBelowTheQuorum` not in this record |
| While at least m admins can approve with a passkey active in the log the honest parties build on (`heldByHonest`: with `FreshPasskeys` only the admins who can act), they can get a change of the recovery shares accepted that keeps as many shares as recovery needs, so a lost or leaked share does not stay in force. It checks the chain check of that one entry, not the room left in the log. | `sharesCanBeReplaced` | guarantee | holds |
| An accepted log holds no change of the recovery shares the operator made. | `operatorChangesNoShares` | guarantee | holds |
| WitnessedLogReplays (`Witness`): the anchored log replays, so the witness never holds a log that no verifier can accept again. With `AnchorChecks` the honest parties check their entries on it first. The operator anchors only a log that replays (`operatorServes` needs `valid`), so the replay's skip of a failing entry is never exercised. | `witnessedLogReplays` | guarantee | holds |
| While the key log is stalled, every admin locked out has a seat that ends no later than the latest seat the honest parties gave them. So the stall ends when that seat lapses, and the operator cannot make it last longer. | `stallIsBounded` | guarantee | no evidence: `theKeyLogStalls` not in this record |
| An honest entry lists a passkey only if no earlier honest entry lists it or it is still active then. So a passkey that leaves the honest set never comes back, and the operator keeps it. | `honestEntriesListNoFormerKey` | definitional | breaks |
| Two trust anchor admins are seated in an accepted log. | `aSecondAdminIsSeated` | observation | reached |
| An admin's rotated passkey is active in an accepted log. | `aPasskeyIsRotated` | observation | reached |
| An accepted log demotes or revokes an admin while another stays seated. | `anAdminIsRemoved` | observation | reached |
| The verifier accepted a log of three entries or more. | `theVerifierFollowsTheLog` | observation | reached |
| A verifier accepts a log of more entries than the genesis while every m the admins chose exceeds the insiders and the recovery shares the operator holds: the premise of the guarantees stated under `quorumExceedsCompromise`. A module that never reaches it is no evidence for them. | `aLogIsAcceptedAboveTheCompromise` | observation | reached |
<!-- mves:end logDecidedRelistsPasskeys -->

### `chainRemovals`

<!-- mves:begin chainRemovals -->
Module `chainRemovals`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| An admin revokes a member of their organisation. | `anAdminRevokesAMember` | observation | reached |
| A trust anchor admin removes an organisation admin by a signed instruction. | `aTrustAnchorAdminRemovesAnOrgAdmin` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokesTheirOwnCredential` | observation | reached |
| The witness logs an instruction the verifier does not accept. | `anInstructionIsRefused` | observation | reached |
<!-- mves:end chainRemovals -->

### `chainRemovalsNoRuleB`

<!-- mves:begin chainRemovalsNoRuleB -->
Module `chainRemovalsNoRuleB`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsNoRuleB -->

### `chainRemovalsJunkCounted`

<!-- mves:begin chainRemovalsJunkCounted -->
Module `chainRemovalsJunkCounted`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsJunkCounted -->

### `chainRemovalsNoWitness`

<!-- mves:begin chainRemovalsNoWitness -->
Module `chainRemovalsNoWitness`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | breaks |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsNoWitness -->

### `chainRemovalsByTimestamp`

<!-- mves:begin chainRemovalsByTimestamp -->
Module `chainRemovalsByTimestamp`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsByTimestamp -->

### `chainRemovalsByTimestampInclusive`

<!-- mves:begin chainRemovalsByTimestampInclusive -->
Module `chainRemovalsByTimestampInclusive`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | breaks |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsByTimestampInclusive -->

### `chainRemovalsTaViaCredential`

<!-- mves:begin chainRemovalsTaViaCredential -->
Module `chainRemovalsTaViaCredential`: 44072 reachable states and 44090 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | breaks |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsTaViaCredential -->

### `chainRemovalsUnverifiedApprover`

<!-- mves:begin chainRemovalsUnverifiedApprover -->
Module `chainRemovalsUnverifiedApprover`: 43852 reachable states and 43870 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | breaks |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | breaks |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRemovalsUnverifiedApprover -->

### `chainRotation`

<!-- mves:begin chainRotation -->
Module `chainRotation`: 36494 reachable states and 36840 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| Member C's replaced passkey verifies. | `aMemberReplacesTheirPasskey` | observation | reached |
| O1's admin replaces a lost passkey through their recovery passkey. | `anAdminReplacesALostPasskey` | observation | reached |
<!-- mves:end chainRotation -->

### `chainRotationNoRuleA`

<!-- mves:begin chainRotationNoRuleA -->
Module `chainRotationNoRuleA`: 34901 reachable states and 35247 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRotationNoRuleA -->

### `chainRotationJunkSuccessor`

<!-- mves:begin chainRotationJunkSuccessor -->
Module `chainRotationJunkSuccessor`: 36494 reachable states and 36840 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainRotationJunkSuccessor -->

### `chainExpiry`

<!-- mves:begin chainExpiry -->
Module `chainExpiry`: 22589 reachable states and 22641 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
| O1's admin credential is renewed. | `anAdminCredentialIsRenewed` | observation | reached |
| O1's admin credential lapses without a renewal. | `anAdminCredentialLapses` | observation | reached |
<!-- mves:end chainExpiry -->

### `chainExpiryNoWitness`

<!-- mves:begin chainExpiryNoWitness -->
Module `chainExpiryNoWitness`: 22589 reachable states and 22641 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | breaks |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
<!-- mves:end chainExpiryNoWitness -->

### `chainTwoAdmins`

<!-- mves:begin chainTwoAdmins -->
Module `chainTwoAdmins`: does not finish at these bounds, so it has no record. Measured on `chainTwoAdmins`, which has the same bounds as its control `chainTwoAdminsNoRuleB`: the explore engine, which draws the chart with one TLC worker, reached about 115,000 states in three hours (10 to 11 new states a second, its queue still growing), and without the properties TLC counts 1,333,081 states (depth 10), so the search would take about 34 hours, beyond the run limit of ten hours. `chainTwoAdminsOneTick` stands in for it with smaller bounds.
<!-- mves:end chainTwoAdmins -->

### `chainTwoAdminsOneTick`

<!-- mves:begin chainTwoAdminsOneTick -->
Module `chainTwoAdminsOneTick`: 247773 reachable states and 247933 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainTwoAdmins`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| O1's first admin seats a second. | `aSecondAdminIsSeated` | observation | reached |
| The second admin approves a member. | `aSecondAdminApprovesAMember` | observation | reached |
| One admin of O1 removes the other. | `anAdminRemovesAnotherAdmin` | observation | reached |
<!-- mves:end chainTwoAdminsOneTick -->

### `chainTwoAdminsNoRuleB`

<!-- mves:begin chainTwoAdminsNoRuleB -->
Module `chainTwoAdminsNoRuleB`: does not finish at these bounds, so it has no record. Measured on `chainTwoAdmins`, which has the same bounds as its control `chainTwoAdminsNoRuleB`: the explore engine, which draws the chart with one TLC worker, reached about 115,000 states in three hours (10 to 11 new states a second, its queue still growing), and without the properties TLC counts 1,333,081 states (depth 10), so the search would take about 34 hours, beyond the run limit of ten hours. `chainTwoAdminsNoRuleBOneTick` stands in for it with smaller bounds.
<!-- mves:end chainTwoAdminsNoRuleB -->

### `chainTwoAdminsNoRuleBOneTick`

<!-- mves:begin chainTwoAdminsNoRuleBOneTick -->
Module `chainTwoAdminsNoRuleBOneTick`: 247773 reachable states and 247933 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainTwoAdminsNoRuleB`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainTwoAdminsNoRuleBOneTick -->

### `chainOffboarding`

<!-- mves:begin chainOffboarding -->
Module `chainOffboarding`: 24253 reachable states and 24271 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | holds |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| A trust anchor admin offboards O1. | `anOrganisationIsOffboarded` | observation | reached |
<!-- mves:end chainOffboarding -->

### `chainOffboardingNoRuleC`

<!-- mves:begin chainOffboardingNoRuleC -->
Module `chainOffboardingNoRuleC`: 24253 reachable states and 24271 transitions. Every property is checked in every one of these states.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | breaks |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainOffboardingNoRuleC -->

### `chainInsiderNone`

<!-- mves:begin chainInsiderNone -->
Module `chainInsiderNone`: does not finish at these bounds, so it has no record. Without the properties TLC counts 986,678 states (depth 9). With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 16 hours or more, beyond the run limit of ten hours. `chainInsiderNoneOneTick` stands in for it with smaller bounds.
<!-- mves:end chainInsiderNone -->

### `chainInsiderNoneOneTick`

<!-- mves:begin chainInsiderNoneOneTick -->
Module `chainInsiderNoneOneTick`: 180662 reachable states and 180903 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderNone`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainInsiderNoneOneTick -->

### `chainInsiderOrgAdmin`

<!-- mves:begin chainInsiderOrgAdmin -->
Module `chainInsiderOrgAdmin`: does not finish at these bounds, so it has no record. Without the properties TLC counts 2,161,633 states (depth 9). With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 35 hours or more, beyond the run limit of ten hours. `chainInsiderOrgAdminOneTick` stands in for it with smaller bounds.
<!-- mves:end chainInsiderOrgAdmin -->

### `chainInsiderOrgAdminOneTick`

<!-- mves:begin chainInsiderOrgAdminOneTick -->
Module `chainInsiderOrgAdminOneTick`: 359849 reachable states and 360195 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderOrgAdmin`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | breaks |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | breaks |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | breaks |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | breaks |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| The insider's passkey seats the operator as an admin of O1. | `anInsiderSeatsTheOperator` | observation | reached |
| The operator's passkey approves a member through that seat. | `theOperatorsAdminSeatApproves` | observation | reached |
<!-- mves:end chainInsiderOrgAdminOneTick -->

### `chainInsiderOtherOrganisation`

<!-- mves:begin chainInsiderOtherOrganisation -->
Module `chainInsiderOtherOrganisation`: does not finish at these bounds, so it has no record. Without the properties TLC found 1,671,305 states in ten minutes, at depth 9, and was stopped with states still to explore. With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 27 hours or more, beyond the run limit of ten hours. `chainInsiderOtherOrganisationOneTick` stands in for it with smaller bounds.
<!-- mves:end chainInsiderOtherOrganisation -->

### `chainInsiderOtherOrganisationOneTick`

<!-- mves:begin chainInsiderOtherOrganisationOneTick -->
Module `chainInsiderOtherOrganisationOneTick`: 302582 reachable states and 302916 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderOtherOrganisation`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | reached |
| The insider's passkey approves a member or an admin of O1. The witness logs it, and it does not verify. | `anotherOrganisationsAdminApprovesInO1` | observation | reached |
<!-- mves:end chainInsiderOtherOrganisationOneTick -->

### `chainInsiderMember`

<!-- mves:begin chainInsiderMember -->
Module `chainInsiderMember`: does not finish at these bounds, so it has no record. Without the properties TLC counts 1,236,439 states (depth 9). With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 20 hours or more, beyond the run limit of ten hours. `chainInsiderMemberOneTick` stands in for it with smaller bounds.
<!-- mves:end chainInsiderMember -->

### `chainInsiderMemberOneTick`

<!-- mves:begin chainInsiderMemberOneTick -->
Module `chainInsiderMemberOneTick`: 219069 reachable states and 219310 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderMember`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| The insider's passkey revokes the insider's own credential. | `theInsiderRevokesTheirOwnCredential` | observation | reached |
| The insider's passkey signs a removal that shows a forged copy. | `aForgedCopyIsShown` | observation | reached |
| The insider's passkey signs the removal of a forged copy, and the real credential it copies stays in force. | `removingAForgedCopyRetiresNobody` | observation | reached |
<!-- mves:end chainInsiderMemberOneTick -->

### `chainInsiderMemberNoTargetCheck`

<!-- mves:begin chainInsiderMemberNoTargetCheck -->
Module `chainInsiderMemberNoTargetCheck`: does not finish at these bounds, so it has no record. Without the properties TLC counts 1,236,439 states (depth 9). With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 20 hours or more, beyond the run limit of ten hours. `chainInsiderMemberNoTargetCheckOneTick` stands in for it with smaller bounds.
<!-- mves:end chainInsiderMemberNoTargetCheck -->

### `chainInsiderMemberNoTargetCheckOneTick`

<!-- mves:begin chainInsiderMemberNoTargetCheckOneTick -->
Module `chainInsiderMemberNoTargetCheckOneTick`: 219069 reachable states and 219310 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderMemberNoTargetCheck`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | breaks |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | breaks |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | holds |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | holds |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainInsiderMemberNoTargetCheckOneTick -->

### `chainInsiderTrustAnchor`

<!-- mves:begin chainInsiderTrustAnchor -->
Module `chainInsiderTrustAnchor`: does not finish at these bounds, so it has no record. Without the properties TLC found 1,787,528 states in ten minutes, at depth 9, and was stopped with states still to explore. With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 29 hours or more, beyond the run limit of ten hours. `chainInsiderTrustAnchorOneTick`, `chainInsiderTrustAnchorOneTickOneMove` stand in for it with smaller bounds.
<!-- mves:end chainInsiderTrustAnchor -->

### `chainInsiderTrustAnchorOneTick`

<!-- mves:begin chainInsiderTrustAnchorOneTick -->
Module `chainInsiderTrustAnchorOneTick`: 332535 reachable states and 332901 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderTrustAnchor`, which does not finish at these bounds: `MaxTime` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | breaks |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | breaks |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| The insider's passkey onboards an organisation of the operator. | `aRogueOrganisationIsOnboarded` | observation | reached |
| The insider's passkey seats the operator as an admin of O1. | `anInsiderSeatsTheOperator` | observation | reached |
<!-- mves:end chainInsiderTrustAnchorOneTick -->

### `chainInsiderTrustAnchorOneTickOneMove`

<!-- mves:begin chainInsiderTrustAnchorOneTickOneMove -->
Module `chainInsiderTrustAnchorOneTickOneMove`: 7049 reachable states and 7057 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderTrustAnchor`, which does not finish at these bounds: `MaxTime` is 1 instead of 2; `MaxOperatorMoves` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | breaks |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | breaks |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | breaks |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
| The insider's passkey onboards an organisation of the operator. | `aRogueOrganisationIsOnboarded` | observation | reached |
| The insider's passkey seats the operator as an admin of O1. | `anInsiderSeatsTheOperator` | observation | reached |
<!-- mves:end chainInsiderTrustAnchorOneTickOneMove -->

### `chainInsiderTrustAnchorQuorum`

<!-- mves:begin chainInsiderTrustAnchorQuorum -->
Module `chainInsiderTrustAnchorQuorum`: does not finish at these bounds, so it has no record. Without the properties TLC found 3,011,501 states in ten minutes, at depth 9, and was stopped with states still to explore. With them the explore engine, which draws the chart with one TLC worker, checks 10 to 17 states a second on the chain modules (measured), so the search would take 49 hours or more, beyond the run limit of ten hours. `chainInsiderTrustAnchorQuorumOneTickOneMove` stands in for it with smaller bounds.
<!-- mves:end chainInsiderTrustAnchorQuorum -->

### `chainInsiderTrustAnchorQuorumOneTickOneMove`

<!-- mves:begin chainInsiderTrustAnchorQuorumOneTickOneMove -->
Module `chainInsiderTrustAnchorQuorumOneTickOneMove`: 9621 reachable states and 9629 transitions. Every property is checked in every one of these states. Its bounds are smaller than those of `chainInsiderTrustAnchorQuorum`, which does not finish at these bounds: `MaxTime` is 1 instead of 2; `MaxOperatorMoves` is 1 instead of 2.

| What it says | Property | Kind | Result |
| --- | --- | --- | --- |
| Every member credential that verifies carries a real passkey assertion by someone other than the operator. The operator alone, with every signing key, makes no member credential verify. | `noMemberWithoutOrgAdminPasskey` | guarantee | holds |
| Every organisation credential that verifies was approved by a trust anchor admin passkey, never forged by the operator alone. | `noOrganisationWithoutTrustAnchorPasskey` | guarantee | holds |
| Every verified credential that needs trust anchor authority and that the issuer did not check itself was approved by a passkey that was a trust anchor admin passkey at the credential's `iat`. A removed trust anchor admin approves nothing dated after the removal, even with the operator's signing keys. | `trustAnchorAuthorityNeedsActiveAdmin` | guarantee | holds |
| A verified credential approved by an endorsement equals its approver credential in everything but the passkeys, the CRSet entry, `iat` and `jti`. | `endorsementChangesOnlyKeysAndStatus` | definitional | holds |
| An accepted revocation instruction names a credential that is not forged, and its approver is a trust anchor admin, an admin of the credential's issuer, or its holder in that issuer. | `instructionNeedsAuthority` | guarantee | holds |
| Every verified member credential approved by an organisation admin passkey was dated while that passkey was an admin passkey. Breaks while approver credentials decide (a removed admin's credential still verifies inside its window). | `removedOrgAdminApprovesNothingNew` | limit | holds |
| A passkey retired by a rotation endorses nothing dated after the rotation. | `retiredPasskeyEndorsesNothing` | limit | holds |
| Every verified credential was approved by a passkey active when it really signed. | `approvalsSignedWhileActive` | limit | holds |
| Every credential the honest issuer signed through an approver credential that verifies, verifies itself. Nothing the operator logs later retires an honest approver credential. | `issuerSignedCredentialsVerify` | guarantee | breaks |
| Every verified credential the issuer did not check was approved by a passkey that spoke for its holder's role at the moment it signed: seated, not removed, not offboarded, with a credential in force. The one exception is the operator's own passkey under an admin seat such a passkey gave it. A removed, revoked, replaced or lapsed holder approves nothing new, whoever holds the signing keys. | `approvalsSignedWithAuthority` | guarantee | holds |
| Nothing the operator logs, and no removal, expiry or offboarding that comes later, makes a credential the honest issuer signed stop verifying. | `everyIssuerCheckedCredentialVerifies` | guarantee | breaks |
| The verifier accepts a logged revocation instruction if and only if it shows a credential the issuer signed and a passkey with the authority to revoke that credential signed it while it spoke for its holder. A removal by the right person always takes effect, nothing the operator logs removes anyone, and a forged copy lends nobody the authority to remove. | `removalsCountExactlyWhenAuthorised` | guarantee | holds |
| Every verified credential the issuer did not check was approved by an insider's passkey, or by the operator's passkey under an admin seat an insider's passkey gave it. Without an insider, nothing the operator signs verifies. | `operatorCredentialsNeedInsider` | guarantee | holds |
| A verified credential the issuer did not check that no trust anchor passkey approved is a member credential of the approving passkey's own organisation. An insider among an organisation's admins yields nothing outside that organisation, and no organisation credential. | `organisationInsiderStaysInOrganisation` | guarantee | holds |
| No verified credential the issuer did not check rests on a trust anchor passkey. With `TaQuorum` 2, one misled or disloyal trust anchor admin onboards no organisation and seats no organisation admin alone. | `trustAnchorInsiderApprovesNothingAlone` | guarantee | holds |
| Once a trust anchor admin has offboarded O1, no verified credential of O1 the issuer did not check was signed by a passkey that still spoke for an admin of O1. | `offboardedOrganisationApprovesNothingNew` | guarantee | no evidence: `anOrganisationIsOffboarded` not in this record |
| O1 is onboarded: its organisation credential and its first admin's credential verify. | `anOrganisationIsOnboarded` | observation | reached |
| A member approved by their organisation's admin verifies. | `aMemberIsApproved` | observation | reached |
| A member's rotated passkey verifies and the predecessor's entry is revoked. | `aPasskeyIsRotated` | observation | never reached |
| A holder revokes their own credential. | `aHolderRevokes` | observation | reached |
| An admin of another organisation is refused. | `anotherOrganisationIsRefused` | observation | never reached |
<!-- mves:end chainInsiderTrustAnchorQuorumOneTickOneMove -->

### `chainAll`

<!-- mves:begin chainAll -->
Module `chainAll`: does not finish at these bounds, so it has no record. The explore engine, which keeps its state graph with one TLC worker, reached about 170,000 states in three hours (about 17 new states a second, its queue still growing). Without the properties TLC found 1,420,126 states in ten minutes with 1,041,720 of them still on its queue at depth 9, so the search would take 23 hours or more, beyond the run limit of ten hours. `chainAllOneTick` stands in for it with smaller bounds.
<!-- mves:end chainAll -->

## How the charts are made

Every chart, strip and table on this page is drawn from the recorded check of each module, in which the model checker
checks every property in every state the module reaches, and `just check-models` fails when the page differs from
those records. The results hold within the [bounds](passkey-evidence-model.md#bounds) of the models.
