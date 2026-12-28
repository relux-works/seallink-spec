---------------------- MODULE ControllerContinuity ----------------------
EXTENDS Naturals, Sequences
CONSTANTS MaxDepth, Fault
VARIABLES s, prior, guard, depth, code
vars == <<s, prior, guard, depth, code>>

\* SPEC-03 §§9–12. Policy and script identities are small atoms. An input
\* signature predicate means verification over the exact proposed record.
Missing == "CONTROLLER_PROOF_UNAVAILABLE"
Invalid == "CONTROLLER_CONTINUITY_INVALID"
Closed == "CRED_ISSUER_CLOSED"
Ended == "SUBJECT_ENDED"
Writer == "NAME_WRITER_UNVERIFIED"
Signature == "WIRE_SIGNATURE"

Effective(b, c, issuance, horizon) == b # 0 /\ b <= horizon /\ c <= issuance
Scoped(role, policy, brokenRole, brokenPolicy, b, c, issuance, horizon) ==
    role = brokenRole /\ policy = brokenPolicy /\ Effective(b, c, issuance, horizon)

ChangeError(increment, newKey, newCold, recovery, terminal, consent, accepted, controlBreak) ==
    IF terminal THEN
        IF ~recovery /\ Fault # "RetireHot" THEN Signature
        ELSE IF increment # 0 THEN Invalid ELSE Ended
    ELSE IF increment > 1 \/ (increment = 1 /\ ~newKey) THEN Invalid
    ELSE IF recovery /\ (increment # 1 \/ (~controlBreak /\ Fault # "RecoverEarly")) THEN Invalid
    ELSE IF increment = 0 /\ newCold /\ Fault # "ReplaceCold" THEN Invalid
    ELSE IF newKey /\ ~accepted THEN Missing
    ELSE IF newCold /\ increment = 1 /\ ~recovery /\ ~consent THEN Missing
    ELSE ""

PinError(lastSeq, oldHash, watermark, seq, hash) ==
    IF seq = 0 \/ (lastSeq = seq /\ oldHash = hash) \/ seq > watermark THEN ""
    ELSE "MANIFEST_ROLLBACK"

Initial == [actor |-> 0, epoch |-> 0, hot |-> 0, cold |-> 0, scope |-> [manifest |-> 1, release |-> 1],
            script |-> 0, rolling |-> FALSE, available |-> FALSE, ended |-> FALSE,
            closedKey |-> 0, controlB |-> 0, releaseB |-> 0, brokenRelease |-> 0,
            pin |-> 0, pinHash |-> 0, active |-> FALSE, watermark |-> 0]

Custody == {"rotate","newRoles","hotReplacesCold","internal","transfer","noConsent","noAcceptance",
            "recover","recoverReplace","controlBreak","hotRetire","retire","proofGap","alienActor"}
Publication == {"newRoles","pin1","pin2","swap1","omit","carry","internal","roleBreak","publishFresh"}
Reliance == {"roleBreak","newRoles","H115","H125","otherRole","beforeCutoff","reuse","renew","proofGap"}
Queries == {"H115","H125","otherRole","beforeCutoff"}
Changes == {"rotate","newRoles","hotReplacesCold","internal","transfer","noConsent","noAcceptance",
            "recover","recoverReplace","hotRetire","retire"}
EpochChanges == {"internal","transfer","noConsent","noAcceptance","recover","recoverReplace"}
Recovery == {"recover","recoverReplace"}
ColdChanges == {"hotReplacesCold","transfer","noConsent","recoverReplace"}
Retire == {"hotRetire","retire"}

\* The block-102 control break can authorize a later recovery. A role
\* break confirmed at 120 is applied to role use at 105 only by H >= 120.
ControlBroken(p) == p.hot = p.closedKey /\ Effective(p.controlB, 102, 104, 104)
H(g) == IF g = "H115" THEN 115 ELSE 125
I(g) == IF g = "beforeCutoff" THEN 101 ELSE 105
Decision(p, g) ==
    IF p.ended THEN Ended ELSE
    CASE g = "genesis" -> ""
      [] g = "proofGap" -> Missing
      [] g = "alienActor" -> Invalid
      [] g = "reuse" -> Writer
      [] g \in Queries ->
           IF ~p.rolling THEN Writer ELSE IF ~p.available THEN Missing
           ELSE IF Scoped(IF g = "otherRole" THEN "manifest" ELSE "release", p.scope.release,
                          "release", p.brokenRelease, p.releaseB, 102, I(g), H(g)) THEN Closed ELSE ""
      [] g \in Changes ->
           IF ControlBroken(p) /\ g \notin (Recovery \cup Retire) THEN Closed
           ELSE ChangeError(IF g \in EpochChanges THEN 1 ELSE 0, g \in EpochChanges \/ g = "rotate",
                     g \in ColdChanges, g \in Recovery \/ g = "retire", g \in Retire, g # "noConsent",
                     g # "noAcceptance", ControlBroken(p))
      [] g = "carry" -> IF p.pin = 0 THEN "MANIFEST_UNAVAILABLE"
                         ELSE IF ~p.active THEN "MANIFEST_MISMATCH" ELSE ""
      [] g \in {"pin1","pin2","swap1"} ->
           PinError(p.pin, p.pinHash, p.watermark, IF g = "pin2" THEN 2 ELSE 1, IF g = "swap1" THEN 2 ELSE 1)
      [] OTHER -> ""

Roll(p) == [p EXCEPT !.script = 3 - @, !.rolling = TRUE, !.available = TRUE]
Advance(p, g, err) ==
    LET r == Roll(p)
    IN IF p.ended \/ g \in Queries THEN p
       ELSE IF g = "proofGap" /\ Fault = "ForgetBreak" THEN [p EXCEPT !.available = FALSE, !.releaseB = 0]
       ELSE IF g = "proofGap" THEN [p EXCEPT !.available = FALSE]
       ELSE IF g = "reuse" THEN [p EXCEPT !.rolling = FALSE]
       ELSE IF g \in Retire /\ err = Ended THEN [r EXCEPT !.ended = TRUE, !.active = FALSE]
       ELSE IF err # "" THEN p
       ELSE CASE g = "genesis" -> [p EXCEPT !.actor = 41, !.epoch = 1, !.hot = 1, !.cold = 11,
                                      !.script = 1, !.rolling = TRUE, !.available = TRUE]
         [] g = "roleBreak" -> [p EXCEPT !.brokenRelease = p.scope.release, !.releaseB = 120]
         [] g = "controlBreak" -> [p EXCEPT !.closedKey = p.hot, !.controlB = 102]
         [] g = "newRoles" -> [r EXCEPT !.scope.manifest = @ + 1, !.scope.release = @ + 1, !.active = FALSE]
         [] g \in (Changes \ {"newRoles"}) ->
             [r EXCEPT !.epoch = IF g \in EpochChanges THEN @ + 1 ELSE @,
                       !.hot = IF g \in EpochChanges \/ g = "rotate" THEN @ + 1 ELSE @,
                       !.cold = IF g \in ColdChanges THEN @ + 1 ELSE @,
                       !.active = @ /\ g \notin EpochChanges]
         [] g = "omit" -> [r EXCEPT !.pin = 0, !.pinHash = 0, !.active = FALSE]
         [] g \in {"pin1","pin2","swap1","publishFresh"} ->
             LET n == CASE g = "publishFresh" -> p.watermark + 1 [] g = "pin2" -> 2 [] OTHER -> 1
             IN [r EXCEPT !.pin = n, !.pinHash = IF g = "swap1" THEN 2 ELSE 1,
                          !.watermark = n, !.active = (n > p.watermark \/ p.active)]
         [] OTHER -> r

Init == /\ s = Initial /\ prior = s /\ guard = "init" /\ depth = 0 /\ code = ""
Next == IF depth = MaxDepth THEN UNCHANGED vars
        ELSE \E g \in (IF depth = 0 THEN {"genesis"} ELSE Custody \cup Publication \cup Reliance) :
             /\ guard' = g /\ depth' = depth + 1 /\ prior' = s
             /\ code' = Decision(s, g) /\ s' = Advance(s, g, code')

ActorIdImmutable == depth = 0 \/ (s.actor = 41 /\ (depth = 1 \/ s.actor = prior.actor))
EpochMonotoneAndJustified ==
    /\ s.epoch >= prior.epoch
    /\ s.epoch > prior.epoch => (s.epoch = prior.epoch + 1 /\ code = "" /\
          (guard = "genesis" \/ (guard \in {"transfer","internal","recover","recoverReplace"} /\ s.hot # prior.hot)))
    /\ prior.ended => s = prior
RecoveryPolicyProtected ==
    /\ (prior.epoch > 0 /\ s.cold # prior.cold) =>
        (s.epoch = prior.epoch + 1 /\ guard \in {"transfer","recoverReplace"})
    /\ (s.ended /\ ~prior.ended) => guard = "retire"
RecoveryRequiresControlBreak ==
    (guard \in Recovery /\ s.epoch > prior.epoch) =>
        (prior.closedKey = prior.hot /\ prior.controlB = 102 /\ prior.controlB <= 104)
ScopedBreakIsolationAndHorizon ==
    (guard \in Queries /\ ~prior.ended /\ prior.rolling /\ prior.available) =>
         code = (IF guard = "H125" /\ prior.releaseB = 120 /\ prior.brokenRelease = prior.scope.release
                 THEN Closed ELSE "")
RollingCustodyAndUnavailableSafety ==
    /\ (guard = "reuse" /\ ~prior.ended) => (~s.rolling /\ code = Writer /\ s.script = prior.script)
    /\ (guard = "renew" /\ ~prior.ended) => (s.rolling /\ s.script # prior.script /\ s.available)
    /\ (guard = "proofGap" /\ ~prior.ended) => (~s.available /\ code = Missing /\ prior.cold = s.cold)
    /\ (guard \in Queries /\ (~s.rolling \/ ~s.available)) => code # ""
ManifestWatermarkMonotone ==
    /\ s.watermark >= prior.watermark /\ s.pin <= s.watermark
    /\ s.active => s.pin > 0 /\ s.pin = s.watermark
    /\ (s.epoch # prior.epoch \/ s.scope.manifest # prior.scope.manifest) => ~s.active
    /\ (s.active /\ ~prior.active) => s.pin > prior.watermark
    /\ (s.pin = prior.pin /\ s.pin # 0) => s.pinHash = prior.pinHash

\* SPEC-03 §12. A missing proof can suspend reliance, never erase a
\* confirmed break or replace the policy to which that break applies.
ProofGapPreservesClosures ==
    guard = "proofGap" =>
       /\ s.releaseB = prior.releaseB /\ s.brokenRelease = prior.brokenRelease
       /\ s.controlB = prior.controlB /\ s.closedKey = prior.closedKey

\* Projected Python calls

\* Each controller input is a whole ledger query. Recompute the registration
\* watermark, then check the successor and the requested role at E with B <= H.
RECURSIVE Pins(_,_,_,_,_)
Pins(updates,j,seq,hash,watermark) ==
    IF j > Len(updates) THEN [high |-> watermark, error |-> ""]
    ELSE LET u == updates[j]
             err == PinError(seq,hash,watermark,u.seq,u.hash)
         IN IF err # "" THEN [high |-> watermark,error |-> err]
            ELSE Pins(updates,j+1,u.seq,u.hash,IF u.seq = 0 THEN watermark ELSE u.seq)

Predict(p,x) ==
    LET a == x.base
        t == x.candidate
        pins == Pins(x.pins,1,0,"",0)
        \* These fixtures have at most one independent control or role break.
        b == x.publication
        change == ChangeError(t.epoch - a.epoch, t.hot # a.hot, t.cold # a.cold,
                       x.byCold, x.terminal, x.consent, x.acceptance,
                       Scoped("control",a.hot,b.role,b.policy,b.b,b.c,x.changeAt,x.changeAt))
        observed == b.b > 0 /\ b.b <= x.h
        end == x.terminal /\ x.byCold /\ change = Ended
        actor == IF x.changeAt <= x.e /\ ~end THEN t ELSE a
        proposed == IF end THEN <<x.retirement>> ELSE IF observed /\ change = "" THEN <<b>> ELSE <<>>
        additions == SelectSeq(proposed,LAMBDA f: f \notin {p.src[i] : i \in DOMAIN p.src})
        facts == p.src \o additions
        broken == \E i \in DOMAIN facts :
                    LET f == facts[i] IN f.actor = a.actor /\
                    Scoped(x.role,x.policy,f.role,f.policy,f.b,f.c,x.e,x.h)
        err == IF x.gap THEN Missing ELSE IF ~x.rolled THEN Writer
               ELSE IF pins.error # "" THEN pins.error
               ELSE IF change \notin {"",Ended} THEN change
               ELSE IF end /\ x.changeAt <= x.e THEN Ended
               ELSE IF broken THEN Closed ELSE ""
        value == IF err # "" THEN <<>> ELSE <<actor.actor,actor.epoch,actor.hot,actor.cold,actor.roles,pins.high>>
    IN [error |-> err, writes |-> additions, value |-> value]
=============================================================================
