---------------------------- MODULE LogHandover ----------------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS MaxDepth, Fault
VARIABLES s, prior, guard, depth, code
vars == <<s, prior, guard, depth, code>>
Closed == "CRED_ISSUER_CLOSED"
Compromised == "LOG_COMPROMISED"
Deny == "ARTIFACT_POLICY_DENIED"
Gap == "SEAL_UNAVAILABLE"

\* SPEC-02 §10, SPEC-05 §§12–15. Only the authenticated prefix enters path.
\* A smaller rank denotes a name publication, then ascending standalone txid.
Fact(id, c, b, rank) == [id |-> id, c |-> c, b |-> b, rank |-> rank,
                          actor |-> "N", role |-> "notary", log |-> "L0"]
Earlier(a, b) == a.b < b.b \/ (a.b = b.b /\ a.rank < b.rank)
Keep(fs) == {f \in fs : ~(\E other \in fs : f.id = other.id /\ Earlier(other, f))}
Matching(fs, actor, role, path, h, horizon) ==
    {f \in fs : f.actor = actor /\ f.role = role /\ f.log \in path /\ f.b <= horizon /\ f.c <= h}
Frozen(fs, actor, role, path, h, horizon) ==
    IF Fault = "MixFreezes" THEN (\E a \in fs : a.b <= horizon) /\
         (\E b \in fs : b.c <= h /\ b.actor = actor /\ b.role = role /\ b.log \in path)
    ELSE Matching(fs,actor,role,path,h,horizon) # {}

\* An authenticated veto is independent of the act's own key. Revocation
\* in the status map is reversible. A spent seal survives reinstatement.
Status(rel, act, target, spent, attributed, allow) ==
    IF target /\ (Fault # "MaskVeto" \/ act = "clear") THEN Deny
    ELSE IF spent THEN IF attributed THEN "CRED_REVOKED_FOR_CAUSE" ELSE "SEAL_SPENT"
    ELSE IF "missing" \in {rel,act} THEN Gap
    ELSE IF "revoked" \in {rel,act} \/ ("reinstated" \in {rel,act} /\ ~allow)
         THEN "LOG_ENTRY_REVOKED" ELSE ""

\* A controller packet authenticates the issuer. A linked prior can then
\* prove a spend and a freeze, and a checkpoint can establish the matching
\* lineage or an equivocation. Facts only grow within a single observation.
NoFacts == [facts |-> {}, item_closures |-> {}, observed_freezes |-> {},
            log_freezes |-> {}, compromised_logs |-> {}]
Collect(x, packet) ==
    CASE packet = "controller" -> [x EXCEPT !.facts = @ \cup {"issuer"}]
      [] packet = "prior" ->
          IF "issuer" \in x.facts THEN
              [x EXCEPT !.item_closures = @ \cup {"act1"}, !.observed_freezes = @ \cup {"F1"}]
          ELSE x
      [] OTHER -> [x EXCEPT !.log_freezes = @ \cup x.observed_freezes,
                           !.compromised_logs = IF "issuer" \in x.facts THEN @ \cup {"other"} ELSE @]
Pass(x, order) == Collect(Collect(Collect(x, order[1]), order[2]), order[3])
Stable(order) ==
    LET first == Pass(NoFacts,order)
    IN IF Fault = "FirstPacket" THEN first ELSE Pass(Pass(first,order),order)
Packets == {"controller","prior","checkpoint"}
Orders == {<<a,b,c>> : a \in Packets, b \in Packets, c \in Packets}
Permutations == {o \in Orders : {o[1],o[2],o[3]} = Packets}

F1 == Fact("F1",105,108,2)
F2 == Fact("F2",104,109,2)
Candidates(g) ==
    CASE g = "both" -> {F1,F2}
      [] g = "earlier" -> {F1}
      [] g = "later" -> {Fact("F1",105,109,2)}
      [] g = "sameHeight" -> {Fact("F1",105,108,1)}
      [] OTHER -> {}
FreezeCalls == {"both","earlier","later","sameHeight","restart","past104","past107","after104",
                "preBreak","unlinked","otherRole","otherActor","otherLog","descendant"}
Reads == FreezeCalls \ {"both","earlier","later","sameHeight","restart"}
Path(g) == CASE g = "unlinked" -> {} [] g = "otherLog" -> {"L2"}
             [] g = "descendant" -> {"L0","L1"} [] OTHER -> {"L0"}
Height(g) == IF g \in {"past104","after104"} THEN 104 ELSE 107
H(g) == CASE g = "preBreak" -> 107 [] g \in {"past104","past107"} -> 108 [] OTHER -> 110
Actor(g) == IF g = "otherActor" THEN "U" ELSE "N"
Role(g) == IF g = "otherRole" THEN "release" ELSE "notary"

Init ==
    /\ s \in { [lane |-> l, seq |-> 1, count |-> 2, batch |-> 2, leaves |-> 0, path |-> {"L0"},
                 compromised |-> FALSE, frozen |-> {}, history |-> {}, writes |-> <<>>,
                 spent |-> FALSE, attributed |-> FALSE, act |-> "clear", rel |-> "clear", target |-> FALSE,
                 order |-> o, closure |-> NoFacts] :
                  l \in {"history","freeze","status","packets"}, o \in Permutations }
    /\ prior = s /\ depth = 0 /\ guard = "init" /\ code = ""
HistoryCalls == {"heartbeat","append","handover","missingLink","anchorHit","anchorMiss","equivocate","restore"}
StatusCalls == {"actRevoked","relRevoked","missingAct","targetVeto","liftVeto","reinstate",
                "noReinstatement","spend","attribute","read"}
Actions(l) == CASE l = "history" -> HistoryCalls [] l = "freeze" -> FreezeCalls
                [] l = "status" -> StatusCalls [] OTHER -> {"union"}

HistoryStep(p,g) ==
    IF p.compromised THEN [p EXCEPT !.writes = <<>>]
    ELSE CASE g = "equivocate" -> [p EXCEPT !.compromised = TRUE, !.writes = <<"log-compromised">>]
           [] g = "handover" /\ "L1" \notin p.path ->
                 [p EXCEPT !.seq = 1, !.leaves = 0, !.path = @ \cup {"L1"}, !.count = 1, !.batch = 1,
                           !.writes = <<"log-head">>]
           [] g \in {"heartbeat","append"} ->
                LET k == IF g = "heartbeat" THEN 0 ELSE 2
                IN [p EXCEPT !.seq = @ + 1, !.leaves = p.seq, !.batch = k, !.count = @ + k,
                             !.writes = <<"log-head">>]
           [] OTHER -> [p EXCEPT !.writes = <<>>]

StatusStep(p,g) ==
    [p EXCEPT !.spent = @ \/ g \in {"spend","attribute"}, !.attributed = @ \/ g = "attribute",
              !.target = IF g = "targetVeto" THEN TRUE ELSE IF g = "liftVeto" THEN FALSE ELSE @,
              !.act = CASE g = "missingAct" -> "missing" [] g = "actRevoked" -> "revoked"
                        [] g = "reinstate" -> "reinstated" [] OTHER -> @,
              !.rel = IF g = "relRevoked" THEN "revoked" ELSE @]
FreezeStep(p,g) ==
    LET new == IF Fault = "FirstMatch" /\ g = "both" THEN {F2} ELSE Candidates(g)
        changed == IF Fault = "FirstPublication"
                   THEN {f \in new : f.id \notin {b.id : b \in p.frozen}}
                   ELSE new
        fs == Keep(p.frozen \cup changed)
        \* Append improved rows only. Reopening reconstructs the per-ID minimum.
        add == fs \ p.frozen
    IN [p EXCEPT !.frozen = IF g = "restart" THEN Keep(p.history) ELSE fs,
                 !.history = @ \cup add, !.writes = [i \in 1..Cardinality(add) |-> "log-freeze"]]

Advance(p,g) ==
    CASE p.lane = "history" -> HistoryStep(p,g)
      [] p.lane = "freeze" -> FreezeStep(p,g)
      [] p.lane = "status" ->
           IF Fault = "IgnoreActRevocation" /\ g = "actRevoked" THEN [p EXCEPT !.act = "clear"]
           ELSE StatusStep(p,g)
      [] OTHER -> [p EXCEPT !.closure = Stable(p.order)]
Result(x,g) ==
    CASE x.lane = "history" ->
           IF x.compromised THEN Compromised ELSE IF g \in {"missingLink","anchorMiss"} THEN "CHAIN_FRAME_INVALID" ELSE ""
      [] x.lane = "freeze" ->
           IF g = "unlinked" THEN "CHAIN_FRAME_INVALID"
           ELSE IF Frozen(x.frozen,Actor(g),Role(g),Path(g),Height(g),H(g)) THEN Closed ELSE ""
      [] x.lane = "status" -> Status(x.rel,x.act,x.target,x.spent,x.attributed,g # "noReinstatement")
      [] OTHER -> IF x.closure.log_freezes # {} THEN Closed ELSE ""
Limit(l) == IF l = "packets" THEN 1 ELSE MaxDepth
Next ==
    IF depth = Limit(s.lane) THEN UNCHANGED vars
    ELSE \E g \in Actions(s.lane) :
        /\ depth' = depth + 1 /\ prior' = s /\ guard' = g
        /\ s' = Advance(s,g) /\ code' = Result(s',g)

SeqPositiveAndCumulativeMonotone ==
    /\ s.seq >= 1 /\ s.leaves = s.seq - 1 /\ s.batch \in Nat /\ s.count >= s.batch
    /\ s.seq > prior.seq => (s.seq = prior.seq + 1 /\ s.count = prior.count + s.batch)
    /\ s.path = prior.path => s.count >= prior.count
    /\ s.path # prior.path => (guard = "handover" /\ s.seq = 1 /\ s.count = s.batch)
    /\ guard \in {"missingLink","anchorMiss"} => (s.path = prior.path /\ code # "")
    /\ code # "" => "log-head" \notin {s.writes[i] : i \in DOMAIN s.writes}
EquivocationIrreversible ==
    /\ prior.compromised => (s.compromised /\ code = Compromised /\ s.writes = <<>>)
    /\ guard = "equivocate" /\ ~prior.compromised => (s.compromised /\ s.writes = <<"log-compromised">>)
IndependentFreezeIDsAndLineageScope ==
    s.lane = "freeze" /\ depth > 0 =>
        /\ s.frozen = Keep(s.history)
        /\ {f.id : f \in s.frozen} = {f.id : f \in prior.frozen \cup Candidates(guard)}
        /\ \A a \in s.frozen, b \in s.history \cup Candidates(guard) : a.id = b.id => ~Earlier(b,a)
        /\ guard \in Reads => s.writes = <<>>
        /\ (code = Closed) <=>
            (\E f \in s.history : f.b <= H(guard) /\ f.c <= Height(guard) /\
                  f.log \in Path(guard) /\ f.actor = Actor(guard) /\ f.role = Role(guard))
IndependentVetoNoMasking == s.target => code = Deny
PermanentClosureDominatesReversible ==
    /\ prior.spent => s.spent
    /\ prior.attributed => s.attributed
    /\ s.spent /\ ~s.target => code = (IF s.attributed THEN "CRED_REVOKED_FOR_CAUSE" ELSE "SEAL_SPENT")
CrossPacketOrderInvariance ==
    guard = "union" => (s.closure = Pass(s.closure, s.order) /\ code = Closed /\
                        s.closure = Stable(<<"controller","prior","checkpoint">>) /\
                        s.closure.item_closures = {"act1"} /\ s.closure.compromised_logs = {"other"})

\* SPEC-05 §13. Require both the state change and the resulting
\* item verdict. A permanent spend or target veto has its own precedence.
ActRevocationEnforced ==
    /\ guard = "actRevoked" => (s.act = "revoked" /\ s.writes = <<>>)
    /\ s.act = "revoked" /\ s.rel = "clear" /\ ~s.spent /\ ~s.target => code = "LOG_ENTRY_REVOKED"
    /\ guard = "reinstate" /\ s.rel = "clear" /\ ~s.spent /\ ~s.target =>
          (s.act = "reinstated" /\ code = "" /\ s.writes = <<>>)

\* Projected Python calls

\* All decisions below consume only the request projection and the predicted
\* prefix. The paths include packet-local checkpoints, even on refusal.
AsSet(q) == {q[i] : i \in DOMAIN q}
Tip(q) == q[Len(q)]
Active(x) == x.clock[1] = x.tip /\ x.clock[2] = x.tip
ByKind(rows,k) == SelectSeq(rows,LAMBDA e: e[1] = k)
AsFact(row,x) == [id |-> row[2], log |-> row[3], actor |-> row[4], role |-> row[5],
                   b |-> row[6], c |-> row[7], tx |-> row[8], policy |-> "",
                   rank |-> CHOOSE i \in DOMAIN x.ranks : x.ranks[i] = row[8]]
FreezeRow(f) == <<"log-freeze",f.id,f.log,f.actor,f.role,f.b,f.c,f.tx>>
Lineage(path,i) == {path[k].log : k \in 1..i}
Linked(prev,cp) == /\ prev.tx = cp.prevTx /\ prev.actor = cp.actor /\ prev.role = cp.role
                    /\ IF prev.log = cp.log THEN ~prev.terminal
                       ELSE prev.terminal /\ prev.ident = cp.link /\ prev.log = cp.predecessor /\
                            prev.denial = cp.priorRoot /\ cp.seq = 1
Prefix(path,i) == \A j \in 2..i: Linked(path[j-1],path[j])
BadSequence(path) ==
    \E i \in DOMAIN path :
       LET cp == path[i]
       IN IF i = 1 \/ cp.seq = 1 THEN cp.count # cp.batch
          ELSE LET prev == path[i-1]
               IN cp.seq # prev.seq + 1 \/ cp.count # prev.count + cp.batch \/ cp.prevId # prev.sid
Affected(f,path,horizon) ==
    \E i \in DOMAIN path :
        LET cp == path[i] IN Prefix(path,i) /\
             Frozen({f},cp.actor,cp.role,Lineage(path,i),cp.at,horizon)
Applicable(fs,x) == {f \in fs : \E path \in AsSet(x.paths) : Affected(f,path,x.clock[2])}
CheckpointRow(cp) == <<"log-head",cp.log,cp.seq,cp.sid,cp.tx>>
Provisional(p,x) ==
    SelectSeq([i \in DOMAIN x.paths |-> CheckpointRow(Tip(x.paths[i]))], LAMBDA h: h \notin AsSet(p.src))

\* Compare every publication of an ID with the prior journal winner. Two
\* independent IDs are never collapsed into a synthetic cutoff/horizon.
FreezeDelta(x,prev,now) ==
    LET additions == SelectSeq(x.freezes,LAMBDA f: f \in (now \ prev))
    IN [i \in DOMAIN additions |-> FreezeRow(additions[i])]
RoleRow(f) == <<"controller-closure",<<<<f.id,f.b,f.c>>>> >>
RoleApplies(x,f) == f.actor = x.releaseActor /\ f.role = "release" /\ f.policy = x.releasePolicy /\
                    f.b <= x.clock[2] /\ f.c <= x.releaseAt

SpendAt(x) == x.spend.at > 0 /\ x.spend.at <= x.clock[1]
HasDoc(x) == x.spend.document # ""
Cause(x) == HasDoc(x) /\ x.spend.subject = x.spend.id /\ x.spend.document = x.spend.commitment
PriorSpend(p,x) == SelectSeq(p.src,LAMBDA e: e[1] = "item-withdrawal" /\ e[2] = x.spend.id)
Attributed(p,x) == Cause(x) \/ (\E e \in AsSet(PriorSpend(p,x)): e[4])
SpendDelta(p,x) ==
    LET w == x.spend
        old == PriorSpend(p,x)
    IN IF SpendAt(x) /\ (old = <<>> \/ (Cause(x) /\ ~Tip(old)[4])) THEN
          <<<<"item-withdrawal",w.id,w.at,Cause(x),w.tx,IF Cause(x) THEN w.document ELSE "">>>>
       ELSE <<>>
Adverse(p,x,prev,now) ==
    LET roles == SelectSeq(x.roles,LAMBDA f: f.b <= x.clock[2] /\ RoleRow(f) \notin AsSet(p.src))
        fraud == SelectSeq(x.paths,LAMBDA path: BadSequence(path))
        rows == [i \in DOMAIN fraud |-> <<"log-compromised",Tip(fraud[i]).log,"invalid_checkpoint_chain">>]
    IN [i \in DOMAIN roles |-> RoleRow(roles[i])] \o FreezeDelta(x,prev,now) \o SpendDelta(p,x)
       \o SelectSeq(rows,LAMBDA item: item \notin AsSet(p.src))

Denied(status,allow) == status = "revoked" \/ (status = "reinstated" /\ ~allow)
Rejected(x,item,now) == \E path \in AsSet(x.paths): Tip(path).tx = item.tx /\
                         (~Prefix(path,Len(path)) \/ (\E f \in now: Affected(f,path,x.clock[2])))
Show(p,x,item) ==
    LET spent == item.id = x.spend.id /\ SpendAt(x)
        cause == spent /\ Attributed(p,x)
        status == IF spent THEN IF cause THEN "revoked_for_cause" ELSE "seal_spent"
                  ELSE IF item.merged = "missing" THEN "unavailable"
                  ELSE IF Denied(item.merged,x.allow) THEN "log_revoked" ELSE "none"
    IN <<item.id,status,cause>>
Visible(p,x,now) ==
    LET selected == SelectSeq(x.items,LAMBDA a: ~Rejected(x,a,now))
    IN [i \in DOMAIN selected |-> Show(p,x,selected[i])]
Coverage(x,err) ==
    IF err # "" THEN IF x.required > 0 /\ err = Closed THEN "incomplete" ELSE ""
    ELSE IF x.transparent /\ x.required > 0 THEN "complete"
    ELSE IF x.items = <<>> THEN "none" ELSE "presented_only"

PinMiss(x) ==
    LET first == IF x.tea = <<>> THEN <<>> ELSE x.paths[1][1]
    IN x.tea # <<>> /\ x.tea # <<first.log,first.seq,first.tx,first.sid>>
HeadView(x,cp) ==
    LET gap == \E a \in AsSet(x.items): a.tx = cp.tx /\ a.merged = "missing"
    IN <<cp.log,cp.seq,cp.batch,cp.count,cp.at,~gap>>
PublicHeads(x,now) ==
    LET paths == [i \in DOMAIN x.order |-> x.paths[x.order[i]]]
        keep == SelectSeq(paths,LAMBDA path: Prefix(path,Len(path)) /\ ~BadSequence(path) /\
                               ~(\E f \in now: Affected(f,path,x.clock[2])))
    IN IF ~x.enabled \/ PinMiss(x) THEN <<>>
       ELSE [i \in DOMAIN keep |-> HeadView(x,Tip(keep[i]))]

DecideLog(p,x,now) ==
    LET veto == \E st \in AsSet(x.targets) : Denied(st,x.allow)
        item == IF \E a \in AsSet(x.items): a.raw = "missing" THEN "missing"
                ELSE IF \E a \in AsSet(x.items): Denied(a.raw,x.allow) THEN "revoked" ELSE "clear"
    IN IF ~x.enabled THEN "ACTION_UNSUPPORTED"
       ELSE IF PinMiss(x) \/ (\E path \in AsSet(x.paths): ~Prefix(path,Len(path))) THEN "CHAIN_FRAME_INVALID"
       ELSE IF (\E path \in AsSet(x.paths): BadSequence(path)) THEN Compromised
       ELSE IF now # {} \/ (\E f \in AsSet(x.roles) : RoleApplies(x,f)) THEN Closed
       ELSE IF SpendAt(x) /\ HasDoc(x) /\ ~Cause(x) THEN "CHAIN_FRAME_INVALID"
       ELSE Status(x.rel, IF x.strict THEN item ELSE "clear",veto, x.strict /\ SpendAt(x),
                   Attributed(p,x),x.allow)
Predict(p,x) ==
    LET prev == Keep({AsFact(r,x):r \in AsSet(ByKind(p.src,"log-freeze"))})
        now == Applicable(Keep(prev \cup AsSet(x.freezes)),x)
        err == DecideLog(p,x,now)
        writes == IF ~x.enabled \/ ~Active(x) THEN <<>>
                  ELSE IF err = "" THEN Provisional(p,x) ELSE Adverse(p,x,prev,now)
    IN [error |-> err, writes |-> writes, value |-> <<Coverage(x,err),Visible(p,x,now),PublicHeads(x,now)>>]
=============================================================================
