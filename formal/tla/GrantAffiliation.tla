------------------------- MODULE GrantAffiliation -------------------------
EXTENDS Naturals, FiniteSets, Sequences
CONSTANTS MaxDepth, Fault
VARIABLES s, prior, guard, depth, code
vars == <<s, prior, guard, depth, code>>

\* SPEC-02 §6.2 v2. These six (disjoint) observations come before the
\* depth, recovery-boundary and per-invocation reservation checks.
FrameCase(spent, witness, issuer, valid, same) ==
    IF ~spent THEN 1 ELSE IF ~witness THEN 2 ELSE IF issuer THEN 3
    ELSE IF ~valid THEN 4 ELSE IF ~same THEN 5 ELSE 6
Single(c, deep, newer, held, sameRequest, revoked) ==
    IF revoked THEN "GRANT_CLOSED"
    ELSE IF c \in {1,2} THEN "SEAL_UNAVAILABLE"
    ELSE IF c = 3 THEN "SEAL_SPENT"
    ELSE IF c = 4 THEN "CHAIN_FRAME_INVALID"
    ELSE IF c = 5 THEN IF held = "empty" THEN "SEAL_SPENT" ELSE "INVOKE_REPLAY"
    ELSE IF ~deep THEN "CHAIN_DEPTH_INSUFFICIENT"
    ELSE IF ~newer THEN "SEAL_SPENT"
    ELSE IF held = "uncertain" /\ sameRequest THEN "UNCERTAIN"
    ELSE IF held = "terminal" /\ Fault = "TerminalSpent" THEN "SEAL_SPENT"
    ELSE IF held # "empty" THEN "INVOKE_REPLAY" ELSE ""

\* Each grant refers to the recipient's exact entry and statement. A
\* changed authentication path does not enter either logical ID.
Enrollment(id) == [member |-> id, reciprocal |-> id+10, expected |-> id,
                   members |-> TRUE, certs |-> TRUE, required |-> {"vet"},
                   orgRoles |-> {"vet","staff"}, personalRoles |-> {"vet","reader"}, revoked |-> FALSE]
Bilateral(member, cert, bound, roles) ==
    member /\ bound /\ ((cert /\ roles) \/ Fault = "OneSided")
Eligible(e) ==
    Bilateral(e.members, e.certs, e.member = e.expected /\ e.reciprocal = e.expected + 10,
              e.required \subseteq (e.orgRoles \cap e.personalRoles))
Live(e) == Eligible(e) /\ ~e.revoked
Rejoin(e) == [e EXCEPT !.member = @ + 2, !.reciprocal = @ + 2, !.members = TRUE, !.certs = TRUE,
                        !.expected = IF Fault = "Reenroll" /\ e.revoked THEN @ + 2 ELSE @,
                        !.revoked = IF Fault = "Reenroll" /\ e.revoked THEN FALSE ELSE @]
Intersect(left,right) == IF Fault = "ManagerUnion" THEN left \cup right ELSE left \cap right
BoundRow(row, total, pool, coins, opcode, signedId, stopped) ==
    row \in 1..2 /\ total <= pool /\ pool <= 5 /\ Cardinality(coins) = 5 /\
    opcode = 1 /\ signedId /\ ~stopped
Left == {"vet","assistant"}
Right == {"vet","admin"}
Initial(l) ==
    [lane |-> l, parent |-> Enrollment(1), child |-> Enrollment(2), path |-> 0,
     session |-> "idle", effects |-> 0, stopped |-> FALSE, granted |-> {},
     revoked |-> FALSE, held |-> "empty", consumed |-> 0, writes |-> <<>>]

Membership == {"parentRemoved","childRemoved","reenrollParent","reenrollChild","pathRefresh",
               "missingCert","missingRole","revokeParent","revokeChild","restorePath"}
Protected == {"open","extend","use"}
RowCalls == {"row1","row2","batch","overPool","collision","logicalId","stop","badOrdinal"}
Management == {"pair","wrongDirection","wrongLink","missingManager","secondManager"}
Attempts == {"unspent","unattributed","issuer","badFrame","different","shallow","boundary","matching","other"}
Kind(g) == FrameCase(g # "unspent", g # "unattributed", g = "issuer", g # "badFrame",
                     g \notin {"different","other"})
ValidRow(p,g) ==
    BoundRow(IF g = "badOrdinal" THEN 0 ELSE IF g = "row2" THEN 2 ELSE 1,
             IF g = "overPool" THEN 6 ELSE 4, 4,
             IF g = "collision" THEN {1,2,3,4} ELSE {1,2,3,4,5},
             IF g = "batch" THEN 2 ELSE 1, g # "logicalId", p.stopped)
Authorized(p) == Live(p.parent) /\ Live(p.child)
MayManage(g) ==
    LET subject == [direction |-> "subject", subject |-> 3, manager |-> IF g = "secondManager" THEN 5 ELSE 4,
                    id |-> 7]
        reply == [direction |-> IF g = "wrongDirection" THEN "subject" ELSE "manager",
                  subject |-> 3, manager |-> subject.manager, id |-> IF g = "wrongLink" THEN 8 ELSE 7]
    IN g # "missingManager" /\ subject.direction = "subject" /\ reply.direction = "manager" /\
       reply.subject = subject.subject /\ reply.manager = subject.manager /\ reply.id = subject.id
GrantCode(p,g) ==
    IF g = "close" THEN IF p.session = "open" THEN "" ELSE "SESSION_INVALID"
    ELSE IF g = "forgedClose" THEN "WIRE_SIGNATURE"
    ELSE IF ~Authorized(p) THEN IF p.parent.revoked \/ p.child.revoked THEN "GRANT_CLOSED" ELSE "AFFILIATION_INVALID"
    ELSE IF g = "open" THEN IF p.session = "idle" THEN "" ELSE "SESSION_INVALID"
    ELSE IF g \in {"extend","use"} THEN IF p.session = "open" THEN "" ELSE "SESSION_INVALID"
    ELSE IF g = "overPool" THEN "GRANT_CHILD_WIDER"
    ELSE IF p.stopped THEN "GRANT_ROW_STOPPED"
    ELSE IF ValidRow(p,g) THEN "" ELSE "GRANT_ROW_INVALID"

Decision(p,g) ==
    CASE g \in Attempts -> Single(Kind(g),g # "shallow",g # "boundary",p.held,g # "other",p.revoked)
      [] g \in Management -> IF MayManage(g) THEN "" ELSE "AFFILIATION_INVALID"
      [] g \in (Protected \cup (RowCalls \ {"stop"}) \cup {"close","forgedClose"}) -> GrantCode(p,g)
      [] OTHER -> ""
Advance(p,g,err) ==
    LET q == [p EXCEPT !.writes = <<>>]
    IN CASE g = "issuer" /\ ~p.revoked -> [q EXCEPT !.revoked = TRUE, !.writes = <<"grant-closure">>]
         [] g \in Attempts /\ (g # "issuer" \/ p.revoked) -> IF err = "" THEN [q EXCEPT !.held = "pending", !.consumed = @ + 1,
                                                         !.writes = <<"reservation">>] ELSE q
         [] g = "hold" -> [q EXCEPT !.held = "uncertain"]
         [] g = "settle" -> [q EXCEPT !.held = "terminal"]
         [] g = "parentRemoved" -> [q EXCEPT !.parent.members = FALSE]
         [] g = "childRemoved" -> [q EXCEPT !.child.members = FALSE]
         [] g = "missingCert" -> [q EXCEPT !.child.certs = FALSE]
         [] g = "missingRole" -> [q EXCEPT !.parent.personalRoles = {"reader"}]
         [] g = "pathRefresh" -> [q EXCEPT !.path = @ + 1]
         [] g = "restorePath" -> [q EXCEPT !.child.members = TRUE, !.parent.members = TRUE]
         [] g = "revokeParent" -> [q EXCEPT !.parent.revoked = TRUE]
         [] g = "revokeChild" -> [q EXCEPT !.child.revoked = TRUE]
         [] g = "reenrollParent" -> [q EXCEPT !.parent = Rejoin(@)]
         [] g = "reenrollChild" -> [q EXCEPT !.child = Rejoin(@)]
         [] g = "stop" -> [q EXCEPT !.stopped = TRUE]
         [] g \in Management -> [q EXCEPT !.granted = IF err = "" THEN Intersect(Left,Right) ELSE {}]
         [] OTHER ->
               IF err # "" THEN q
               ELSE IF g = "open" THEN [q EXCEPT !.session = "open"]
               ELSE IF g = "close" THEN [q EXCEPT !.session = "closed"]
               ELSE IF g = "extend" THEN q
               ELSE [q EXCEPT !.effects = @ + 1]

Actions(p) ==
    CASE p.lane = "single" -> Attempts \cup (IF p.held = "pending" THEN {"hold","settle"}
                           ELSE IF p.held = "uncertain" THEN {"settle"} ELSE {})
      [] p.lane = "manage" -> Management
      [] p.lane = "rows" -> RowCalls \cup {"revokeParent","revokeChild","reenrollParent"}
      [] OTHER -> Membership \cup Protected \cup {"close","forgedClose"}
Init == /\ s \in {Initial(l) : l \in {"single","affiliation","rows","manage"}}
        /\ prior = s /\ guard = "init" /\ depth = 0 /\ code = ""
Next == IF depth = MaxDepth THEN UNCHANGED vars
        ELSE \E g \in Actions(s) :
             /\ prior' = s /\ guard' = g /\ depth' = depth + 1
             /\ code' = Decision(s,g) /\ s' = Advance(s,g,code')

ValidProof(e) == e.members /\ e.certs /\ e.member = e.expected /\ e.reciprocal = e.expected + 10 /\
                 e.required \subseteq e.personalRoles /\ e.required \subseteq e.orgRoles /\ ~e.revoked
BilateralAffiliationRequired ==
    /\ (guard \in Protected \/ s.effects > prior.effects) /\ code = "" =>
          (ValidProof(prior.parent) /\ ValidProof(prior.child) /\ prior.parent.member # prior.child.member)
    /\ s.effects > prior.effects /\ s.lane = "rows" =>
          (guard \in {"row1","row2"} /\ ~prior.stopped)
    /\ guard = "pathRefresh" => (s.child = prior.child /\ s.parent = prior.parent)
AffiliationNonRevival ==
    /\ s.parent.expected = 1 /\ s.child.expected = 2
    /\ prior.parent.revoked => s.parent.revoked
    /\ prior.child.revoked => s.child.revoked
    /\ (s.parent.member # 1 \/ s.child.member # 2) => ~Authorized(s)
SingleUseSixCaseDisjoint ==
    /\ s.consumed <= 1
    /\ guard \in Attempts /\ ~prior.revoked =>
          /\ (Kind(guard) = 1) <=> (guard = "unspent")
          /\ (Kind(guard) = 2) <=> (guard = "unattributed")
          /\ (Kind(guard) = 3) <=> (guard = "issuer" /\ code = "SEAL_SPENT" /\ s.writes = <<"grant-closure">>)
          /\ (Kind(guard) = 4) <=> (guard = "badFrame" /\ code = "CHAIN_FRAME_INVALID")
          /\ (Kind(guard) = 5) <=> (guard \in {"different","other"} /\
                code = (IF prior.held = "empty" THEN "SEAL_SPENT" ELSE "INVOKE_REPLAY"))
          /\ (Kind(guard) = 6) <=> (guard \in {"shallow","matching","boundary"})
          /\ (code = "") <=> (guard = "matching" /\ prior.held = "empty")
          /\ guard \in {"unspent","unattributed"} => code = "SEAL_UNAVAILABLE"
          /\ guard = "boundary" => code = "SEAL_SPENT"
          /\ guard = "shallow" => code = "CHAIN_DEPTH_INSUFFICIENT"
          /\ guard # "issuer" /\ code # "" => s.writes = <<>>
PostRevocationCloseAllowed ==
    /\ guard = "close" /\ prior.session = "open" => (s.session = "closed" /\ code = "")
    /\ guard = "forgedClose" => (s.session = prior.session /\ code = "WIRE_SIGNATURE")
    /\ guard \in {"extend","use"} /\ ~Authorized(prior) => code # ""
ManagedByIntersectionOnly ==
    guard \in Management =>
      /\ s.granted = (IF guard \in {"pair","secondManager"} THEN {"vet"} ELSE {})
      /\ s.effects = prior.effects /\ s.session = prior.session

\* SPEC-02 §6.2.1 and SPEC-06 §10. A terminal retry is a replay.
\* Check the code as well as the absence of a new journal entry or effect.
TerminalSingleUseReplay ==
    guard = "matching" /\ prior.held = "terminal" /\ ~prior.revoked =>
        (code = "INVOKE_REPLAY" /\ s = prior /\ s.writes = <<>>)

\* Projected Python calls

Journal == INSTANCE FencedJournal
AsSet(seq) == {seq[i] : i \in DOMAIN seq}
Affiliation(src, ref) ==
    IF ~ref.required THEN Journal!NoWrite("")
    ELSE IF ~ref.supplied THEN Journal!NoWrite("AFFILIATION_UNAVAILABLE")
    ELSE IF Journal!Stopped(src,ref.gid) THEN Journal!NoWrite("GRANT_CLOSED")
    ELSE IF ~ref.signature THEN Journal!NoWrite("WIRE_SIGNATURE")
    ELSE IF ~ref.cert.present THEN Journal!NoWrite("AFFILIATION_UNAVAILABLE")
    ELSE IF ~ref.cert.current THEN Journal!NoWrite("MANIFEST_MISMATCH")
    ELSE IF ~Bilateral(ref.member,ref.cert.selected,
              ref.same /\ ref.expectedMember = ref.actualMember /\ ref.actualMember = ref.linkedMember /\
                ref.expectedStatement = ref.actualStatement,
              AsSet(ref.requiredRoles) \subseteq (AsSet(ref.orgRoles) \cap AsSet(ref.personalRoles)))
         THEN Journal!NoWrite("AFFILIATION_INVALID")
    ELSE IF ref.spentAt > 0 THEN Journal!CloseGrant(ref.gid,"affiliation_revoked",ref.spentAt,ref.spentBy)
    ELSE Journal!NoWrite("")

UseSeal(src,x) ==
    LET c == FrameCase(x.spent,x.selector,x.issuer,x.validFrame,x.same)
        holds == SelectSeq(src,LAMBDA row: row[1] = "reservation" /\ row[3] = x.gid)
        results == Journal!Find(src,"settlement",x.iid)
        phase == IF holds = <<>> THEN "empty" ELSE IF results = <<>> THEN "pending"
                 ELSE IF results[Len(results)][7] THEN "terminal" ELSE "uncertain"
        limit == Journal!Filtered(src,"recovery")
        boundary == IF limit = <<>> THEN 0 ELSE limit[Len(limit)][2]
        deep == x.spentAt # 0 /\ x.tip+1 >= x.spentAt+x.minimum /\ x.tip+1 >= x.spentAt+x.depthNeeded
        err == Single(c, deep, x.spentAt > boundary, phase,
                      holds # <<>> /\ holds[1][2] = x.iid, Journal!Stopped(src,x.gid))
    IN IF err = "" THEN Journal!Reserve(x)
       ELSE IF c = 3 /\ err = "SEAL_SPENT" THEN Journal!CloseGrant(x.gid,"grant_seal_spent",x.spentAt,x.spentBy)
       ELSE Journal!NoWrite(err)

Managed(src,x) ==
    IF ~x.firstProof.present \/ ~x.secondProof.present THEN Journal!NoWrite("MANIFEST_UNAVAILABLE")
    ELSE IF ~x.firstProof.current \/ ~x.secondProof.current \/ ~x.firstProof.selected \/ ~x.secondProof.selected
         THEN Journal!NoWrite("MANIFEST_MISMATCH")
    ELSE IF x.subject # "subject" \/ x.manager # "manager" \/ ~x.reverse \/ x.link # x.firstId
         THEN Journal!NoWrite("AFFILIATION_INVALID")
    ELSE LET roles == Intersect(AsSet(x.left),AsSet(x.right))
             heads == <<<<"statement-head",x.firstId,x.actor,x.firstSeq>>,
                        <<"statement-head",x.secondId,x.peer,x.secondSeq>>>>
         IN Journal!Result("",SelectSeq(heads,LAMBDA item: item \notin AsSet(src)),
                             SelectSeq(x.left,LAMBDA tag: tag \in roles))
RowError(x) ==
    IF ~x.delegated THEN ""
    ELSE LET total == x.amounts[1] + x.amounts[2]
         IN IF total > x.pool THEN "GRANT_CHILD_WIDER"
            ELSE IF x.stopped THEN "GRANT_ROW_STOPPED"
            ELSE IF ~BoundRow(x.ordinal,total,x.pool,AsSet(x.coins),x.anchor,x.binds /\ x.correctCoin,x.stopped)
                 THEN "GRANT_ROW_INVALID" ELSE ""
Predict(p,x) ==
    CASE x.operation = "restart" -> Journal!NoWrite("")
      [] x.operation = "append" -> Journal!Write(<<"recovery",x.boundary,x.newToken>>)
      [] x.operation = "verify_statement_v2" -> Managed(p.src,x)
      [] x.operation = "settle_invocation_v2" -> Journal!Reconcile(p.src,x)
      [] x.operation \in {"verify_session_open_v2","verify_session_use_v2"} ->
           LET auth == Affiliation(p.src,x.member)
           IN IF x.command = "close" \/ auth.error = "" THEN Journal!Session(p.src,x) ELSE auth
      [] x.operation = "admit_and_reserve_v2" ->
           IF x.single THEN UseSeal(p.src,x) ELSE
           LET parent == Affiliation(p.src,x.parent)
               child == Affiliation(p.src,x.member)
               row == RowError(x)
           IN IF parent.error # "" THEN parent
              ELSE IF child.error # "" THEN child
              ELSE IF row # "" THEN Journal!NoWrite(row) ELSE Journal!ReserveOnce(p.src,x)
=============================================================================
