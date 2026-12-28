--------------------------- MODULE FencedJournal ---------------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANTS MaxDepth, Fault
VARIABLES s, prior, guard, depth, code
vars == <<s, prior, guard, depth, code>>

\* SPEC-06 §§6,11,13,14 and SPEC-07 §8. An injective sequence is the
\* abstract hash of a prefix. Each log has a separate external witness.
EmptyStore == [disk |-> <<>>, visible |-> <<>>, pos |-> 0, commitment |-> <<>>,
               writeToken |-> 1, writer |-> 1]
Behind(j) == Len(j.disk) = j.pos + 1
Valid(j) == /\ Len(j.disk) \in j.pos..(j.pos+1)
            /\ j.commitment = SubSeq(j.disk, 1, j.pos)
            /\ j.visible = j.commitment /\ j.pos = Len(j.visible)
Stage(j, k) == [j EXCEPT !.disk = Append(@, k)]
Win(j) == [j EXCEPT !.pos = @ + 1, !.commitment = j.disk, !.visible = j.disk]
CAS(j, k) == IF j.writer = j.writeToken /\ j.disk = j.commitment THEN Win(Stage(j,k)) ELSE j
Extend(now, old, fresh) == (now < old \/ Fault = "ExtendExpired") /\ old < fresh
CanAppend(enabled) == enabled \/ Fault = "SkipModule"
CanPublish(winner, retained) == retained /\ (winner \/ Fault = "PublishLostCAS")
SettleOK(held, used, returned, uncertain) ==
    used + returned = held /\ (~uncertain \/ returned = 0)
Retry(phase, same) == IF phase = "uncertain" /\ same THEN "UNCERTAIN" ELSE "INVOKE_REPLAY"

Accounts == {"own","row","session"}
Violations == {"unauthenticated","disabled","proofGap","history","durable","mixed","staleWriter"}
Adverse == <<"log-freeze","controller-closure","item-withdrawal","log-compromised">>
Initial(l) == [lane |-> l, src |-> EmptyStore, dst |-> EmptyStore, phase |-> "empty", effects |-> 0,
               original |-> 0, charge |-> <<0,0>>, credit |-> 0, nowBucket |-> 1,
               expires |-> 0, enabled |-> TRUE, crashes |-> 0, nonce |-> FALSE,
               prefix |-> <<>>, privateBytes |-> <<>>, fence |-> <<>>, published |-> <<>>,
               lost |-> FALSE, active |-> FALSE, outstanding |-> FALSE, settlements |-> 0]

\* Disjoint lanes keep the state spaces small. A row uses row 1, a session
\* uses its own ID. Bucket 2 is never an alias for the original bucket.
MeterActions(p) ==
    CASE p.phase = "empty" -> {"reserve","earlyEffect"}
      [] p.phase = "held" -> {"effect","pendingRetry","otherRetry"}
      [] p.phase = "ran" -> {"uncertain","releaseEarly","final","refuse"}
      [] p.phase = "uncertain" -> {"sameRetry","otherRetry","uncertainAgain","reconcile","refuse"}
      [] OTHER -> {"duplicateFinal","conflict"}
MailActions(p) ==
    CASE p.phase = "empty" -> {"sourceReserve"}
      [] p.phase = "pending" -> {"stageMigration"}
      [] p.phase = "staged" -> {"retain","earlyActivate"}
      [] p.phase = "saved" -> {"winFence","loseFence","earlyPublish"}
      [] p.lost -> {"loserPublish"}
      [] p.fence # <<>> ->
          {"sourceBlocked","settleOutstanding","conflictingActivate"}
          \cup (IF p.crashes = 0 THEN {"sourceCrash"} ELSE {})
          \cup (IF p.published = <<>> THEN {"publish","earlyActivate"}
                ELSE IF p.active THEN {"duplicateActivate"} ELSE {"activate"})
      [] OTHER -> {"sourceBlocked"}
SessionActions(p) ==
    CASE p.phase = "empty" -> {"open"}
      [] p.phase = "closed" -> {"reuseClosed"}
      [] OTHER -> {"lastSecond","atExpiry","shorter","close","use","reopenDisabled","replayAtExpiry"}
Actions(p) ==
    CASE p.lane \in Accounts -> MeterActions(p) \cup
             (IF p.phase # "empty" THEN {"window","restart"} ELSE {})
      [] p.lane = "mail" -> MailActions(p)
      [] p.lane = "sessionTime" -> SessionActions(p)
      [] p.lane = "wal" ->
          IF p.phase = "empty" THEN {"stageTail","gap","badTail"}
          ELSE IF Behind(p.src) THEN {"crash","finishWAL","fenceWriter"} ELSE {"replayPrefix"}
      [] OTHER -> Violations

Allowed(p, g) ==
    IF Fault = "AcceptConflict" /\ g = "conflictingActivate" /\ p.active THEN ""
    ELSE CASE g = "earlyEffect" -> "INVOKE_REPLAY"
      [] g \in {"otherRetry","sameRetry","pendingRetry"} -> Retry(p.phase,g # "otherRetry")
      [] g = "conflict" -> "INVOKE_REPLAY"
      [] g = "releaseEarly" -> IF SettleOK(3,2,1,TRUE) THEN "" ELSE "WIRE_INTEGER"
      [] g = "gap" \/ g = "badTail" -> "JOURNAL_LOST"
      [] g = "staleWriter" \/ (g = "finishWAL" /\ p.src.writer # p.src.writeToken) -> "JOURNAL_FENCED"
      [] g = "earlyPublish" -> "SERVICE_MIGRATION_INVALID"
      [] g = "loserPublish" ->
           IF CanPublish(p.fence # <<>>, p.privateBytes # <<>>) THEN "" ELSE "SERVICE_MIGRATION_INVALID"
      [] g = "loseFence" -> "JOURNAL_FENCED"
      [] g \in {"conflictingActivate","sourceBlocked","earlyActivate"} -> "SERVICE_MIGRATION_INVALID"
      [] g = "disabled" -> IF CanAppend(FALSE) THEN "" ELSE "ACTION_UNSUPPORTED"
      [] g = "unauthenticated" -> "WIRE_SIGNATURE"
      [] g = "proofGap" -> "SEAL_UNAVAILABLE"
      [] g = "durable" \/ g = "mixed" -> "CRED_ISSUER_CLOSED"
      [] g = "replayAtExpiry" ->
           IF Extend(p.expires,p.expires,p.expires+1) THEN "" ELSE "JOURNAL_LOST"
      [] g \in {"lastSecond","atExpiry","shorter","use","close","reuseClosed"} ->
          IF ~CanAppend(p.enabled) THEN "ACTION_UNSUPPORTED"
          ELSE IF p.phase = "closed" \/ (g = "use" /\ p.nonce) THEN "SESSION_INVALID"
          ELSE IF g \in {"use","close"} THEN ""
          ELSE IF Extend(IF g = "atExpiry" THEN p.expires ELSE p.expires-1,
                         p.expires, IF g = "shorter" THEN p.expires-1 ELSE p.expires+1) THEN ""
          ELSE "SESSION_INVALID"
      [] OTHER -> ""

MeterStep(p,g) ==
    CASE g = "reserve" -> [p EXCEPT !.src = CAS(@, "reservation"), !.phase = "held",
                                    !.original = p.nowBucket, !.charge[p.nowBucket] = 3]
      [] g = "effect" -> [p EXCEPT !.effects = @ + 1, !.phase = "ran"]
      [] g = "uncertain" -> [p EXCEPT !.src = CAS(@,"uncertain"), !.phase = "uncertain"]
      [] g = "window" -> [p EXCEPT !.nowBucket = 2]
      [] g \in {"final","reconcile","refuse"} ->
            LET give == IF g = "refuse" THEN 3 ELSE 1
            IN [p EXCEPT !.src = CAS(@, "settlement"), !.phase = "terminal",
                         !.charge[p.original] = @ - give, !.credit = @ + give]
      [] g = "duplicateFinal" /\ Fault = "CreditTwice" -> [p EXCEPT !.credit = @ + 1]
      [] OTHER -> p

\* Staging keeps a private signed payload bound to the pre-CAS prefix.
\* A crash can lose a publication, but not the retained bytes. Only a
\* winning committed fence permits publication and destination activation.
MailStep(p,g) ==
    CASE g = "sourceReserve" -> [p EXCEPT !.src = CAS(@,"reservation"), !.phase = "pending", !.outstanding = TRUE]
      [] g = "stageMigration" -> [p EXCEPT !.phase = "staged"]
      [] g = "retain" -> [p EXCEPT !.phase = "saved", !.prefix = p.src.commitment,
                                   !.privateBytes = Append(p.src.commitment,"signed-fence")]
      [] g = "winFence" -> [p EXCEPT !.src = CAS(@,"migration-fenced"), !.fence = p.privateBytes, !.phase = "fenced"]
      [] g = "sourceCrash" -> [p EXCEPT !.published = <<>>, !.crashes = @ + 1]
      [] g \in {"earlyPublish","loserPublish","publish"} -> [p EXCEPT !.published = p.privateBytes]
      [] g = "settleOutstanding" /\ p.outstanding ->
            [p EXCEPT !.src = CAS(@,"settlement"), !.settlements = @ + 1, !.outstanding = FALSE]
      [] g = "activate" /\ p.published = p.fence ->
            [p EXCEPT !.dst = CAS(@,"migration-applied"), !.active = TRUE]
      [] OTHER -> p

\* A valid batched refusal preflights the durable subset of a private
\* snapshot. The provisional checkpoint has no place in that subset.
RECURSIVE Publish(_, _)
Publish(j,rows) == IF rows = <<>> THEN j ELSE Publish(CAS(j,Head(rows)),Tail(rows))
CommitGroup(j) ==
    LET proposed == <<"log-head">> \o Adverse
        allowed == IF Fault = "LeakProvisional" THEN proposed ELSE Tail(proposed)
    IN Publish(j, allowed)
Advance(p,g,err) ==
    CASE g = "loseFence" -> [p EXCEPT !.lost = TRUE, !.phase = "lost", !.src.writeToken = 2]
      [] g \in {"durable","mixed"} /\ p.src.pos = 0 -> [p EXCEPT !.src = CommitGroup(@)]
      [] OTHER -> IF err # "" THEN p ELSE
            CASE p.lane \in Accounts -> MeterStep(p,g)
              [] p.lane = "mail" ->
                   LET next == MailStep(p,g)
                   IN IF Fault = "LoseFence" /\ g = "sourceCrash"
                      THEN [next EXCEPT !.privateBytes = <<>>] ELSE next
              [] g = "stageTail" -> [p EXCEPT !.src = Stage(@,"reservation"), !.phase = "wal"]
              [] g = "fenceWriter" -> [p EXCEPT !.src.writeToken = 2]
              [] g = "finishWAL" -> [p EXCEPT !.src = Win(@), !.phase = "held"]
              [] g = "crash" -> [p EXCEPT !.crashes = 1]
              [] g = "open" -> [p EXCEPT !.phase = "open", !.expires = 10, !.src = CAS(@,"open")]
              [] g = "reopenDisabled" -> [p EXCEPT !.enabled = FALSE]
              [] g = "close" -> [p EXCEPT !.phase = "closed", !.src = CAS(@,"close")]
              [] g = "use" -> [p EXCEPT !.nonce = TRUE, !.src = CAS(@,"session-use")]
              [] g \in {"atExpiry","lastSecond","shorter"} ->
                    [p EXCEPT !.expires = @ + 1, !.src = CAS(@,"extend")]
              [] g = "disabled" -> [p EXCEPT !.src = CAS(@,"log-head")]
              [] OTHER -> p

Limit(l) == CASE l = "wal" -> 4 [] l = "sessionTime" -> 5 [] l = "facts" -> 2
              [] l = "mail" -> MaxDepth [] OTHER -> 7
Init == /\ s \in {Initial(l) : l \in Accounts \cup {"mail","wal","sessionTime","facts"}}
        /\ prior = s /\ depth = 0 /\ code = "" /\ guard = "init"
Next == IF depth = Limit(s.lane) THEN UNCHANGED vars
        ELSE \E g \in Actions(s) :
             /\ prior' = s /\ guard' = g /\ depth' = depth + 1
             /\ code' = Allowed(s,g) /\ s' = Advance(s,g,code')

HashChainAndWitnessFencing ==
    /\ Valid(s.src) /\ Valid(s.dst)
    /\ s.src.pos >= prior.src.pos /\ s.dst.pos >= prior.dst.pos
    /\ SubSeq(s.src.disk,1,Len(prior.src.disk)) = prior.src.disk
    /\ prior.src.writer # prior.src.writeToken => s.src.pos = prior.src.pos
    /\ guard = "finishWAL" /\ code = "" => s.src.pos = prior.src.pos + 1
AuthorizedRefusalDeltaOnly ==
    /\ (guard \in {"unauthenticated","disabled","history","proofGap"})
         => (s.src = prior.src /\ s.dst = prior.dst)
    /\ guard \in {"durable","mixed"} => (s.src.visible = Adverse /\ code # "")
    /\ (code # "" /\ guard \notin {"durable","mixed"}) =>
           (s.src.pos = prior.src.pos /\ s.dst.pos = prior.dst.pos)
ReserveBeforeEffectAndConservation ==
    s.lane \in Accounts =>
        /\ s.effects > 0 => (s.src.pos >= 1 /\ s.src.visible[1] = "reservation")
        /\ s.phase # "empty" => (s.charge[1] + s.credit = 3 /\ s.charge[2] = 0)
        /\ s.phase = "uncertain" => (s.credit = 0 /\ s.charge[s.original] = 3)
        /\ s.phase = "terminal" => (s.credit \in {1,3} /\ s.src.visible[s.src.pos] = "settlement")
UncertainNoDoubleExecution ==
    /\ s.effects <= 1
    /\ guard \in {"uncertainAgain","pendingRetry","sameRetry","otherRetry","duplicateFinal"} => s.effects = prior.effects
    /\ guard = "sameRetry" => (code = "UNCERTAIN" /\ s.src = prior.src)
SessionExtensionStrictTime ==
    /\ guard = "replayAtExpiry" => code = "JOURNAL_LOST"
    /\ prior.expires > 0 /\ s.expires # prior.expires =>
          (guard = "lastSecond" /\ prior.expires - 1 < prior.expires /\ prior.expires < s.expires)
    /\ prior.nonce => s.nonce
MigrationFenceAndDualStoreSafety ==
    s.lane = "mail" =>
        /\ (s.lost \/ s.fence = <<>>) => (~s.active /\ s.published = <<>> /\ s.dst.pos = 0)
        /\ s.fence # <<>> => (s.src.visible[2] = "migration-fenced" /\ s.prefix = <<"reservation">> /\
                              s.fence = Append(s.prefix,"signed-fence"))
        /\ s.published # <<>> => s.published = s.fence
        /\ s.active => (s.fence # <<>> /\ s.dst.visible = <<"migration-applied">>)
        /\ guard \in {"sourceBlocked","duplicateActivate","conflictingActivate"} =>
             (s.src = prior.src /\ s.dst = prior.dst)
        /\ s.settlements <= 1 /\ (s.settlements = 1 => ~s.outstanding)
ModuleGateAppendOnly ==
    /\ guard = "reopenDisabled" => (s.src = prior.src /\ ~s.enabled /\ s.expires = prior.expires)
    /\ (~prior.enabled /\ guard # "reopenDisabled" /\ guard # "replayAtExpiry") =>
            (s.src = prior.src /\ code = "ACTION_UNSUPPORTED")
    /\ guard = "disabled" => (s.src = prior.src /\ code = "ACTION_UNSUPPORTED")

\* SPEC-07 §8. A source crash loses publication state only. Reopening
\* must still permit publication of exactly the bytes committed by CAS.
SignedFenceRecoverable ==
    guard = "sourceCrash" =>
       /\ s.fence = prior.fence /\ s.fence # <<>>
       /\ s.privateBytes = prior.privateBytes /\ s.privateBytes = s.fence
       /\ s.src = prior.src /\ s.dst = prior.dst
       /\ s.outstanding = prior.outstanding /\ s.published = <<>>

\* SPEC-07 §8. Both activation retries are write-free. Only an identical retry succeeds.
ActivationRetrySemantics ==
    /\ guard = "duplicateActivate" => (prior.active /\ code = "" /\ s = prior)
    /\ guard = "conflictingActivate" /\ prior.active => (code = "SERVICE_MIGRATION_INVALID" /\ s = prior)

\* Projected Python calls

\* The replay prefix is an ordered sequence of tagged, typed records. The
\* same functions below also handle the journal part of grant observations.
Result(err, writes, value) == [error |-> err, writes |-> writes, value |-> value]
NoWrite(err) == Result(err, <<>>, <<>>)
Write(row) == Result("", <<row>>, <<>>)
Filtered(rows,k) == SelectSeq(rows,LAMBDA e: e[1] = k)
Find(rows,k,id) == SelectSeq(rows,LAMBDA e: e[1] = k /\ e[2] = id)
Stopped(rows,id) == Len(Find(rows,"grant-closure",id)) > 0
CloseGrant(id,why,at,tx) == Result("SEAL_SPENT", <<<<"grant-closure",id,why,at,tx>>>>, <<>>)
Reserve(x) == Write(<<"reservation",x.iid,x.gid,x.lines,x.content>>)
Receipt(x) == <<"settlement",x.iid,x.gid,x.verdict,x.lines,x.content,x.verdict # "UNCERTAIN">>
ValidSettlement(r,x) ==
    /\ r[3] = x.gid /\ Len(r[4]) = Len(x.lines)
    /\ \A i \in DOMAIN r[4]:
          LET hold == r[4][i]
          IN \E j \in DOMAIN x.lines:
                LET line == x.lines[j]
                IN line[1] = hold[1] /\ line[2] = hold[3] /\
                   SettleOK(hold[3],line[3],line[4],x.verdict = "UNCERTAIN")
Reconcile(rows,x) ==
    LET reservations == Find(rows,"reservation",x.iid)
        receipts == Find(rows,"settlement",x.iid)
        fences == Filtered(rows,"migration-fenced")
    IN IF Len(reservations) # 1 THEN NoWrite("INVOKE_REPLAY")
       ELSE IF Len(fences) > 0 /\ ~(\E i \in DOMAIN fences[1][6] : fences[1][6][i] = x.iid)
            THEN NoWrite("SERVICE_MIGRATION_INVALID")
       ELSE IF ~ValidSettlement(reservations[1],x) THEN NoWrite("WIRE_INTEGER")
       ELSE IF receipts = <<>> THEN Write(Receipt(x))
       ELSE LET last == receipts[Len(receipts)]
            IN IF last[6] = x.content THEN NoWrite("")
               ELSE IF last[7] \/ x.verdict = "UNCERTAIN" THEN NoWrite("INVOKE_REPLAY")
               ELSE Write(Receipt(x))
ReserveOnce(rows,x) ==
    LET r == Find(rows,"reservation",x.iid)
        settlements == Find(rows,"settlement",x.iid)
    IN IF Stopped(rows,x.gid) THEN NoWrite("GRANT_CLOSED")
       ELSE IF Filtered(rows,"migration-fenced") # <<>> THEN NoWrite("SERVICE_MIGRATION_INVALID")
       ELSE IF x.spentBy # "" THEN CloseGrant(x.gid,"grant_seal_spent",x.spentAt,x.spentBy)
       ELSE IF r = <<>> THEN Reserve(x)
       ELSE IF settlements # <<>> /\ ~settlements[Len(settlements)][7] THEN NoWrite("UNCERTAIN")
       ELSE NoWrite("INVOKE_REPLAY")

SessionError(rows,candidate) ==
    LET history == Find(rows,"session-state",candidate[2])
    IN IF candidate[1] = "session-use" THEN
         IF history = <<>> \/ history[Len(history)][4] = "closed" \/
            (\E i \in DOMAIN rows: rows[i] = candidate) THEN "SESSION_INVALID" ELSE ""
       ELSE IF history = <<>> THEN IF candidate[5] = 1 /\ candidate[4] = "open" THEN "" ELSE "SESSION_INVALID"
       ELSE LET prev == history[Len(history)]
            IN IF prev[4] = "closed" \/ candidate[5] # prev[5] + 1 \/ candidate[3] # prev[3]
                  THEN "SESSION_INVALID"
               ELSE IF candidate[4] = "closed" \/ Extend(candidate[7],prev[6],candidate[6]) THEN ""
               ELSE "SESSION_INVALID"
Session(rows,x) ==
    LET candidate == IF x.command = "use" THEN <<"session-use",x.sid,x.gid,x.nonce>>
                        ELSE <<"session-state",x.sid,x.gid,IF x.command = "close" THEN "closed" ELSE "open",
                               x.seq,x.expires,x.now>>
        err == SessionError(rows,candidate)
    IN IF err # "" THEN NoWrite(err) ELSE Write(candidate)
Apply(rows,x) ==
    LET a == x.candidate
        replay == x.operation = "replay-tail"
        same == \E i \in DOMAIN rows : rows[i] = a
        error == IF a[1] \in {"session-state","session-use"} THEN SessionError(rows,a)
                 ELSE IF a[1] = "auth-nonce" /\ same THEN "AUTH_CHALLENGE_INVALID"
                 ELSE IF a[1] = "migration-applied" /\ ~same /\ Find(rows,a[1],a[2]) # <<>>
                      THEN "SERVICE_MIGRATION_INVALID" ELSE ""
    IN IF x.malformed THEN NoWrite("WIRE_MEMBER")
       ELSE IF replay THEN NoWrite(IF error = "" THEN "" ELSE "JOURNAL_LOST")
       ELSE IF ~CanAppend(x.enabled) THEN NoWrite("ACTION_UNSUPPORTED")
       ELSE IF error # "" THEN NoWrite(error)
       ELSE IF same THEN NoWrite("") ELSE Write(a)
Migration(p,x) ==
    LET bad == NoWrite("SERVICE_MIGRATION_INVALID")
    IN IF x.mode = "stage" THEN NoWrite("")
       ELSE IF ~x.consistent THEN bad
       ELSE IF x.mode = "fence" THEN
           IF x.bound /\ x.pos = Len(p.src) THEN
             Write(<<"migration-fenced",x.mid,x.fid,x.pos,x.address,x.outstanding,x.root>>)
           ELSE bad
       ELSE LET f == Find(p.src,"migration-fenced",x.mid)
                d == Find(p.dst,"migration-applied",x.mid)
            IN IF Len(f) # 1 \/ f[1][3] # x.fid \/ x.fid # x.link THEN bad
               ELSE IF d = <<>> THEN Write(<<"migration-applied",x.mid,x.fid>>)
               ELSE IF d[1][3] = x.fid THEN NoWrite("") ELSE bad
Predict(p,x) ==
    IF x.restore THEN
        NoWrite(IF x.token # x.writer THEN "JOURNAL_FENCED"
                ELSE IF x.pending > 1 \/ ~x.valid \/ ~x.matches THEN "JOURNAL_LOST" ELSE "")
    ELSE IF ~x.profile THEN NoWrite("ACTION_UNSUPPORTED")
    ELSE IF x.token # 1 THEN NoWrite("JOURNAL_FENCED")
    ELSE CASE x.operation = "restart" -> NoWrite("")
           [] x.operation = "admit_and_reserve_v2" ->
                   IF x.actor # x.recipient THEN NoWrite("DEVICE_UNAUTHORIZED")
                   ELSE IF x.destination /\ Filtered(p.dst,"migration-applied") = <<>>
                        THEN NoWrite("SERVICE_MIGRATION_INVALID")
                   ELSE ReserveOnce(IF x.destination THEN p.dst ELSE p.src,x)
           [] x.operation = "settle_invocation_v2" -> Reconcile(p.src,x)
           [] x.operation \in {"append","replay-tail"} -> Apply(p.src,x)
           [] x.operation \in {"verify_session_open_v2","verify_session_use_v2"} ->
                   IF x.enabled THEN Session(p.src,x) ELSE NoWrite("ACTION_UNSUPPORTED")
           [] x.operation = "verify_migration_v2" -> Migration(p,x)
           [] x.operation = "recover_fence" ->
                   LET f == Find(p.src,"migration-fenced",x.mid)
                   IN IF f = <<>> THEN NoWrite("SERVICE_MIGRATION_INVALID")
                      ELSE Result("",<<>>,<<f[1][5]>>)
=============================================================================
