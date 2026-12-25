---------------------------- MODULE Clocks ----------------------------
(***************************************************************************)
(* Lamport clocks against a member who stamps an op far in the future       *)
(* (docs/sync-model.md R7, logic review L1).                                *)
(*                                                                          *)
(* Honest devices tick their clock to send and observe every op they        *)
(* accept. A forger (a member) may stamp an op with any time. Each receiver *)
(* decides, per op, to accept it or drop it. The question is the RULE:      *)
(*                                                                          *)
(*   "fixed"  - drop an op stamped above one fixed cap (the code before     *)
(*              L1): one op at the cap pins every receiver's clock there,   *)
(*              and their own next ops are dropped by everyone;             *)
(*   "window" - drop an op stamped more than W above the highest time the   *)
(*              receiver has seen: depends on what each receiver saw, so    *)
(*              two members can decide one op differently;                  *)
(*   "epoch"  - drop an op stamped above Cap(e) for the epoch e it was sent *)
(*              in; an honest sender whose next time would pass the cap of *)
(*              the current epoch waits and makes a commit (the code: per-  *)
(*              space clocks, `logical_cap`, `dispatch_send`).              *)
(*                                                                          *)
(* Agreement: every two members that decided an op decided it alike.        *)
(* HonestKept: no member drops an op an honest device sent.                 *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Honest,     \* honest devices (each its own member)
    MaxTime,    \* the largest time the forger may stamp
    FixedCap,   \* "fixed": the one cap
    Window,     \* "window": how far above the highest time seen
    PerEpoch,   \* "epoch": Cap(e) = (e + 1) * PerEpoch
    MaxEpoch,   \* bound on commits
    MaxSends,   \* bound on honest sends per device
    Rule        \* "fixed", "window" or "epoch"

ASSUME Rule \in {"fixed", "window", "epoch"}

Cap(e) == (e + 1) * PerEpoch

\* An op: who sent it (a device, or "forger"), its time and the epoch it was
\* sent in.
Ops == [from: Honest \cup {"forger"}, t: 0..MaxTime, e: 0..MaxEpoch]

VARIABLES
    epoch,      \* the agreed epoch (commits are not the question here)
    clock,      \* clock[d]: d's Lamport clock
    seen,       \* seen[d]: the highest time d accepted
    sent,       \* the ops on the wire
    decided,    \* decided[d][o] \in {"none", "acc", "drop"}
    sends       \* sends[d]: how many ops d sent

vars == <<epoch, clock, seen, sent, decided, sends>>

Accepts(d, o) ==
    CASE Rule = "fixed"  -> o.t <= FixedCap
      [] Rule = "window" -> o.t <= seen[d] + Window
      [] Rule = "epoch"  -> o.t <= Cap(o.e)

Init ==
    /\ epoch = 0
    /\ clock = [d \in Honest |-> 0]
    /\ seen = [d \in Honest |-> 0]
    /\ sent = {}
    /\ decided = [d \in Honest |-> [o \in Ops |-> "none"]]
    /\ sends = [d \in Honest |-> 0]

\* The forger sends one op with any time, in the current epoch.
Forge(t) ==
    /\ \A o \in sent : o.from # "forger"
    /\ sent' = sent \cup {[from |-> "forger", t |-> t, e |-> epoch]}
    /\ UNCHANGED <<epoch, clock, seen, decided, sends>>

\* An honest device sends its next op, unless (rule "epoch") its time would
\* pass this epoch's cap: then it makes a commit instead.
Send(d) ==
    /\ sends[d] < MaxSends
    /\ clock[d] + 1 <= MaxTime
    /\ IF Rule = "epoch" /\ clock[d] + 1 > Cap(epoch)
       THEN /\ epoch < MaxEpoch
            /\ epoch' = epoch + 1
            /\ UNCHANGED <<clock, seen, sent, decided, sends>>
       ELSE /\ clock' = [clock EXCEPT ![d] = clock[d] + 1]
            /\ sent' = sent \cup {[from |-> d, t |-> clock[d] + 1, e |-> epoch]}
            /\ sends' = [sends EXCEPT ![d] = sends[d] + 1]
            /\ decided' = [decided EXCEPT ![d][[from |-> d, t |-> clock[d] + 1, e |-> epoch]] = "acc"]
            /\ seen' = [seen EXCEPT ![d] = IF clock[d] + 1 > seen[d] THEN clock[d] + 1 ELSE seen[d]]
            /\ UNCHANGED epoch

\* Device d receives op o (any order, any subset of devices).
Receive(d, o) ==
    /\ o.from # d
    /\ decided[d][o] = "none"
    /\ IF Accepts(d, o)
       THEN /\ decided' = [decided EXCEPT ![d][o] = "acc"]
            /\ clock' = [clock EXCEPT ![d] = (IF o.t > clock[d] THEN o.t ELSE clock[d]) + 1]
            /\ seen' = [seen EXCEPT ![d] = IF o.t > seen[d] THEN o.t ELSE seen[d]]
       ELSE /\ decided' = [decided EXCEPT ![d][o] = "drop"]
            /\ UNCHANGED <<clock, seen>>
    /\ UNCHANGED <<epoch, sent, sends>>

\* The bounds are finite: once nothing else can happen, stay put (no deadlock).
Done == UNCHANGED vars

Next ==
    \/ Done
    \/ \E t \in 0..MaxTime : Forge(t)
    \/ \E d \in Honest : Send(d)
    \/ \E d \in Honest, o \in sent : Receive(d, o)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ epoch \in 0..MaxEpoch
    /\ sent \subseteq Ops

Agreement ==
    \A o \in sent, d1, d2 \in Honest :
        (decided[d1][o] # "none" /\ decided[d2][o] # "none")
            => decided[d1][o] = decided[d2][o]

HonestKept ==
    \A o \in sent, d \in Honest :
        o.from # "forger" => decided[d][o] # "drop"
=============================================================================
