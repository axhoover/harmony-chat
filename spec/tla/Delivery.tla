---------------------------- MODULE Delivery ----------------------------
(***************************************************************************)
(* Op delivery through the peer store-and-forward buffer (docs/sync-model.md *)
(* F2, rule R2).                                                            *)
(*                                                                          *)
(* Every online device buffers what it sees and serves it to devices that   *)
(* catch up. A buffered op may be pruned once every roster member has       *)
(* acknowledged it. The question this module answers is WHO acknowledges:   *)
(*                                                                          *)
(*   "account"  - one mark per account, moved by any of its devices'        *)
(*                sends (the code before the F2 fix);                       *)
(*   "device"   - one mark per device, moved by that device's own sends     *)
(*                (implicit: sending after F counts as having received F;   *)
(*                the code after the F2 fix);                               *)
(*   "explicit" - a device acknowledges exactly the ops it holds (a         *)
(*                catch-up cursor; planned with decision D5).               *)
(*                                                                          *)
(* Safety property NoLoss: an op that was sent is, at every moment, either  *)
(* held by every device or still in some device's buffer, so a device that  *)
(* lacks it can still catch up. Retention by age (the TTL) is left out: it  *)
(* is the documented fairness limit, not part of the acknowledgement rule.  *)
(***************************************************************************)
EXTENDS FiniteSets

CONSTANTS
    Device,     \* the devices of the space (its roster)
    Account,    \* the accounts
    acct,       \* acct[d]: the account of device d
    Op,         \* the ops that can be sent
    AckRule     \* "account", "device" or "explicit"

ASSUME AckRule \in {"account", "device", "explicit"}
ASSUME acct \in [Device -> Account]

Key == IF AckRule = "account" THEN Account ELSE Device
key(d) == IF AckRule = "account" THEN acct[d] ELSE d

VARIABLES
    online,   \* the devices online now
    sent,     \* the ops sent so far
    holds,    \* holds[d]: d's op log
    buffer,   \* buffer[d]: d's store-and-forward buffer
    acked     \* acked[d]: pairs <<k, o>>: at d, key k has acknowledged o

vars == <<online, sent, holds, buffer, acked>>

TypeOK ==
    /\ online \subseteq Device
    /\ sent \subseteq Op
    /\ holds \in [Device -> SUBSET Op]
    /\ buffer \in [Device -> SUBSET Op]
    /\ acked \in [Device -> SUBSET (Key \X Op)]

Init ==
    /\ online = Device
    /\ sent = {}
    /\ holds = [d \in Device |-> {}]
    /\ buffer = [d \in Device |-> {}]
    /\ acked = [d \in Device |-> {}]

\* What device d's activity acknowledges at a holder whose buffer is buf.
Acks(d, buf) ==
    IF AckRule = "explicit"
    THEN {<<d, o>> : o \in buf \cap holds'[d]}
    ELSE {<<key(d), o>> : o \in buf}

\* d sends o; gossip hands it to every device online now. Each of them (and d
\* itself) buffers it and records the sender's acknowledgement.
Send(d, o) ==
    /\ d \in online
    /\ o \notin sent
    /\ sent' = sent \cup {o}
    /\ holds' = [e \in Device |-> IF e \in online THEN holds[e] \cup {o} ELSE holds[e]]
    /\ buffer' = [e \in Device |-> IF e \in online THEN buffer[e] \cup {o} ELSE buffer[e]]
    /\ acked' = [e \in Device |->
                    IF e \in online THEN acked[e] \cup Acks(d, buffer'[e]) ELSE acked[e]]
    /\ UNCHANGED online

\* d catches up from e: it gets e's buffer. Under the explicit rule the
\* request carries d's cursor, which acknowledges what d now holds.
CatchUp(d, e) ==
    /\ d \in online /\ e \in online /\ d # e
    /\ holds' = [holds EXCEPT ![d] = holds[d] \cup buffer[e]]
    /\ acked' = IF AckRule = "explicit"
                THEN [acked EXCEPT ![e] = acked[e] \cup Acks(d, buffer[e])]
                ELSE acked
    /\ UNCHANGED <<online, sent, buffer>>

\* e drops o once every roster key has acknowledged it there.
Prune(e, o) ==
    /\ o \in buffer[e]
    /\ \A k \in {key(d) : d \in Device} : <<k, o>> \in acked[e]
    /\ buffer' = [buffer EXCEPT ![e] = buffer[e] \ {o}]
    /\ UNCHANGED <<online, sent, holds, acked>>

GoOffline(d) ==
    /\ d \in online
    /\ online' = online \ {d}
    /\ UNCHANGED <<sent, holds, buffer, acked>>

GoOnline(d) ==
    /\ d \notin online
    /\ online' = online \cup {d}
    /\ UNCHANGED <<sent, holds, buffer, acked>>

Next ==
    \/ \E d \in Device, o \in Op : Send(d, o)
    \/ \E d, e \in Device : CatchUp(d, e)
    \/ \E e \in Device, o \in Op : Prune(e, o)
    \/ \E d \in Device : GoOffline(d) \/ GoOnline(d)

Spec == Init /\ [][Next]_vars

\* P3 (safety form): nothing sent is lost while some device still lacks it.
NoLoss ==
    \A o \in sent :
        (\A d \in Device : o \in holds[d]) \/ (\E e \in Device : o \in buffer[e])
=============================================================================
