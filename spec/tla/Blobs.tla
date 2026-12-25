------------------------------ MODULE Blobs ------------------------------
(***************************************************************************)
(* File downloads (docs/sync-model.md F1, rule R1, property P5).            *)
(*                                                                          *)
(* A message that references a file reaches a device by some carrier: live *)
(* gossip, or any other (catch-up, the relay folder, a newcomer's bundle,   *)
(* link history, a direct-message route). Whether the device then wants the *)
(* file is decided one of two ways:                                         *)
(*                                                                          *)
(*   Level = FALSE - edge-triggered, the code before the F1 fix: a live     *)
(*                   arrival starts ONE fetch; nothing else does, and a     *)
(*                   failed fetch is not retried;                           *)
(*   Level = TRUE  - level-triggered: the want set is every referenced file *)
(*                   not held, recomputed from the log, and the reconciler  *)
(*                   keeps trying (rotating providers, backing off).        *)
(*                                                                          *)
(* The download policy (D6) only filters which files are referenced-and-    *)
(* wanted; it is the same predicate for every carrier, so it is left out.   *)
(*                                                                          *)
(* Liveness property Available (P5): every file whose message a device      *)
(* holds is eventually held by it, given the fairness condition Phi_blob:   *)
(* the devices are online together infinitely often, and a fetch that      *)
(* keeps becoming possible is eventually made (see Fairness).              *)
(***************************************************************************)
CONSTANTS
    Device,   \* the devices
    File,     \* the files
    owner,    \* owner[f]: the device that sent f (holds it from the start)
    Level     \* TRUE: level-triggered reconciler; FALSE: edge-triggered

ASSUME owner \in [File -> Device]
ASSUME Level \in BOOLEAN

VARIABLES
    online,    \* the devices online now
    arrived,   \* arrived[d]: files whose message d holds
    held,      \* held[d]: files whose bytes d holds
    pending    \* pending[d]: edge-triggered fetches started and not ended

vars == <<online, arrived, held, pending>>

TypeOK ==
    /\ online \subseteq Device
    /\ arrived \in [Device -> SUBSET File]
    /\ held \in [Device -> SUBSET File]
    /\ pending \in [Device -> SUBSET File]

Init ==
    /\ online = Device
    /\ arrived = [d \in Device |-> {f \in File : owner[f] = d}]
    /\ held = [d \in Device |-> {f \in File : owner[f] = d}]
    /\ pending = [d \in Device |-> {}]

\* The files d tries to download now.
Want(d) == IF Level THEN arrived[d] \ held[d] ELSE pending[d]

\* The message of f reaches d live (the sender and d are online).
ArriveLive(d, f) ==
    /\ f \notin arrived[d]
    /\ d \in online /\ owner[f] \in online
    /\ arrived' = [arrived EXCEPT ![d] = arrived[d] \cup {f}]
    /\ pending' = [pending EXCEPT ![d] = pending[d] \cup {f}]
    /\ UNCHANGED <<online, held>>

\* The message of f reaches d by any other carrier, at any time.
ArriveOther(d, f) ==
    /\ f \notin arrived[d]
    /\ arrived' = [arrived EXCEPT ![d] = arrived[d] \cup {f}]
    /\ UNCHANGED <<online, held, pending>>

\* d fetches f from a provider p that holds it, both online.
FetchFrom(d, f, p) ==
    /\ f \in Want(d)
    /\ d # p /\ d \in online /\ p \in online
    /\ f \in held[p]
    /\ held' = [held EXCEPT ![d] = held[d] \cup {f}]
    /\ pending' = [pending EXCEPT ![d] = pending[d] \ {f}]
    /\ UNCHANGED <<online, arrived>>

\* A try at f fails (provider gone, stall, no provider known).
FetchFails(d, f) ==
    /\ f \in Want(d)
    /\ pending' = [pending EXCEPT ![d] = pending[d] \ {f}]
    /\ UNCHANGED <<online, arrived, held>>

GoOffline(d) ==
    /\ d \in online
    /\ online' = online \ {d}
    /\ UNCHANGED <<arrived, held, pending>>

GoOnline(d) ==
    /\ d \notin online
    /\ online' = online \cup {d}
    /\ UNCHANGED <<arrived, held, pending>>

Fetch(d, f) == \E p \in Device : FetchFrom(d, f, p)

\* Everyone comes online (the moment Phi_blob asks for).
AllOnline ==
    /\ online # Device
    /\ online' = Device
    /\ UNCHANGED <<arrived, held, pending>>

Next ==
    \/ \E d \in Device, f \in File : ArriveLive(d, f) \/ ArriveOther(d, f)
    \/ \E d \in Device, f \in File : Fetch(d, f)
    \/ AllOnline
    \/ \E d \in Device, f \in File : FetchFails(d, f)
    \/ \E d \in Device : GoOffline(d) \/ GoOnline(d)

\* Phi_blob, the fairness condition of P5: the devices are all online together
\* infinitely often (weak fairness on AllOnline: GoOffline may interrupt it,
\* but it cannot keep it from happening forever), and a fetch that is
\* possible infinitely often is eventually made (a provider is tried again).
Fairness ==
    /\ WF_vars(AllOnline)
    /\ \A d \in Device, f \in File : SF_vars(Fetch(d, f))

Spec == Init /\ [][Next]_vars /\ Fairness

\* P5: every file whose message a device holds is eventually held by it.
Available == \A d \in Device, f \in File : (f \in arrived[d]) ~> (f \in held[d])
=============================================================================
