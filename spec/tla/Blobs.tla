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
(* A device keeps a file's bytes only while its blob store's KEEP-SET      *)
(* names it: a store clean-up deletes every other blob. Whether a blob is  *)
(* kept the moment it is stored is the second choice modelled:             *)
(*                                                                          *)
(*   KeepAtOnce = FALSE - the code before L21: a stored blob joined the    *)
(*                   keep-set only at the next periodic refresh, so a      *)
(*                   clean-up in between deleted a just-set profile        *)
(*                   picture on the device that set it (the only copy);    *)
(*   KeepAtOnce = TRUE  - a blob is kept from the moment it is stored      *)
(*                   (served or fetched), and every refresh keeps what the *)
(*                   device references (rule R19).                         *)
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
    Level,    \* TRUE: level-triggered reconciler; FALSE: edge-triggered
    KeepAtOnce \* TRUE: a stored blob is kept at once; FALSE: at the next refresh

ASSUME owner \in [File -> Device]
ASSUME Level \in BOOLEAN
ASSUME KeepAtOnce \in BOOLEAN

VARIABLES
    online,    \* the devices online now
    arrived,   \* arrived[d]: files whose message d holds
    held,      \* held[d]: files whose bytes d holds
    pending,   \* pending[d]: edge-triggered fetches started and not ended
    sent,      \* the files sent so far (a post, or a new profile picture)
    kept       \* kept[d]: d's blob keep-set

vars == <<online, arrived, held, pending, sent, kept>>

TypeOK ==
    /\ online \subseteq Device
    /\ arrived \in [Device -> SUBSET File]
    /\ held \in [Device -> SUBSET File]
    /\ pending \in [Device -> SUBSET File]
    /\ sent \subseteq File
    /\ kept \in [Device -> SUBSET File]

Init ==
    /\ online = Device
    /\ arrived = [d \in Device |-> {}]
    /\ held = [d \in Device |-> {}]
    /\ pending = [d \in Device |-> {}]
    /\ sent = {}
    /\ kept = [d \in Device |-> {}]

\* The owner of f sends it: stores its bytes and references it.
Send(f) ==
    /\ f \notin sent
    /\ sent' = sent \cup {f}
    /\ arrived' = [arrived EXCEPT ![owner[f]] = arrived[owner[f]] \cup {f}]
    /\ held' = [held EXCEPT ![owner[f]] = held[owner[f]] \cup {f}]
    /\ kept' = IF KeepAtOnce
                THEN [kept EXCEPT ![owner[f]] = kept[owner[f]] \cup {f}]
                ELSE kept
    /\ UNCHANGED <<online, pending>>

\* The periodic keep-set refresh: keep every file d references.
Refresh(d) ==
    /\ kept[d] # arrived[d]
    /\ kept' = [kept EXCEPT ![d] = arrived[d]]
    /\ UNCHANGED <<online, arrived, held, pending, sent>>

\* The blob store's clean-up deletes a blob its keep-set does not name.
Collect(d, f) ==
    /\ f \in held[d] \ kept[d]
    /\ held' = [held EXCEPT ![d] = held[d] \ {f}]
    /\ UNCHANGED <<online, arrived, pending, sent, kept>>

\* The files d tries to download now.
Want(d) == IF Level THEN arrived[d] \ held[d] ELSE pending[d]

\* The message of f reaches d live (the sender and d are online).
ArriveLive(d, f) ==
    /\ f \in sent /\ f \notin arrived[d]
    /\ d \in online /\ owner[f] \in online
    /\ arrived' = [arrived EXCEPT ![d] = arrived[d] \cup {f}]
    /\ pending' = [pending EXCEPT ![d] = pending[d] \cup {f}]
    /\ UNCHANGED <<online, held, sent, kept>>

\* The message of f reaches d by any other carrier, at any time.
ArriveOther(d, f) ==
    /\ f \in sent /\ f \notin arrived[d]
    /\ arrived' = [arrived EXCEPT ![d] = arrived[d] \cup {f}]
    /\ UNCHANGED <<online, held, pending, sent, kept>>

\* d fetches f from a provider p that holds it, both online.
FetchFrom(d, f, p) ==
    /\ f \in Want(d)
    /\ d # p /\ d \in online /\ p \in online
    /\ f \in held[p]
    /\ held' = [held EXCEPT ![d] = held[d] \cup {f}]
    /\ pending' = [pending EXCEPT ![d] = pending[d] \ {f}]
    /\ kept' = IF KeepAtOnce THEN [kept EXCEPT ![d] = kept[d] \cup {f}] ELSE kept
    /\ UNCHANGED <<online, arrived, sent>>

\* A try at f fails (provider gone, stall, no provider known).
FetchFails(d, f) ==
    /\ f \in Want(d)
    /\ pending' = [pending EXCEPT ![d] = pending[d] \ {f}]
    /\ UNCHANGED <<online, arrived, held, sent, kept>>

GoOffline(d) ==
    /\ d \in online
    /\ online' = online \ {d}
    /\ UNCHANGED <<arrived, held, pending, sent, kept>>

GoOnline(d) ==
    /\ d \notin online
    /\ online' = online \cup {d}
    /\ UNCHANGED <<arrived, held, pending, sent, kept>>

Fetch(d, f) == \E p \in Device : FetchFrom(d, f, p)

\* Everyone comes online (the moment Phi_blob asks for).
AllOnline ==
    /\ online # Device
    /\ online' = Device
    /\ UNCHANGED <<arrived, held, pending, sent, kept>>

Next ==
    \/ \E f \in File : Send(f)
    \/ \E d \in Device : Refresh(d)
    \/ \E d \in Device, f \in File : Collect(d, f)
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
