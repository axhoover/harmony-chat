----------------------------- MODULE Commits -----------------------------
(***************************************************************************)
(* Which commit wins an epoch (docs/sync-model.md F8, F9, decision D2,      *)
(* property P1 Agreement).                                                  *)
(*                                                                          *)
(* One epoch of one space. Members may each stage a commit for it; a        *)
(* commit's id stands for the BLAKE3 hash of its wire bytes, and the lowest *)
(* hash wins. Each member decides once, by its own rule:                    *)
(*                                                                          *)
(*   "gossip" - when its settle window closes, the lowest commit it has     *)
(*              seen. The window is assumed long enough to see every commit *)
(*              staged so far (bounded delay); a member that has not        *)
(*              decided yet may still stage one afterwards (a partition, a  *)
(*              late joiner of the race). A member that has decided drops a *)
(*              later commit for the epoch as stale.                        *)
(*   "folder" - the relay folder is the sequencer: the lowest commit stored *)
(*              in the folder by the time its window closes (server time).  *)
(*              The folder refuses nothing, but a reader applies only what  *)
(*              was stored inside the window.                               *)
(*                                                                          *)
(* Mode "gossip": every member gossips; "folder": the space has a working   *)
(* relay and every member follows the folder (decision D2); "mixed": some   *)
(* members are relay-only and the others still follow gossip (F9); "heal":  *)
(* gossip, plus rule R18: a member that already applied a commit and later  *)
(* sees a lower one for the epoch goes back to its fork point and applies   *)
(* that one instead (Switch). R18's refusals (a rollback that would undo a  *)
(* change of members or settings, a removed author) only keep a split; they *)
(* are left out here.                                                       *)
(*                                                                          *)
(* Safety property Agreement (P1): no two members apply different commits   *)
(* for the epoch. "gossip" and "mixed" are expected to FAIL: they are the   *)
(* documented boundary (DEFERRED.md #6) and finding F9; "folder" holds.     *)
(* Under "heal" members can disagree for a while; the liveness property     *)
(* Converges (under FairSpec: every commit is eventually gossiped to every  *)
(* member, who decides and switches) says they end up agreeing for good.    *)
(* It holds for "heal" and fails for plain "gossip".                        *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Member,     \* the members of the space
    Commit,     \* candidate commits, as their hash ranks (lower wins)
    Mode,       \* "gossip", "folder" or "mixed"
    relayOnly   \* in "mixed": the members that only read the folder

ASSUME Mode \in {"gossip", "folder", "mixed", "heal"}
ASSUME Commit \subseteq Nat /\ Commit # {}
ASSUME relayOnly \subseteq Member

None == 0
ASSUME None \notin Commit

Rule(m) == IF Mode \in {"gossip", "heal"} THEN "gossip"
           ELSE IF Mode = "folder" THEN "folder"
           ELSE IF m \in relayOnly THEN "folder" ELSE "gossip"

Min(S) == CHOOSE x \in S : \A y \in S : x <= y

VARIABLES
    staged,    \* commits staged so far (each by one member)
    seen,      \* seen[m]: commits m has received by gossip
    stored,    \* commits in the relay folder
    closed,    \* the folder's window for the epoch has closed
    decided    \* decided[m]: the commit m applied, or None

vars == <<staged, seen, stored, closed, decided>>

TypeOK ==
    /\ staged \subseteq Commit
    /\ seen \in [Member -> SUBSET Commit]
    /\ stored \subseteq Commit
    /\ closed \in BOOLEAN
    /\ decided \in [Member -> Commit \cup {None}]

Init ==
    /\ staged = {}
    /\ seen = [m \in Member |-> {}]
    /\ stored = {}
    /\ closed = FALSE
    /\ decided = [m \in Member |-> None]

\* m, not decided yet, stages commit c. A gossip member broadcasts it, a
\* relay-only member only uploads it; under "folder" a member does both.
Stage(m, c) ==
    /\ decided[m] = None
    /\ c \notin staged
    /\ staged' = staged \cup {c}
    /\ seen' = [seen EXCEPT ![m] = seen[m] \cup {c}]
    /\ UNCHANGED <<stored, closed, decided>>

\* Gossip hands c to member n (relay-only members gossip no commits, but
\* still receive them; they ignore what they receive).
Gossip(c, n) ==
    /\ c \in staged
    /\ c \notin seen[n]
    /\ \/ Mode # "mixed"
       \/ \E m \in Member \ relayOnly : c \in seen[m]
    /\ seen' = [seen EXCEPT ![n] = seen[n] \cup {c}]
    /\ UNCHANGED <<staged, stored, closed, decided>>

\* c reaches the folder (uploaded by its stager or anyone who saw it, while
\* the folder's window is open).
Upload(c) ==
    /\ c \in staged
    /\ c \notin stored
    /\ ~closed
    /\ \/ Mode # "mixed"
       \/ \E m \in relayOnly : c \in seen[m]
    /\ stored' = stored \cup {c}
    /\ UNCHANGED <<staged, seen, closed, decided>>

CloseWindow ==
    /\ stored # {}
    /\ ~closed
    /\ closed' = TRUE
    /\ UNCHANGED <<staged, seen, stored, decided>>

\* m's settle window closes and it applies a commit.
Decide(m) ==
    /\ decided[m] = None
    /\ IF Rule(m) = "gossip"
       THEN /\ seen[m] # {}
            /\ \A c \in staged : c \in seen[m]   \* bounded delay
            /\ decided' = [decided EXCEPT ![m] = Min(seen[m])]
       ELSE /\ closed
            /\ decided' = [decided EXCEPT ![m] = Min(stored)]
    /\ UNCHANGED <<staged, seen, stored, closed>>

\* R18: m applied a commit, then saw a lower one for the same epoch (late,
\* by catch-up): it goes back to the epoch's fork point and applies the lowest.
Switch(m) ==
    /\ Mode = "heal"
    /\ decided[m] # None
    /\ Min(seen[m]) < decided[m]
    /\ decided' = [decided EXCEPT ![m] = Min(seen[m])]
    /\ UNCHANGED <<staged, seen, stored, closed>>

Next ==
    \/ \E m \in Member, c \in Commit : Stage(m, c)
    \/ \E c \in Commit, n \in Member : Gossip(c, n)
    \/ \E c \in Commit : Upload(c)
    \/ CloseWindow
    \/ \E m \in Member : Decide(m)
    \/ \E m \in Member : Switch(m)

Spec == Init /\ [][Next]_vars

\* Catch-up eventually hands every staged commit to every member, and every
\* member eventually decides and, under "heal", switches.
FairSpec ==
    /\ Spec
    /\ \A c \in Commit, n \in Member : WF_vars(Gossip(c, n))
    /\ \A m \in Member : WF_vars(Decide(m))
    /\ \A m \in Member : WF_vars(Switch(m))

\* P1: every two members that applied a commit for the epoch applied the same.
Agreement ==
    \A m, n \in Member :
        (decided[m] # None /\ decided[n] # None) => decided[m] = decided[n]

\* P1 once the network heals: from some point on, the members agree for good.
Converges == <>[]Agreement
=============================================================================
