----------------------------- MODULE MCCommits -----------------------------
\* Bounds: three members, three candidate commits (ranks 1 < 2 < 3).
EXTENDS Commits
MCMember == {"m1", "m2", "m3"}
MCCommit == {1, 2, 3}
MCRelayOnly == {"m3"}
=============================================================================
