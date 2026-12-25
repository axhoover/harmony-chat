---------------------------- MODULE MCClocks ----------------------------
\* Bounds: two honest devices (enough for Agreement: it compares two
\* deciders), times up to 7, two commits, two sends each.
EXTENDS Clocks, TLC
\* The honest devices are interchangeable.
HonestSymmetry == Permutations(Honest)
=============================================================================
