---------------------------- MODULE MCDelivery ----------------------------
\* Bounds: two accounts, account a with two devices (a Mac and a phone),
\* account b with one, three ops.
EXTENDS Delivery, TLC
MCDevice == {"mac", "phone", "bob"}
MCAccount == {"a", "b"}
MCAcct == [d \in MCDevice |-> IF d = "bob" THEN "b" ELSE "a"]
\* The ops are model values (o1, o2, o3 in the .cfg files) and
\* interchangeable: check one representative per renaming.
OpSymmetry == Permutations(Op)
=============================================================================
