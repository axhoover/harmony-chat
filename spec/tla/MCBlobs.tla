------------------------------ MODULE MCBlobs ------------------------------
\* Bounds: three devices (the sender, a sibling, another member), two files
\* sent by the first device.
EXTENDS Blobs
MCDevice == {"mac", "phone", "bob"}
MCFile == {"photo", "pdf"}
MCOwner == [f \in MCFile |-> "mac"]
=============================================================================
