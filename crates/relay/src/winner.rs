//! The PURE conflict tie-break: pick the winning commit by min-BLAKE3.
//!
//! This module has NO crypto / OpenMLS / iroh dependency — it operates purely on
//! the opaque, TLS-serialized commit wire bytes. That makes the tie-break rule
//! exhaustively unit-testable in isolation and, more importantly, makes it
//! *coordinator-free*: every peer hashes the byte-identical wire form of each
//! competing commit, so every peer independently computes the same ordering and
//! picks the same winner. No central Delivery Service, no favored member.

/// The tie-break key for a commit: the BLAKE3 hash of its exact TLS-serialized
/// wire bytes.
///
/// `CommitId`s are compared lexicographically (by their 32 bytes). The commit
/// whose `CommitId` is smallest wins its contested epoch. Because the hash is
/// taken over the wire bytes every peer sees verbatim, the ordering is identical
/// on every peer.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommitId(pub [u8; 32]);

impl CommitId {
    /// Hash a commit's exact wire bytes (the TLS-serialized handshake frame).
    pub fn of(wire_bytes: &[u8]) -> Self {
        CommitId(*blake3::hash(wire_bytes).as_bytes())
    }

    /// The raw 32-byte hash.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for CommitId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Short hex prefix; the full 32 bytes are rarely useful in logs.
        write!(f, "CommitId(")?;
        for b in self.0.iter().take(4) {
            write!(f, "{b:02x}")?;
        }
        write!(f, "\u{2026})")
    }
}

/// Index, within `commits`, of the winning commit: the one whose [`CommitId`]
/// (BLAKE3 of its wire bytes) is lexicographically smallest. Returns `None` for
/// an empty slice.
///
/// Order-independent in the bytes it selects: feeding any permutation of the
/// same set selects the commit with the same wire bytes (hence the same hash),
/// which is what guarantees convergence — two peers holding the same contested
/// set agree on the winner regardless of the order in which they observed the
/// competitors. (The returned *index* naturally tracks the input order; on the
/// only way to hit an exact `CommitId` tie — byte-identical commits — the lowest
/// index is returned, and identical bytes select identical state anyway.)
pub fn winner<B: AsRef<[u8]>>(commits: &[B]) -> Option<usize> {
    commits
        .iter()
        .enumerate()
        .min_by_key(|(_, bytes)| CommitId::of(bytes.as_ref()))
        .map(|(index, _)| index)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All distinct byte permutations of a 3-element slice.
    fn permutations<T: Clone>(items: &[T; 3]) -> Vec<[T; 3]> {
        let [a, b, c] = items.clone();
        vec![
            [a.clone(), b.clone(), c.clone()],
            [a.clone(), c.clone(), b.clone()],
            [b.clone(), a.clone(), c.clone()],
            [b.clone(), c.clone(), a.clone()],
            [c.clone(), a.clone(), b.clone()],
            [c.clone(), b.clone(), a.clone()],
        ]
    }

    #[test]
    fn winner_is_min_hash_regardless_of_insertion_order() {
        // Three arbitrary, distinct commit-byte blobs.
        let commits = [
            b"commit-alpha".to_vec(),
            b"commit-bravo".to_vec(),
            b"commit-charlie".to_vec(),
        ];

        // The winning *bytes* (not index) must be identical across every
        // permutation of the same set.
        let mut winning_bytes: Option<Vec<u8>> = None;
        for perm in permutations(&commits) {
            let idx = winner(&perm).expect("non-empty");
            let bytes = perm[idx].clone();
            match &winning_bytes {
                None => winning_bytes = Some(bytes),
                Some(prev) => assert_eq!(
                    *prev, bytes,
                    "winner must be permutation-independent in the bytes it selects"
                ),
            }
        }

        // And it really is the global min-BLAKE3 element.
        let expected = commits
            .iter()
            .min_by_key(|b| CommitId::of(b))
            .cloned()
            .unwrap();
        assert_eq!(winning_bytes.unwrap(), expected);
    }

    #[test]
    fn single_commit_wins_itself() {
        let commits = [b"only-one".to_vec()];
        assert_eq!(winner(&commits), Some(0));
    }

    #[test]
    fn empty_set_has_no_winner() {
        let commits: [Vec<u8>; 0] = [];
        assert_eq!(winner(&commits), None);
    }

    #[test]
    fn two_independent_selectors_agree_on_a_set() {
        // Two peers observe the same contested set in different orders. They must
        // select the same winning bytes — this is the convergence guarantee.
        let peer_a_view = [b"x-ray".to_vec(), b"yankee".to_vec(), b"zulu".to_vec()];
        let peer_b_view = [b"zulu".to_vec(), b"x-ray".to_vec(), b"yankee".to_vec()];

        let a_idx = winner(&peer_a_view).expect("non-empty");
        let b_idx = winner(&peer_b_view).expect("non-empty");
        assert_eq!(peer_a_view[a_idx], peer_b_view[b_idx]);
    }

    #[test]
    fn winner_accepts_slice_refs_too() {
        // The generic bound covers both `Vec<u8>` and `&[u8]` element types, so
        // the orchestration layer can feed a borrowed contested set.
        let a = b"aaaa".to_vec();
        let b = b"bbbb".to_vec();
        let refs: [&[u8]; 2] = [a.as_slice(), b.as_slice()];
        let owned = [a.clone(), b.clone()];
        assert_eq!(
            refs[winner(&refs).unwrap()].to_vec(),
            owned[winner(&owned).unwrap()],
        );
    }

    #[test]
    fn commit_id_is_stable_and_distinct() {
        assert_eq!(CommitId::of(b"same"), CommitId::of(b"same"));
        assert_ne!(CommitId::of(b"a"), CommitId::of(b"b"));
    }
}
