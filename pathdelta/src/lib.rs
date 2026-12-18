//! Gap-tolerant delta encoding of Merkle authentication paths.
//!
//! A delta for leaf `b` is a prefix of its authentication path. A receiver
//! that verified leaf `a` earlier rebuilds the whole path of `b` from that
//! prefix and from what it kept, then checks it against the root as usual.
//! The prefix must cover the levels on which the two paths differ and that
//! the receiver cannot supply itself: the lowest `levels(a, b) - 1`.
//!
//! This is a research prototype. Nodes are SHA-256 of the two children,
//! truncated to `N` bytes, with no domain separation; a real signature
//! scheme brings its own tree hash. Only the path handling is the subject.

use std::fmt;

use sha2::{Digest, Sha256};

/// A tree node: a hash value of `N` bytes (`N <= 32`).
pub type Node<const N: usize> = [u8; N];

/// Number of lowest levels on which the paths of leaves `a` and `b` differ:
/// the bit length of `a XOR b`.
#[inline]
#[must_use]
pub fn levels(a: u64, b: u64) -> usize {
    (u64::BITS - (a ^ b).leading_zeros()) as usize
}

/// Hash of two sibling nodes, left child first.
#[inline]
#[must_use]
pub fn parent<const N: usize>(left: &Node<N>, right: &Node<N>) -> Node<N> {
    let digest = Sha256::new()
        .chain_update(left)
        .chain_update(right)
        .finalize();
    let mut out = [0; N];
    out.copy_from_slice(&digest[..N]);
    out
}

/// The delta that lets a receiver holding `base` rebuild `path`, the
/// authentication path of leaf `b`. It is a prefix of `path`, so the sender
/// computes nothing; any receiver for which it is long enough can use it.
///
/// # Panics
///
/// Panics if `base == b` or if `path` is shorter than the two leaves require.
#[inline]
#[must_use]
pub fn encode<const N: usize>(path: &[Node<N>], base: u64, b: u64) -> &[Node<N>] {
    assert_ne!(base, b, "a delta needs two different leaves");
    &path[..levels(base, b) - 1]
}

/// Why a receiver did not accept a signature's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The leaf index is the one the receiver already holds, or lies outside the tree.
    BadIndex,
    /// The delta has fewer nodes than this receiver needs; ask for a longer one.
    TooShort { needed: usize },
    /// The rebuilt path does not lead to the root.
    BadRoot,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadIndex => write!(f, "leaf index already held or out of range"),
            Self::TooShort { needed } => write!(f, "delta too short: {needed} nodes needed"),
            Self::BadRoot => write!(f, "rebuilt path does not lead to the root"),
        }
    }
}

impl std::error::Error for Error {}

/// What a receiver keeps for one public key: the last leaf it verified, that
/// leaf's path, and the ancestors it computed on the way up (`2h` nodes).
#[derive(Debug, Clone)]
pub struct Receiver<const N: usize> {
    root: Node<N>,
    idx: u64,
    path: Vec<Node<N>>,
    /// `anc[j]` is the ancestor of `idx` at level `j`; `anc[0]` is the leaf.
    anc: Vec<Node<N>>,
    // Scratch space, so that accepting a signature allocates nothing.
    next_path: Vec<Node<N>>,
    next_anc: Vec<Node<N>>,
}

impl<const N: usize> Receiver<N> {
    /// Starts from a full path, as the first signature carries one. Returns
    /// `None` if the path does not lead from `leaf` to `root`.
    #[must_use]
    pub fn new(root: Node<N>, idx: u64, leaf: Node<N>, path: &[Node<N>]) -> Option<Self> {
        let h = path.len();
        let mut anc = Vec::with_capacity(h);
        (climb(idx, leaf, path, &mut anc) == root).then(|| Self {
            root,
            idx,
            path: path.to_vec(),
            anc,
            next_path: Vec::with_capacity(h),
            next_anc: Vec::with_capacity(h),
        })
    }

    /// The leaf index this receiver holds.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.idx
    }

    /// The path this receiver holds.
    #[must_use]
    pub fn path(&self) -> &[Node<N>] {
        &self.path
    }

    /// Number of delta nodes this receiver needs for leaf `b`.
    #[must_use]
    pub fn needed(&self, b: u64) -> usize {
        levels(self.idx, b).saturating_sub(1)
    }

    /// Rebuilds the path of leaf `b` into `out` from `delta` and the kept
    /// state, without verifying it.
    ///
    /// # Errors
    ///
    /// [`Error::BadIndex`] if `b` is the held leaf or outside the tree,
    /// [`Error::TooShort`] if `delta` has fewer nodes than [`Self::needed`].
    #[inline]
    pub fn rebuild(&self, b: u64, delta: &[Node<N>], out: &mut Vec<Node<N>>) -> Result<(), Error> {
        let d = levels(self.idx, b);
        if d == 0 || d > self.path.len() {
            return Err(Error::BadIndex);
        }
        if delta.len() < d - 1 {
            return Err(Error::TooShort { needed: d - 1 });
        }
        out.clear();
        out.extend_from_slice(&delta[..d - 1]); // new: below the fork
        out.push(self.anc[d - 1]); // computed while verifying the held leaf
        out.extend_from_slice(&self.path[d..]); // shared: above the fork
        Ok(())
    }

    /// Rebuilds the path of leaf `b`, verifies it against the root with the
    /// ordinary climb, and on success replaces the kept state.
    ///
    /// # Errors
    ///
    /// As [`Self::rebuild`], plus [`Error::BadRoot`] if the path does not
    /// verify. The state is unchanged on error.
    pub fn accept(&mut self, b: u64, leaf: Node<N>, delta: &[Node<N>]) -> Result<(), Error> {
        let mut next_path = std::mem::take(&mut self.next_path);
        let rebuilt = self.rebuild(b, delta, &mut next_path);
        let verified = rebuilt.and_then(|()| {
            if climb(b, leaf, &next_path, &mut self.next_anc) == self.root {
                Ok(())
            } else {
                Err(Error::BadRoot)
            }
        });
        self.next_path = next_path;
        verified?;
        std::mem::swap(&mut self.path, &mut self.next_path);
        std::mem::swap(&mut self.anc, &mut self.next_anc);
        self.idx = b;
        Ok(())
    }
}

/// The standard verification climb: hashes from `leaf` to the root using
/// `path`, recording the ancestors at levels `0..h` in `anc`.
#[inline]
pub fn climb<const N: usize>(
    idx: u64,
    leaf: Node<N>,
    path: &[Node<N>],
    anc: &mut Vec<Node<N>>,
) -> Node<N> {
    anc.clear();
    let mut node = leaf;
    for (j, sibling) in path.iter().enumerate() {
        anc.push(node);
        node = if (idx >> j) & 1 == 1 {
            parent(sibling, &node)
        } else {
            parent(&node, sibling)
        };
    }
    node
}

/// A whole Merkle tree in memory, for tests and experiments.
#[derive(Debug, Clone)]
pub struct Tree<const N: usize> {
    /// `levels[j][k]` is node `k` of level `j`; level 0 holds the leaves.
    levels: Vec<Vec<Node<N>>>,
}

impl<const N: usize> Tree<N> {
    /// Builds a tree of height `h` whose leaf `i` is `leaf(i)`.
    #[must_use]
    pub fn new(h: usize, leaf: impl Fn(u64) -> Node<N>) -> Self {
        let mut levels = vec![(0..1u64 << h).map(leaf).collect::<Vec<_>>()];
        for _ in 0..h {
            let below = levels.last().expect("starts with the leaf level");
            levels.push(
                below
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[left, right]| parent(left, right))
                    .collect(),
            );
        }
        Self { levels }
    }

    /// A tree whose leaves are hashes of their index.
    #[must_use]
    pub fn demo(h: usize) -> Self {
        Self::new(h, |i| {
            let digest = Sha256::digest(i.to_le_bytes());
            let mut out = [0; N];
            out.copy_from_slice(&digest[..N]);
            out
        })
    }

    /// Height of the tree.
    #[must_use]
    pub fn height(&self) -> usize {
        self.levels.len() - 1
    }

    /// The root.
    #[must_use]
    pub fn root(&self) -> Node<N> {
        self.levels[self.height()][0]
    }

    /// Leaf `idx`.
    #[must_use]
    pub fn leaf(&self, idx: u64) -> Node<N> {
        self.levels[0][idx as usize]
    }

    /// The authentication path of leaf `idx`, lowest level first.
    #[must_use]
    pub fn path(&self, idx: u64) -> Vec<Node<N>> {
        (0..self.height())
            .map(|j| self.levels[j][((idx >> j) ^ 1) as usize])
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receiver<const N: usize>(tree: &Tree<N>, idx: u64) -> Receiver<N> {
        Receiver::new(tree.root(), idx, tree.leaf(idx), &tree.path(idx))
            .expect("honest path verifies")
    }

    /// Theorem 1 and its converse, exhaustively: from every held leaf, every
    /// other leaf decodes exactly when the prefix has `levels - 1` nodes or
    /// more, and the rebuilt path is the true one. Covers held > target too.
    #[test]
    fn every_pair_decodes_exactly_when_the_prefix_is_long_enough() {
        const H: usize = 6;
        let tree = Tree::<32>::demo(H);
        for held in 0..1u64 << H {
            let start = receiver(&tree, held);
            for b in (0..1u64 << H).filter(|&b| b != held) {
                let path = tree.path(b);
                let need = levels(held, b) - 1;
                for len in 0..=H {
                    let mut rx = start.clone();
                    let got = rx.accept(b, tree.leaf(b), &path[..len]);
                    if len >= need {
                        assert_eq!(got, Ok(()), "held {held}, b {b}, len {len}");
                        assert_eq!((rx.index(), rx.path()), (b, &path[..]));
                        // The new state is the one a fresh verification gives.
                        assert_eq!(rx.anc, receiver(&tree, b).anc);
                    } else {
                        assert_eq!(got, Err(Error::TooShort { needed: need }));
                        assert_eq!(rx.index(), held);
                    }
                }
            }
        }
    }

    #[test]
    fn encode_serves_every_receiver_between_base_and_target() {
        const H: usize = 6;
        let tree = Tree::<32>::demo(H);
        for b in 1..1u64 << H {
            let path = tree.path(b);
            for base in 0..b {
                let delta = encode(&path, base, b);
                for held in base..b {
                    assert_eq!(receiver(&tree, held).accept(b, tree.leaf(b), delta), Ok(()));
                }
            }
        }
    }

    #[test]
    fn consecutive_delta_has_trailing_ones_many_nodes() {
        let tree = Tree::<32>::demo(8);
        for a in 0..255u64 {
            assert_eq!(
                encode(&tree.path(a + 1), a, a + 1).len(),
                a.trailing_ones() as usize
            );
        }
    }

    #[test]
    fn wrong_delta_or_wrong_state_is_rejected_and_changes_nothing() {
        let tree = Tree::<24>::demo(8);
        let (a, b) = (37, 41);
        let path = tree.path(b);
        let mut delta = encode(&path, a, b).to_vec();
        delta[0][0] ^= 1;
        let mut rx = receiver(&tree, a);
        assert_eq!(rx.accept(b, tree.leaf(b), &delta), Err(Error::BadRoot));
        assert_eq!((rx.index(), rx.path()), (a, &tree.path(a)[..]));

        // A corrupted cache can only cause a rejection.
        let mut stale = receiver(&tree, a);
        stale.anc[levels(a, b) - 1][3] ^= 0x80;
        assert_eq!(
            stale.accept(b, tree.leaf(b), encode(&path, a, b)),
            Err(Error::BadRoot)
        );

        assert_eq!(rx.accept(a, tree.leaf(a), &[]), Err(Error::BadIndex));
        assert_eq!(rx.accept(1 << 8, tree.leaf(0), &path), Err(Error::BadIndex));
        assert!(Receiver::new(tree.root(), b, tree.leaf(a), &path).is_none());
    }
}
