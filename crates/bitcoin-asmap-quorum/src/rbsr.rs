//! Range-based set reconciliation for claim entries.
//!
//! A claim carrying a real asmap is ~410k entries, roughly 18 MB as JSON —
//! about 288x gossipsub's 64 KiB default `max_transmit_size`, so a full claim
//! cannot be published at all (issue #4). But two operators deriving maps from
//! the same public RIS data agree on almost everything, so the *difference*
//! between their claims is tiny. This module transfers the difference instead
//! of the set.
//!
//! The protocol is the standard range-based reconciliation construction: both
//! sides hold their entries sorted by a deterministic key, exchange
//! `(count, xor)` fingerprints over key ranges, and recurse only into ranges
//! whose fingerprints disagree. Ranges small enough to be cheap are sent
//! outright. Because XOR is commutative and associative, a fingerprint depends
//! on a range's *membership* and not on insertion order.
//!
//! # Determinism across peers
//!
//! Keys and entry hashes come from SHA-256, never from [`std::hash`]. That is
//! deliberate: `DefaultHasher`'s algorithm is explicitly unspecified across
//! Rust releases, so two peers built with different toolchains would derive
//! different keys for identical entries and never converge — and would do so
//! silently, since each side's own tests would pass. A reconciliation protocol
//! needs a hash that is part of the wire format.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

use crate::AsmapEntry;

/// Sub-ranges a disagreeing range is split into per round.
///
/// Binary bisection needs log2(n) rounds; 16-way needs log16(n). For a 410k
/// entry map that is ~19 rounds versus ~5, and each round is a network
/// round trip, so the branching factor is the dominant latency term.
pub const BRANCHING: usize = 16;

/// Hard cap on round trips, so a protocol bug or a hostile peer cannot spin
/// forever. `log16` of any plausible set is far below this.
pub const MAX_ROUNDS: usize = 64;

/// A range at or below this many entries is sent outright rather than split.
///
/// Sized so a leaf comfortably fits one gossipsub message alongside framing.
pub const LEAF_MAX: usize = 16;

/// Deterministic 64-bit ordering key for an entry, from SHA-256 of its prefix.
pub fn entry_key(prefix: &str) -> u64 {
    let mut h = Sha256::new();
    h.update(b"asmap-rbsr:key:");
    h.update(prefix.as_bytes());
    let d = h.finalize();
    u64::from_be_bytes(d[..8].try_into().expect("sha256 yields 32 bytes"))
}

/// Deterministic 64-bit fingerprint of a whole entry (prefix *and* ASN).
///
/// Distinct from [`entry_key`] so that two peers holding the same prefix with
/// different ASNs sort to the same position but produce different XOR
/// contributions — which is what makes a disagreement visible.
pub fn entry_fingerprint(entry: &AsmapEntry) -> u64 {
    let mut h = Sha256::new();
    h.update(b"asmap-rbsr:entry:");
    h.update(entry.ip_prefix.as_bytes());
    h.update(b"|");
    h.update(entry.asn.to_be_bytes());
    let d = h.finalize();
    u64::from_be_bytes(d[..8].try_into().expect("sha256 yields 32 bytes"))
}

/// A claim's entries indexed by [`entry_key`], ready to reconcile.
#[derive(Debug, Clone, Default)]
pub struct EntrySet {
    entries: BTreeMap<u64, AsmapEntry>,
}

impl EntrySet {
    /// Index a claim's entries.
    ///
    /// Two entries colliding on [`entry_key`] means two identical prefixes;
    /// the later one wins, matching the tally's own last-write behaviour.
    pub fn new(entries: impl IntoIterator<Item = AsmapEntry>) -> Self {
        Self {
            entries: entries
                .into_iter()
                .map(|e| (entry_key(&e.ip_prefix), e))
                .collect(),
        }
    }

    /// Number of indexed entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when the set holds no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The entries, in key order.
    pub fn entries(&self) -> impl Iterator<Item = &AsmapEntry> {
        self.entries.values()
    }

    /// Consume the set, yielding its entries in key order.
    pub fn into_entries(self) -> Vec<AsmapEntry> {
        self.entries.into_values().collect()
    }

    /// `(count, xor)` over the inclusive key range `[lo, hi]`.
    pub fn fingerprint(&self, lo: u64, hi: u64) -> Fingerprint {
        let mut count = 0usize;
        let mut xor = 0u64;
        for entry in self.entries.range(lo..=hi).map(|(_, e)| e) {
            count += 1;
            xor ^= entry_fingerprint(entry);
        }
        Fingerprint { lo, hi, count, xor }
    }

    /// Fingerprint over the whole key space.
    pub fn root(&self) -> Fingerprint {
        self.fingerprint(u64::MIN, u64::MAX)
    }

    /// The entry stored under `key`, if any.
    pub fn get(&self, key: u64) -> Option<&AsmapEntry> {
        self.entries.get(&key)
    }

    /// Entries within the inclusive key range `[lo, hi]`.
    pub fn range(&self, lo: u64, hi: u64) -> Vec<AsmapEntry> {
        self.entries
            .range(lo..=hi)
            .map(|(_, e)| e.clone())
            .collect()
    }

    /// Split `[lo, hi]` into up to [`BRANCHING`] sub-ranges of roughly equal
    /// *item count*, and fingerprint each.
    ///
    /// Splitting by item count rather than by key midpoint keeps the recursion
    /// balanced even when keys cluster, so the round-trip bound holds on real
    /// data rather than only on uniformly distributed keys.
    pub fn split(&self, lo: u64, hi: u64) -> Vec<Fingerprint> {
        let keys: Vec<u64> = self.entries.range(lo..=hi).map(|(k, _)| *k).collect();
        if keys.len() <= 1 {
            return vec![self.fingerprint(lo, hi)];
        }
        let buckets = BRANCHING.min(keys.len());
        let per = keys.len().div_ceil(buckets);
        let mut out = Vec::with_capacity(buckets);
        let mut start = lo;
        for chunk in keys.chunks(per) {
            let last = *chunk.last().expect("chunks are non-empty");
            // The final bucket must extend to `hi` so the split covers the
            // whole range: a key the local side lacks but the peer holds can
            // sit past our last key and must not fall outside every bucket.
            let end = if last == *keys.last().expect("non-empty") {
                hi
            } else {
                last
            };
            out.push(self.fingerprint(start, end));
            if end == u64::MAX {
                break;
            }
            start = end + 1;
        }
        out
    }
}

/// A `(count, xor)` summary of one inclusive key range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    /// Inclusive lower key bound.
    pub lo: u64,
    /// Inclusive upper key bound.
    pub hi: u64,
    /// Entries the sender holds in this range.
    pub count: usize,
    /// XOR of [`entry_fingerprint`] over those entries.
    pub xor: u64,
}

/// A peer's answer about a batch of ranges.
///
/// A reply can carry both settled ranges *and* ranges needing another round —
/// they are not alternatives. An earlier draft returned one or the other, which
/// silently dropped every unsettled range as soon as any range settled, so
/// reconciliation stopped early and converged only by luck.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// Ranges the sender settled by sending its entries outright.
    pub settled: Vec<(u64, u64)>,
    /// The sender's entries across `settled`, in key order.
    pub entries: Vec<AsmapEntry>,
    /// Ranges that still disagree and need another round.
    pub fingerprints: Vec<Fingerprint>,
}

impl Reply {
    /// True when nothing is left to exchange.
    pub fn is_done(&self) -> bool {
        self.entries.is_empty() && self.fingerprints.is_empty()
    }
}

/// Outcome of a completed reconciliation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Entries the peer holds that we lacked, or held with a different ASN.
    ///
    /// The delta, useful for logging and metrics. Reconstruction uses
    /// [`Self::settled`] and [`Self::settled_entries`] instead, because the
    /// delta alone cannot express an entry the peer *lacks*.
    pub learned: Vec<AsmapEntry>,
    /// Key ranges the peer resolved by sending its full contents.
    ///
    /// Within these ranges the peer's entries are known exactly, so our own
    /// contents there can be replaced wholesale. Outside them both sides'
    /// fingerprints matched, which means identical membership.
    pub settled: Vec<(u64, u64)>,
    /// Every entry the peer sent for [`Self::settled`], unfiltered.
    pub settled_entries: Vec<AsmapEntry>,
    /// Round trips consumed.
    pub rounds: usize,
    /// Total bytes of reconciliation messages exchanged, both directions.
    pub bytes: usize,
}

/// The responder half: answer a peer's fingerprints with our own view.
///
/// Per range: stay silent where we agree, settle by sending entries where both
/// sides are small enough, and re-split where they are not.
pub fn respond(set: &EntrySet, incoming: &[Fingerprint]) -> Reply {
    let mut reply = Reply::default();
    for fp in incoming {
        let mine = set.fingerprint(fp.lo, fp.hi);
        if mine == *fp {
            continue;
        }
        // Settle on our own size alone. Requiring *both* sides to be small
        // does not terminate: a peer holding 0 entries in a contested range
        // cannot split it any further, so the range would be re-sent forever.
        // Sending what we have -- even nothing -- always makes progress.
        if mine.count <= LEAF_MAX {
            reply.settled.push((fp.lo, fp.hi));
            reply.entries.extend(set.range(fp.lo, fp.hi));
        } else {
            reply.fingerprints.extend(set.split(fp.lo, fp.hi));
        }
    }
    reply
}

/// Drive a full reconciliation between two in-memory sets.
///
/// The reference driver: it runs both halves locally so the protocol can be
/// tested and measured without a network. A networked implementation alternates
/// [`respond`] across a request/response stream exchanging these same values,
/// and `rounds` is exactly the number of round trips that would cost.
pub fn reconcile(local: &EntrySet, remote: &EntrySet) -> Reconciled {
    let mut out = Reconciled::default();
    let mut pending = vec![local.root()];

    while !pending.is_empty() && out.rounds < MAX_ROUNDS {
        out.rounds += 1;
        out.bytes += encoded_len(&pending);

        let reply = respond(remote, &pending);
        out.bytes += encoded_len(&reply);
        if reply.is_done() {
            break;
        }
        out.settled.extend(reply.settled.iter().copied());
        out.settled_entries.extend(reply.entries.iter().cloned());
        out.learned.extend(reply.entries);

        // Answer with OUR fingerprint for each range the peer could not
        // settle -- never echo the peer's own value back, or it compares its
        // fingerprint against itself, concludes we agree, and stops early.
        let mut next = Vec::new();
        for rfp in &reply.fingerprints {
            let lfp = local.fingerprint(rfp.lo, rfp.hi);
            if lfp == *rfp {
                continue;
            }
            next.push(lfp);
        }
        pending = next;
    }

    // Keep only what actually differs from what we already hold.
    out.learned.retain(|e| {
        let k = entry_key(&e.ip_prefix);
        local
            .get(k)
            .is_none_or(|mine| entry_fingerprint(mine) != entry_fingerprint(e))
    });
    out.learned.sort_by_key(|e| entry_key(&e.ip_prefix));
    out.learned.dedup_by_key(|e| entry_key(&e.ip_prefix));
    out
}

/// Serialized size of a value, for measuring what the wire would carry.
fn encoded_len<T: Serialize>(v: &T) -> usize {
    serde_json::to_vec(v).map(|b| b.len()).unwrap_or(0)
}

/// What a node gossips instead of a full claim.
///
/// This is the piece that makes the size problem go away: it is a fixed ~200
/// bytes regardless of how large the claim is, so it always fits a gossipsub
/// message. A peer that already agrees can tell so from `claim_hash` alone and
/// do nothing further. A peer that disagrees reconciles the difference over a
/// request/response stream and reconstructs the sender's entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimAnnouncement {
    /// Round this claim belongs to.
    pub epoch: u64,
    /// Claimed sender, checked against the transport source exactly as a full
    /// claim's `sender_id` is.
    pub sender_id: String,
    /// Hash of the sender's full claim, in the existing `claim_hash` form.
    ///
    /// This is what makes reconciliation safe to trust: after rebuilding what
    /// it believes the sender holds, a receiver recomputes this and compares.
    /// A mismatch means the reconstruction is wrong or the peer lied, and the
    /// claim must be discarded rather than tallied.
    pub claim_hash: String,
    /// How many entries the sender holds, so a receiver can size the work and
    /// reject an implausible announcement before reconciling at all.
    pub entry_count: usize,
    /// Fingerprint over the sender's whole key space, so a receiver that
    /// already agrees can skip the exchange entirely.
    pub root: Fingerprint,
}

/// Why a reconstructed claim was rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildError {
    /// The rebuilt entry count disagrees with the announcement.
    CountMismatch {
        /// Entries the announcement promised.
        announced: usize,
        /// Entries actually rebuilt.
        rebuilt: usize,
    },
    /// The rebuilt entries do not hash to the announced `claim_hash`.
    ///
    /// Either reconciliation did not converge or the peer announced a hash it
    /// cannot back. Both are fatal: the entries must not be tallied.
    HashMismatch {
        /// Hash the announcement promised.
        announced: String,
        /// Hash of what was actually rebuilt.
        rebuilt: String,
    },
}

impl std::fmt::Display for RebuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CountMismatch { announced, rebuilt } => {
                write!(f, "announced {announced} entries but rebuilt {rebuilt}")
            }
            Self::HashMismatch { announced, rebuilt } => {
                write!(f, "announced claim_hash {announced} but rebuilt {rebuilt}")
            }
        }
    }
}

impl std::error::Error for RebuildError {}

/// Rebuild a peer's claim from our own set plus what reconciliation taught us,
/// and prove the result is exactly what the peer announced.
///
/// The proof is the point. Reconciliation is an optimisation over "send me
/// everything", and an optimisation that silently returns the wrong set would
/// corrupt the tally in a way no downstream check would catch. Recomputing
/// `claim_hash` over the reconstruction reduces trust in the reconciliation
/// back to trust in a hash the sender already committed to.
pub fn rebuild_and_verify(
    local: &EntrySet,
    settled: &[(u64, u64)],
    settled_entries: &[AsmapEntry],
    announcement: &ClaimAnnouncement,
    hash_claim: impl Fn(u64, &str, &[AsmapEntry]) -> String,
) -> Result<Vec<AsmapEntry>, RebuildError> {
    let mut rebuilt: BTreeMap<u64, AsmapEntry> = local
        .entries()
        .map(|e| (entry_key(&e.ip_prefix), e.clone()))
        .collect();
    // Inside a settled range the peer's contents are known exactly, so drop
    // ours first. Without this, an entry we hold and the peer does not would
    // survive into their reconstructed claim and the hash check would fail --
    // correctly, but with no way to tell a lying peer from our own extras.
    for (lo, hi) in settled {
        let doomed: Vec<u64> = rebuilt.range(*lo..=*hi).map(|(k, _)| *k).collect();
        for k in doomed {
            rebuilt.remove(&k);
        }
    }
    for e in settled_entries {
        rebuilt.insert(entry_key(&e.ip_prefix), e.clone());
    }

    let entries: Vec<AsmapEntry> = rebuilt.into_values().collect();
    if entries.len() != announcement.entry_count {
        return Err(RebuildError::CountMismatch {
            announced: announcement.entry_count,
            rebuilt: entries.len(),
        });
    }

    let hash = hash_claim(announcement.epoch, &announcement.sender_id, &entries);
    if hash != announcement.claim_hash {
        return Err(RebuildError::HashMismatch {
            announced: announcement.claim_hash.clone(),
            rebuilt: hash,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    /// Pinned wire value. Changing it is a protocol break, not a refactor.
    const GOLDEN_KEY: u64 = 0x9bf0_66c8_e4b1_52d0;

    fn e(prefix: &str, asn: u32) -> AsmapEntry {
        AsmapEntry {
            ip_prefix: prefix.to_string(),
            asn,
        }
    }

    fn many(n: usize) -> Vec<AsmapEntry> {
        (0..n)
            .map(|i| e(&format!("10.{}.{}.0/24", i / 256, i % 256), 100 + i as u32))
            .collect()
    }

    /// The wire hashes must be stable forever: two peers that disagree on
    /// these derive different keys for identical entries and never converge.
    /// Pinning them here means a change that would break interoperability
    /// cannot land silently.
    #[test]
    fn key_and_fingerprint_are_pinned() {
        assert_eq!(entry_key("1.2.3.0/24"), GOLDEN_KEY);
        let k = entry_key("1.2.3.0/24");
        assert_eq!(k, entry_key("1.2.3.0/24"), "key is deterministic");
        assert_ne!(k, entry_key("1.2.3.0/25"), "prefix length changes the key");
        let a = entry_fingerprint(&e("1.2.3.0/24", 64512));
        assert_eq!(a, entry_fingerprint(&e("1.2.3.0/24", 64512)));
        assert_ne!(
            a,
            entry_fingerprint(&e("1.2.3.0/24", 64513)),
            "ASN is covered"
        );
    }

    /// A range fingerprint must depend on membership, not insertion order.
    #[test]
    fn fingerprint_is_order_independent() {
        let mut fwd = many(200);
        let rev: Vec<AsmapEntry> = fwd.iter().rev().cloned().collect();
        fwd.rotate_left(37);
        assert_eq!(EntrySet::new(fwd).root(), EntrySet::new(rev).root());
    }

    /// Identical sets settle in one round having learned nothing.
    #[test]
    fn agreement_is_detected_immediately() {
        let s = EntrySet::new(many(5_000));
        let r = reconcile(&s, &EntrySet::new(many(5_000)));
        assert_eq!(r.learned.len(), 0);
        assert_eq!(r.rounds, 1);
    }

    /// The property that matters: whatever the divergence, reconciliation
    /// finds exactly the entries the peer holds that we do not.
    #[test]
    fn converges_on_every_shape_of_divergence() {
        let base = many(5_000);
        for (name, remote) in [
            ("changed ASN", {
                let mut v = base.clone();
                v[0].asn = 999;
                v[2_500].asn = 999;
                v[4_999].asn = 999;
                v
            }),
            ("peer has extra", {
                let mut v = base.clone();
                v.push(e("203.0.113.0/24", 65001));
                v.push(e("198.51.100.0/24", 65002));
                v
            }),
            ("peer is missing some", base[..4_000].to_vec()),
            ("peer is empty", vec![]),
            (
                "disjoint",
                many(200)
                    .iter()
                    .map(|x| e(&format!("172.{}", &x.ip_prefix[3..]), x.asn))
                    .collect(),
            ),
        ] {
            let local = EntrySet::new(base.clone());
            let rem = EntrySet::new(remote.clone());
            let r = reconcile(&local, &rem);

            let mut expected: Vec<AsmapEntry> = rem
                .entries()
                .filter(|x| {
                    local
                        .get(entry_key(&x.ip_prefix))
                        .is_none_or(|m| entry_fingerprint(m) != entry_fingerprint(x))
                })
                .cloned()
                .collect();
            expected.sort_by_key(|x| entry_key(&x.ip_prefix));
            assert_eq!(r.learned, expected, "case: {name}");
        }
    }

    /// Stand-in for `claim_hash`, in the same canonical form: entries sorted
    /// by (prefix, asn), hashed with the epoch and sender.
    fn hash_claim(epoch: u64, sender: &str, entries: &[AsmapEntry]) -> String {
        let mut v = entries.to_vec();
        v.sort_by(|a, b| a.ip_prefix.cmp(&b.ip_prefix).then(a.asn.cmp(&b.asn)));
        let mut h = Sha256::new();
        h.update(format!("epoch={epoch}\nsender={sender}\n").as_bytes());
        for e in &v {
            h.update(format!("{}|{}\n", e.ip_prefix, e.asn).as_bytes());
        }
        hex::encode(h.finalize())
    }

    fn announce(epoch: u64, sender: &str, set: &EntrySet) -> ClaimAnnouncement {
        let entries: Vec<AsmapEntry> = set.entries().cloned().collect();
        ClaimAnnouncement {
            epoch,
            sender_id: sender.to_string(),
            claim_hash: hash_claim(epoch, sender, &entries),
            entry_count: entries.len(),
            root: set.root(),
        }
    }

    /// The property the whole design rests on: after reconciling, a receiver
    /// rebuilds the sender's claim and it hashes to the announced value --
    /// across every shape of divergence, including entries the peer lacks.
    #[test]
    fn reconstruction_verifies_against_the_announced_claim_hash() {
        let base = many(4_000);
        for (name, theirs) in [
            ("changed", {
                let mut v = base.clone();
                v[3].asn = 777;
                v[3_999].asn = 778;
                v
            }),
            ("peer has extra", {
                let mut v = base.clone();
                v.push(e("203.0.113.0/24", 65001));
                v
            }),
            ("peer lacks some", {
                let mut v = base.clone();
                v.truncate(3_900);
                v
            }),
            ("both directions", {
                let mut v = base.clone();
                v.truncate(3_950);
                v[10].asn = 4242;
                v.push(e("198.51.100.7/32", 65099));
                v
            }),
        ] {
            let local = EntrySet::new(base.clone());
            let remote = EntrySet::new(theirs.clone());
            let ann = announce(9, "peer-a", &remote);

            let r = reconcile(&local, &remote);
            let rebuilt =
                rebuild_and_verify(&local, &r.settled, &r.settled_entries, &ann, hash_claim)
                    .unwrap_or_else(|e| panic!("case {name}: {e}"));

            assert_eq!(rebuilt, EntrySet::new(theirs).into_entries(), "case {name}");
        }
    }

    /// A peer announcing a hash it cannot back must be rejected, not tallied.
    #[test]
    fn a_dishonest_announcement_is_rejected() {
        let base = many(1_000);
        let mut theirs = base.clone();
        theirs[0].asn = 5;
        let local = EntrySet::new(base);
        let remote = EntrySet::new(theirs);

        let mut ann = announce(9, "peer-a", &remote);
        ann.claim_hash = "0".repeat(64);
        let r = reconcile(&local, &remote);
        assert!(matches!(
            rebuild_and_verify(&local, &r.settled, &r.settled_entries, &ann, hash_claim),
            Err(RebuildError::HashMismatch { .. })
        ));

        let mut ann2 = announce(9, "peer-a", &remote);
        ann2.entry_count += 1;
        assert!(matches!(
            rebuild_and_verify(&local, &r.settled, &r.settled_entries, &ann2, hash_claim),
            Err(RebuildError::CountMismatch { .. })
        ));
    }

    /// Applying what we learned must reproduce the peer's set exactly --
    /// otherwise a receiver cannot recompute the peer's `claim_hash` and has
    /// no way to check it reconstructed the claim faithfully.
    #[test]
    fn learned_entries_reconstruct_the_peer_set() {
        let base = many(3_000);
        let mut theirs = base.clone();
        theirs[7].asn = 4242;
        theirs.push(e("203.0.113.9/32", 65010));
        theirs.remove(1_000);

        let local = EntrySet::new(base);
        let remote = EntrySet::new(theirs.clone());
        let r = reconcile(&local, &remote);

        // Start from ours, apply the diff, drop what the peer does not have.
        let mut rebuilt: BTreeMap<u64, AsmapEntry> = local
            .entries()
            .map(|x| (entry_key(&x.ip_prefix), x.clone()))
            .collect();
        for x in &r.learned {
            rebuilt.insert(entry_key(&x.ip_prefix), x.clone());
        }
        rebuilt.retain(|k, _| remote.get(*k).is_some());

        let got: Vec<AsmapEntry> = rebuilt.into_values().collect();
        let want = EntrySet::new(theirs).into_entries();
        assert_eq!(got, want, "reconstruction must be exact");
    }
}
