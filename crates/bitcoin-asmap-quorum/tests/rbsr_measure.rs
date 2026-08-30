//! Does reconciling actually beat shipping the claim? Measured, not asserted.

use bitcoin_asmap_quorum::AsmapEntry;
use bitcoin_asmap_quorum::rbsr::{EntrySet, reconcile};

/// Deterministic synthetic map of `n` entries, seeded so runs are comparable.
fn base(n: usize) -> Vec<AsmapEntry> {
    (0..n)
        .map(|i| AsmapEntry {
            ip_prefix: format!(
                "{}.{}.{}.0/24",
                (i >> 16) % 223 + 1,
                (i >> 8) % 256,
                i % 256
            ),
            asn: 1000 + (i as u32 % 60000),
        })
        .collect()
}

fn json_bytes(entries: &[AsmapEntry]) -> usize {
    serde_json::to_vec(entries)
        .expect("entries serialize")
        .len()
}

#[test]
fn reconciliation_cost_scales_with_difference_not_set_size() {
    let n = 410_000;
    let full = base(n);
    let whole_claim = json_bytes(&full);
    let local = EntrySet::new(full.clone());

    println!(
        "\nset size: {n} entries, whole claim as JSON: {whole_claim} bytes ({:.1} MB)",
        whole_claim as f64 / 1_048_576.0
    );
    println!(
        "gossipsub default max_transmit_size: 65536 bytes  ->  {:.0}x over\n",
        whole_claim as f64 / 65536.0
    );
    println!(
        "{:>10} {:>8} {:>12} {:>10} {:>14}",
        "differing", "rounds", "bytes", "vs claim", "fits 64KiB msg"
    );

    for diff in [0usize, 1, 10, 100, 1_000, 10_000] {
        let mut theirs = full.clone();
        for e in theirs.iter_mut().take(diff) {
            e.asn = e.asn.wrapping_add(7);
        }
        let remote = EntrySet::new(theirs);
        let r = reconcile(&local, &remote);
        assert_eq!(
            r.learned.len(),
            diff,
            "must learn exactly the differing entries"
        );
        println!(
            "{:>10} {:>8} {:>12} {:>9.4}% {:>14}",
            diff,
            r.rounds,
            r.bytes,
            100.0 * r.bytes as f64 / whole_claim as f64,
            if r.bytes <= 65536 {
                "yes"
            } else {
                "no (chunked)"
            }
        );
    }
    println!();
}

/// The announcement is what actually fixes the size problem: it is a fixed
/// couple of hundred bytes no matter how large the claim is.
#[test]
fn the_announcement_is_constant_size_and_always_fits() {
    use bitcoin_asmap_quorum::rbsr::{ClaimAnnouncement, EntrySet};
    println!(
        "\n{:>10} {:>16} {:>14} {:>10}",
        "entries", "claim JSON", "announcement", "fits"
    );
    for n in [1_000usize, 100_000, 410_000, 1_000_000] {
        let set = EntrySet::new(base(n));
        let ann = ClaimAnnouncement {
            epoch: 1_772_726_400,
            sender_id: "12D3KooWQX9VUAs4V375omTedRoX94gGVrmBoXakvyXUqpvBDhzt".into(),
            claim_hash: "0".repeat(64),
            entry_count: n,
            root: set.root(),
        };
        let a = serde_json::to_vec(&ann)
            .expect("announcement serializes")
            .len();
        let c = json_bytes(&base(n));
        println!(
            "{n:>10} {c:>16} {a:>14} {:>10}",
            if a <= 65536 { "yes" } else { "no" }
        );
        assert!(a <= 512, "announcement must stay small: {a} bytes at n={n}");
    }
    println!();
}
