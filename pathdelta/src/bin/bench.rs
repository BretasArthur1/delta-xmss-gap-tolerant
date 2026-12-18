//! Times the encoder and decoder next to the hashing every verifier does.
//!
//! For each case it reports nanoseconds per operation: the median over
//! `ROUNDS` rounds of `ITERS` calls each, with inputs and outputs passed
//! through `black_box`. On x86-64 it also reports time-stamp counter ticks,
//! which run at a constant rate and are not core cycles when the core runs
//! above or below its base frequency. Output is CSV on standard output.

use std::hint::black_box;
use std::time::Instant;

use pathdelta::{Node, Receiver, Tree, climb, encode};

const ROUNDS: usize = 101;
const ITERS: u32 = 20_000;

/// Time-stamp counter, or 0 where there is none to read.
fn ticks() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: RDTSC is available on every x86-64 CPU and has no preconditions.
    return unsafe { core::arch::x86_64::_rdtsc() };
    #[cfg(not(target_arch = "x86_64"))]
    0
}

/// Median nanoseconds and median counter ticks per call of `f`.
#[derive(Clone, Copy)]
struct Cost {
    ns: f64,
    ticks: f64,
}

fn time(mut f: impl FnMut()) -> Cost {
    let (mut ns, mut tk) = (Vec::with_capacity(ROUNDS), Vec::with_capacity(ROUNDS));
    for _ in 0..ROUNDS {
        let (start, t0) = (Instant::now(), ticks());
        for _ in 0..ITERS {
            f();
        }
        let t1 = ticks();
        ns.push(start.elapsed().as_nanos() as f64 / f64::from(ITERS));
        tk.push((t1 - t0) as f64 / f64::from(ITERS));
    }
    ns.sort_by(f64::total_cmp);
    tk.sort_by(f64::total_cmp);
    Cost {
        ns: ns[ROUNDS / 2],
        ticks: tk[ROUNDS / 2],
    }
}

fn case<const N: usize>(label: &str, tree: &Tree<N>, a: u64, b: u64) {
    let h = tree.height();
    let (path, leaf) = (tree.path(b), tree.leaf(b));
    let rx = Receiver::new(tree.root(), a, tree.leaf(a), &tree.path(a)).expect("honest path");
    let delta = encode(&path, a, b).to_vec();

    let mut wire: Vec<Node<N>> = Vec::with_capacity(h);
    let enc = time(|| {
        wire.clear();
        wire.extend_from_slice(encode(black_box(&path), black_box(a), black_box(b)));
        black_box(&wire);
    });
    let mut out = Vec::with_capacity(h);
    let dec = time(|| {
        rx.rebuild(black_box(b), black_box(&delta), &mut out)
            .expect("long enough");
        black_box(&out);
    });
    let mut anc = Vec::with_capacity(h);
    let verify = time(|| {
        black_box(climb(
            black_box(b),
            black_box(leaf),
            black_box(&path),
            &mut anc,
        ));
    });
    // Decode, verify and replace the state, alternating between the two
    // leaves so that every call does the full work.
    let back = encode(&tree.path(a), b, a).to_vec();
    let leaf_a = tree.leaf(a);
    let mut live = rx.clone();
    let accept = time(|| {
        live.accept(b, black_box(leaf), black_box(&delta))
            .expect("verifies");
        live.accept(a, black_box(leaf_a), black_box(&back))
            .expect("verifies");
    });
    println!(
        "{label},{h},{N},{a},{b},{},{},{},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1},{:.1}",
        h * N,
        (delta.len() + 1) * N, // Delta-XMSS sends one node more for the same pair
        delta.len() * N,
        enc.ns,
        dec.ns,
        verify.ns,
        accept.ns / 2.0,
        enc.ticks,
        dec.ticks,
        verify.ticks,
        accept.ticks / 2.0,
    );
}

fn main() {
    println!(
        "case,height,node_bytes,held,target,full_path_bytes,delta_xmss_bytes,ours_bytes,encode_ns,decode_ns,verify_path_ns,accept_ns,encode_ticks,decode_ticks,verify_path_ticks,accept_ticks"
    );
    // The setting of the Delta-XMSS benchmark: XMSS-SHA2_10_256, index idx to
    // idx + 1 for idx with 0 to 5 trailing ones.
    let xmss = Tree::<32>::demo(10);
    for nu in 0..=5u32 {
        let idx = (1u64 << nu) - 1;
        case(&format!("xmss10 nu={nu}"), &xmss, idx, idx + 1);
    }
    // Across a gap: g = 8 and g = 64 from a base with no trailing ones.
    case("xmss10 gap=8", &xmss, 512, 520);
    case("xmss10 gap=64", &xmss, 512, 576);
    // The Ax tree: 19 levels of 24-byte nodes, same vote type one slot and
    // one leader window later (16 leaves per slot).
    let ax = Tree::<24>::demo(19);
    case("ax slot 1000 to 1001", &ax, 16 * 1000, 16 * 1001);
    case("ax slot 1001 to 1002", &ax, 16 * 1001, 16 * 1002);
    case("ax slot 1003 to 1007", &ax, 16 * 1003, 16 * 1007);
}
