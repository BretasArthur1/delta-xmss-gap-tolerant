//! Replays a lossy stream on a real hash tree and prints what went on the wire.
//!
//! Usage: replay <height> <node bytes: 24|32> <leaf stride> <messages> <mode> [k]
//! Modes: `fb` (receiver states its index), `k` (base k messages back),
//! `dx` (Delta-XMSS deltas, decoded when long enough).
//! Standard input: one character per message, `1` if it is lost.
//! Output: path nodes sent (full-path recoveries included), then recoveries.
//! Every delivered message is verified against the root, so the run fails
//! loudly if any path is rebuilt wrongly. `experiments/crosscheck.py` compares
//! the output with the counting simulator.

use std::io::Read;

use pathdelta::{Error, Receiver, Tree, encode, levels};

fn run<const N: usize>(
    h: usize,
    stride: u64,
    lost: &[bool],
    mode: &str,
    k: usize,
) -> (usize, usize) {
    let tree = Tree::<N>::demo(h);
    let index = |i: usize| stride * i as u64;
    let fresh =
        |b: u64| Receiver::new(tree.root(), b, tree.leaf(b), &tree.path(b)).expect("honest path");
    let mut rx = fresh(0); // message 0 carries a full path and always arrives
    let (mut nodes, mut recoveries) = (h, 0);
    for i in 1..lost.len() {
        let b = index(i);
        let path = tree.path(b);
        let delta = match mode {
            "fb" => encode(&path, rx.index(), b),
            "k" => encode(&path, index(i.saturating_sub(k)), b),
            "dx" => &path[..levels(index(i - 1), b)],
            _ => panic!("unknown mode {mode}"),
        };
        nodes += delta.len();
        if lost[i] {
            continue;
        }
        // A Delta-XMSS receiver keeps no ancestors, so it needs one node more.
        let short = mode == "dx" && levels(rx.index(), b) > delta.len();
        match if short {
            Err(Error::TooShort { needed: 0 })
        } else {
            rx.accept(b, tree.leaf(b), delta)
        } {
            Ok(()) => assert_eq!(rx.path(), &path[..]),
            Err(Error::TooShort { .. }) => {
                nodes += h;
                recoveries += 1;
                rx = fresh(b);
            }
            Err(e) => panic!("message {i}: {e}"),
        }
    }
    (nodes, recoveries)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let num = |i: usize| args[i].parse::<usize>().expect("numeric argument");
    let (h, n, stride, count, mode) = (num(1), num(2), num(3) as u64, num(4), args[5].as_str());
    let k = args.get(6).map_or(1, |s| s.parse().expect("numeric k"));
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .expect("loss pattern on stdin");
    let lost: Vec<bool> = input.trim().bytes().map(|c| c == b'1').collect();
    assert_eq!(lost.len(), count, "one loss flag per message");
    let (nodes, recoveries) = match n {
        24 => run::<24>(h, stride, &lost, mode, k),
        32 => run::<32>(h, stride, &lost, mode, k),
        _ => panic!("node size must be 24 or 32"),
    };
    println!("{nodes} {recoveries}");
}
