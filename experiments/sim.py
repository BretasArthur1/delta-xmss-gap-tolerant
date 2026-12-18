#!/usr/bin/env python3
"""Counting simulator for authentication-path delta encodings.

Counts the path nodes each strategy puts on the wire. No signatures are
produced: path bytes depend only on leaf indices and on which messages
arrive. A self-test on a real hash tree checks the decoding rule first.

Two parts. The first uses independent loss and writes results/preliminary.csv.
The second uses a bursty channel, adds an erasure-code baseline and a floor
that no scheme can beat, and writes results/bursty.csv. Recovery counts are
checked against closed forms as the tables are built.

Run:  python3 experiments/sim.py
Prints Markdown tables.
"""
import csv
import hashlib
import os
import random

# ---------------------------------------------------------------- core rule


def d(a: int, b: int) -> int:
    """Number of lowest levels on which the paths of leaves a and b differ."""
    return (a ^ b).bit_length()


# ---------------------------------------------------------------- self-test


def _tree(h):
    lv = [[hashlib.sha256(b"leaf%d" % i).digest() for i in range(1 << h)]]
    for _ in range(h):
        p = lv[-1]
        lv.append([hashlib.sha256(p[i] + p[i + 1]).digest() for i in range(0, len(p), 2)])
    return lv


def _verify(lv, h, idx, path):
    node = lv[0][idx]
    anc = [node]
    for j in range(h):
        node = hashlib.sha256(path[j] + node if (idx >> j) & 1 else node + path[j]).digest()
        anc.append(node)
    return node == lv[h][0], anc


def selftest(h=6):
    """Rebuild every path from every cached one and check it reaches the root.

    The delta is encoded against `base`; the receiver holds `held`, any index
    between base and b. It must decode with only levels 0..d(base,b)-2 sent.
    """
    lv = _tree(h)
    full = lambda i: [lv[j][(i >> j) ^ 1] for j in range(h)]
    n = 1 << h
    for b in range(1, n):
        for base in range(b):
            sent = full(b)[: max(d(base, b) - 1, 0)]
            for held in range(base, b):
                ok, anc = _verify(lv, h, held, full(held))
                assert ok
                k = d(held, b)
                assert k - 1 <= len(sent)
                path = sent[: k - 1] + [anc[k - 1]] + full(held)[k:]
                assert _verify(lv, h, b, path)[0], (base, held, b)
    return n


# ---------------------------------------------------------------- channel


def losses(n, p, burst, rng):
    """Loss flags for n messages; message 0 always arrives.

    burst=None gives independent losses. Otherwise a two-state Gilbert channel:
    every message sent in the bad state is lost, the long-run loss rate is p,
    and runs of loss are geometric with mean `burst` messages. Independent loss
    is the special case burst = 1/(1-p).
    """
    lost = [False] * n
    if burst is None:
        for i in range(1, n):
            lost[i] = rng.random() < p
        return lost
    r = 1 / burst                # bad -> good
    q = r * p / (1 - p)          # good -> bad, chosen so the stationary loss rate is p
    assert q <= 1
    bad = rng.random() < p
    for i in range(1, n):
        lost[i] = bad
        bad = rng.random() >= r if bad else rng.random() < q
    return lost


def leave_bad(p, burst):
    """Probability that a loss is followed by a delivery."""
    return 1 - p if burst is None else 1 / burst


# ---------------------------------------------------------------- strategies

STRATEGIES = [
    ("full", "Full path", None),
    ("dxmss", "Delta-XMSS, full path on desync", None),
    ("dxmss_len", "Delta-XMSS, decoding when the delta is long enough", None),
    ("ours", "Ours, receiver states its base", None),
    ("ours_k", "Ours, base 2 back, no feedback", 2),
    ("ours_k", "Ours, base 4 back, no feedback", 4),
    ("ours_k", "Ours, base 8 back, no feedback", 8),
]


def run(h, indices, lost, kind, k):
    """Return (nodes per message sent, number of full-path recoveries).

    A delta is a prefix of the new path, so a receiver holding index `held`
    can decode b exactly when the prefix covers the levels on which the two
    paths differ (Theorem 1). "dxmss" is Delta-XMSS as published, where any
    missed signature desynchronizes the receiver; "dxmss_len" gives it the
    prefix rule as well.
    """
    costs, recov = [h], 0
    held = indices[0]  # first message: full path, always delivered
    for i in range(1, len(indices)):
        b, prev = indices[i], indices[i - 1]
        if kind == "full":
            c = h
        elif kind == "dxmss":
            c = d(prev, b)  # the changed nodes; nu(idx)+1 for consecutive indices
            if not lost[i] and held != prev:
                c += h
                recov += 1
        elif kind == "dxmss_len":
            c = d(prev, b)
            if not lost[i] and d(held, b) > c:
                c += h
                recov += 1
        elif kind == "ours":
            c = d(held, b) - 1
        else:  # ours_k
            base = indices[max(0, i - k)]
            c = d(base, b) - 1  # nodes sent; they cover levels 0..c-1
            if not lost[i] and d(held, b) - 1 > c:
                c += h
                recov += 1
        if not lost[i]:
            held = b
        costs.append(c)
    return costs, recov


def run_ec(h, indices, lost, n, rho):
    """Block erasure code over Delta-XMSS deltas: the coding baseline.

    Messages 1.. are grouped in blocks of n. Each carries its Delta-XMSS delta
    (s = d(prev, b) nodes) plus rho parity nodes of an ideal MDS code over all
    delta nodes of its block, so any S received symbols recover the block
    (S = delta nodes in the block). The sender can compute the parity ahead of
    time because paths depend only on indices.

    A message verifies on arrival when its delta is long enough for the newest
    path the receiver knows (the prefix rule; always true right after its
    predecessor). Otherwise it waits for the block to decode. If the block
    ends undecoded, the receiver asks for a full path for each waiting message
    its stored deltas cannot reach. If the receiver enters a block without the
    path of the block's predecessor, the code cannot help and it asks for a
    full path at once.

    Returns (nodes per message sent, recoveries, delay per received message),
    the delay counted in messages between arrival and verification.
    """
    N = len(indices)
    s = [0] + [d(indices[i - 1], indices[i]) for i in range(1, N)]
    costs = [h] + [s[i] + rho for i in range(1, N)]
    delays, recov = [0], 0
    known = 0  # highest position whose path the receiver knows
    for start in range(1, N, n):
        end = min(start + n, N)
        S = sum(s[start:end])
        got, decoded, waiting = 0, False, []
        for i in range(start, end):
            if lost[i]:
                continue
            got += s[i] + rho
            if decoded:
                delays.append(0)
            elif d(indices[known], indices[i]) <= s[i]:
                delays.append(0)
                known = i
            elif known < start - 1:
                costs[i] += h
                recov += 1
                delays.append(0)
                known = i
            else:
                waiting.append(i)
            if not decoded and known >= start - 1 and got >= S:
                decoded = True
                delays += [i - w for w in waiting]
                waiting = []
                known = end - 1
        last = known  # block ended undecoded: chain the waiting messages
        for w in waiting:
            if min(d(indices[known], indices[w]), d(indices[last], indices[w])) > s[w]:
                costs[w] += h
                recov += 1
            last = w
            delays.append(end - 1 - w)
        known = max(known, last)
    return costs, recov, delays


def predicted_recoveries(indices, p, burst, sent):
    """Expected recoveries per 1,000 messages, in closed form.

    `sent(i)` is the number of levels the delta of message i covers. A received
    message that follows a run of l losses needs a full path when the paths of
    the two indices differ on more levels than that. In the stationary channel
    such a run precedes a received message with probability
    p * r^2 * (1-r)^(l-1), where r is the chance that a loss is followed by a
    delivery.
    """
    r = leave_bad(p, burst)
    total = 0.0
    for i in range(1, len(indices)):
        w, c = p * r * r, sent(i)
        for l in range(1, i):
            if w < 1e-12:
                break
            if d(indices[i - l - 1], indices[i]) > c:
                total += w
            w *= 1 - r
    return 1000 * total / len(indices)


def floor_nodes(h, indices, lost):
    """Nodes the receiver must be given for each message it receives.

    A receiver whose last verified index is a knows no node of the path of b
    below level d(a, b) - 1, whatever it stored (section 4.4). So this is a
    floor for every scheme that ends with the standard path, with any delay.
    """
    out, held = [h], indices[0]
    for i in range(1, len(indices)):
        if not lost[i]:
            out.append(d(held, indices[i]) - 1)
            held = indices[i]
    return out


def selftest_model():
    """Sanity properties of the strategies on random loss patterns."""
    rng = random.Random(7)
    for h, indices in ((10, list(range(1 << 10))), (19, [16 * s for s in range(2000)])):
        for _ in range(40):
            p, burst = rng.choice([0.0, 0.01, 0.1, 0.3]), rng.choice([None, 2, 8])
            lost = losses(len(indices), p, burst, rng)
            received = lost.count(False)
            published = run(h, indices, lost, "dxmss", None)[1]
            prefix = run(h, indices, lost, "dxmss_len", None)[1]
            assert prefix <= published
            floor = sum(floor_nodes(h, indices, lost))
            for kind, k in [("dxmss", None), ("dxmss_len", None), ("ours", None), ("ours_k", 1), ("ours_k", 8)]:
                costs, _ = run(h, indices, lost, kind, k)
                assert sum(c for c, l in zip(costs, lost) if not l) >= floor, kind
            for n, rho in EC:
                _, rec, delays = run_ec(h, indices, lost, n, rho)
                assert len(delays) == received       # every received message is verified once
                assert rec <= prefix                 # coding never adds recoveries
                assert all(0 <= w < n for w in delays)
                assert p or (rec == 0 and not any(delays))


# ---------------------------------------------------------------- reporting


def pct(xs, q):
    s = sorted(xs)
    return s[min(len(s) - 1, int(q * len(s)))]


def mean_se(xs):
    m = sum(xs) / len(xs)
    if len(xs) < 2:
        return m, 0.0
    var = sum((x - m) ** 2 for x in xs) / (len(xs) - 1)
    return m, (var / len(xs)) ** 0.5


SCENARIOS = [
    # name, tree height, node bytes, leaf indices signed in order, trials
    ("XMSS-SHA2_10_256", 10, 32, list(range(1 << 10)), 200),
    ("XMSS-SHA2_20_256 (first 20,000)", 20, 32, list(range(20000)), 10),
    ("Alpenglow Ax, one vote type, one epoch", 19, 24, [16 * s for s in range(18000)], 10),
]
LOSS = [0.0, 0.01, 0.05, 0.10]

# Bursty runs: same trees, more trials, so that rare recoveries are counted well.
BURSTY_SCENARIOS = [
    ("XMSS-SHA2_10_256", 10, 32, list(range(1 << 10)), 1000),
    ("Alpenglow Ax, one vote type, one epoch", 19, 24, [16 * s for s in range(18000)], 60),
]
BURSTY_LOSS = [0.01, 0.10]
BURSTS = [None, 2, 4, 8]          # None = independent loss
BURSTY_K = [1, 2, 4, 8, 16]
EC = [(16, 1), (16, 2), (32, 1), (32, 2)]   # (block length, parity nodes per message)


def iid_tables(out):
    rows = []
    for name, h, nbytes, indices, trials in SCENARIOS:
        for p in LOSS:
            print(f"### {name}, loss {p:.0%}\n")
            print("| Strategy | Mean nodes | Mean bytes | p99 nodes | Max nodes | Recoveries per 1,000 |")
            print("|---|---|---|---|---|---|")
            for kind, label, k in STRATEGIES:
                rng = random.Random(1)
                allc, rec = [], 0
                for _ in range(trials if p else 1):
                    c, r = run(h, indices, losses(len(indices), p, None, rng), kind, k)
                    allc += c
                    rec += r
                mean = sum(allc) / len(allc)
                row = [name, p, label, round(mean, 3), round(mean * nbytes, 1),
                       pct(allc, 0.99), max(allc), round(1000 * rec / len(allc), 2)]
                rows.append(row)
                print(f"| {label} | {row[3]:.2f} | {row[4]:.1f} | {row[5]} | {row[6]} | {row[7]:.2f} |")
            print()
    with open(os.path.join(out, "preliminary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "loss", "strategy", "mean_nodes", "mean_bytes",
                    "p99_nodes", "max_nodes", "recoveries_per_1000"])
        w.writerows(rows)


def bursty_tables(out):
    """Every strategy sees the same loss patterns (one list per trial)."""
    rows = []
    for name, h, nbytes, indices, trials in BURSTY_SCENARIOS:
        n = len(indices)
        for p in BURSTY_LOSS:
            for burst in BURSTS:
                rng = random.Random(2)
                patterns = [losses(n, p, burst, rng) for _ in range(trials)]
                r = leave_bad(p, burst)
                label_b = "independent" if burst is None else f"mean burst {burst}"
                print(f"### {name}, loss {p:.0%}, {label_b}\n")
                print("| Strategy | Mean bytes | ± | Recoveries per 1,000 | ± | Predicted | On arrival | Mean wait of the rest |")
                print("|---|---|---|---|---|---|---|---|")

                def report(label, per_trial, predicted=None):
                    """per_trial: list of (costs, recoveries, delays or None)."""
                    b, bse = mean_se([sum(c) / len(c) * nbytes for c, _, _ in per_trial])
                    rc, rse = mean_se([1000 * rv / len(c) for c, rv, _ in per_trial])
                    dl = [x for _, _, ds in per_trial if ds for x in ds]
                    late = [x for x in dl if x]
                    arr = 1 - len(late) / len(dl) if dl else 1.0
                    wait = sum(late) / len(late) if late else 0.0
                    if predicted is not None:  # closed form must agree with the count
                        assert abs(rc - predicted) <= 5 * rse + 0.02 * predicted + 0.01, (label, rc, predicted)
                    rows.append([name, p, burst or "iid", label, round(b, 2), round(bse, 3),
                                 round(rc, 3), round(rse, 3),
                                 "" if predicted is None else round(predicted, 3),
                                 round(arr, 5), round(wait, 2)])
                    pr = "" if predicted is None else f"{predicted:.2f}"
                    print(f"| {label} | {b:.1f} | {bse:.2f} | {rc:.2f} | {rse:.2f} | {pr} | {arr:.2%} | {wait:.1f} |")

                dx = lambda i: d(indices[i - 1], indices[i])
                report("Delta-XMSS", [run(h, indices, l, "dxmss", None) + (None,) for l in patterns],
                       1000 * p * r)
                report("Delta-XMSS, prefix rule", [run(h, indices, l, "dxmss_len", None) + (None,) for l in patterns],
                       predicted_recoveries(indices, p, burst, dx))
                report("Ours, with feedback", [run(h, indices, l, "ours", None) + (None,) for l in patterns])
                for k in BURSTY_K:
                    report(f"Ours, k = {k}", [run(h, indices, l, "ours_k", k) + (None,) for l in patterns],
                           predicted_recoveries(indices, p, burst,
                                                lambda i: d(indices[max(0, i - k)], indices[i])))
                for bn, rho in EC:
                    report(f"Coded Delta-XMSS, n = {bn}, parity {rho}",
                           [run_ec(h, indices, l, bn, rho) for l in patterns])
                fl = [floor_nodes(h, indices, l) for l in patterns]
                fb, fse = mean_se([sum(c) / len(c) * nbytes for c in fl])
                rows.append([name, p, burst or "iid", "Floor, per received message",
                             round(fb, 2), round(fse, 3), "", "", "", "", ""])
                print(f"| Floor, per received message | {fb:.1f} | {fse:.2f} | | | | | |")
                print()
    with open(os.path.join(out, "bursty.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scenario", "loss", "mean_burst", "strategy", "mean_bytes", "se_bytes",
                    "recoveries_per_1000", "se_recoveries", "predicted_recoveries",
                    "verified_on_arrival", "mean_wait_messages"])
        w.writerows(rows)


def main():
    n = selftest()
    selftest_model()
    print(f"self-test passed: every path rebuilt for a {n}-leaf tree\n")
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
    os.makedirs(out, exist_ok=True)
    iid_tables(out)
    print("## Bursty loss and the coding baseline\n")
    bursty_tables(out)


if __name__ == "__main__":
    main()
