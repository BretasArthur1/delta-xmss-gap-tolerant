#!/usr/bin/env python3
"""Replay external finalization proofs against real Solana vote participation.

Alpenglow votes do not land on chain, so participation comes from the last
TowerBFT blocks before Alpenglow activated (between slots 459,652,995 and
459,653,042). Each TowerSync vote lists the validator's last 31 voted slots,
so fetching every 16th block rebuilds who voted on which slot.

For each slot the script builds one compact proof (notarization approvals
from 20% of stake, finalization votes from 60%, section 2.3) and counts the
path bytes a client receives under each encoding. The client checks every
slot, or one slot per leader window (--every 4).

Proxy caveats: TowerBFT participation stands in for Alpenglow participation,
and stake comes from one getVoteAccounts snapshot, not from the window's epoch.

Run:  [RPC_URL=...] python3 experiments/proofs.py [--start S ...] [--slots N]
          [--every K] [--pick last|first] [--stake FILE]
Writes experiments/results/proofs-<S>-<N>-every<K>-<pick>.csv and prints a table.
"""
import argparse
import csv
import datetime
import lzma
import http.client
import json
import os
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from sim import d

URL = os.environ.get("RPC_URL", "https://api.mainnet-beta.solana.com")  # keep API keys out of the repo
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")

H, NODE = 19, 24             # Ax tree height and node size (section 2.3)
SLOTS_PER_EPOCH = 18_000     # Ax tree: 2^15 slot subtrees, 16 leaves per slot
KS = (1, 2, 4, 8, 16)        # no-feedback mode: delta against the validator's vote k back
VOTE_TYPES = {               # type: (leaf offset in slot, signature bytes, stake share)
    "notar_approval": (0, 952, 0.20),
    "finalization": (9, 24, 0.60),
}
STRIDE = 16                  # fetch every 16th block; a tower covers 31 slots


# ---------------------------------------------------------------- data


def rpc(method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for attempt in range(8):
        try:
            req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
            return json.loads(urllib.request.urlopen(req, timeout=120).read())
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError):
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"{method} failed after retries")


def towers_in_block(slot):
    """{vote account: voted slots} from the TowerSync votes in one block, or None if skipped."""
    res = rpc("getBlock", [slot, {"encoding": "jsonParsed", "transactionDetails": "full",
                                  "rewards": False, "maxSupportedTransactionVersion": 1}])
    if not res.get("result"):
        return None
    out = {}
    for tx in res["result"]["transactions"]:
        for ix in tx["transaction"]["message"]["instructions"]:
            if ix.get("program") == "vote" and ix["parsed"]["type"].startswith("towersync"):
                info = ix["parsed"]["info"]
                slots = [lk["slot"] for lk in info["towerSync"]["lockouts"]]
                out.setdefault(info["voteAccount"], set()).update(slots)
    return out


def load_votes(start, n):
    """{vote account: sorted voted slots in [start, start+n)}, cached under data/."""
    path = os.path.join(DATA, f"votes-{start}-{n}.json.xz")
    if os.path.exists(path):
        with lzma.open(path, "rt") as f:
            return json.load(f)
    def fetch(block):
        for s in range(block, block + 8):  # step past skipped slots
            got = towers_in_block(s)
            if got is not None:
                break
        print(f"  block {block}: {len(got or {})} towers", flush=True)
        return got or {}

    votes = {}
    with ThreadPoolExecutor(4) as pool:
        for got in pool.map(fetch, range(start + 24, start + n + 31, STRIDE)):
            for acct, slots in got.items():
                votes.setdefault(acct, set()).update(x for x in slots if start <= x < start + n)
    votes = {a: sorted(s) for a, s in votes.items()}
    os.makedirs(DATA, exist_ok=True)
    with lzma.open(path, "wt", preset=9) as f:
        json.dump(votes, f)
    return votes


def load_stake(path=None):
    """{vote account: activated stake} and the snapshot's file name.

    Uses `path` if given, else the newest snapshot cached under data/, else
    fetches today's. Runs that are compared must share one snapshot.
    """
    if path is None:
        cached = sorted(f for f in os.listdir(DATA) if f.startswith("stake-")) if os.path.isdir(DATA) else []
        path = os.path.join(DATA, cached[-1] if cached else f"stake-{datetime.date.today()}.json")
    if not os.path.exists(path):
        res = rpc("getVoteAccounts", [{"commitment": "finalized"}])["result"]
        stake = {v["votePubkey"]: v["activatedStake"] for v in res["current"] + res["delinquent"]}
        os.makedirs(DATA, exist_ok=True)
        with open(path, "w") as f:
            json.dump(stake, f)
    with open(path) as f:
        return json.load(f), os.path.basename(path)


# ---------------------------------------------------------------- proof selection


def select_proof(voters, stake, total, share, held):
    """Pick the validators whose votes of one type go into a slot's proof.

    voters: vote accounts that voted on this slot.
    stake:  {vote account: stake}; total: all active stake.
    share:  stake fraction the proof must reach (0.20 or 0.60).
    held:   vote accounts the client already caches a path for, for this
            vote type. Their votes cost a delta; the rest cost a full path.
    Returns a list of vote accounts whose stake sums to >= share * total,
    or None if the voters cannot reach it.
    """
    # Greedy by stake, as section 2.3 assumes; `held` is unused. Ties break
    # on the account so every run picks the same set.
    picked, acc = [], 0
    for a in sorted(voters, key=lambda a: (-stake[a], a)):
        if acc >= share * total:
            break
        picked.append(a)
        acc += stake[a]
    return picked if acc >= share * total else None


# ---------------------------------------------------------------- replay


def leaf(slot, offset):
    return (slot % SLOTS_PER_EPOCH) * 16 + offset


def replay(votes, stake, every, pick="last"):
    """Path nodes per vote under each encoding, one row per proof the client checks.

    The client checks one slot in every window of `every` slots (windows are
    aligned to multiples of `every`, as leader windows are). `pick` says which:
    the last slot of the window that has a proof, or the first. Finalizing a
    block finalizes its ancestors, so the last one covers the whole window.

    Returns (rows, slots that received votes, slots among them with no proof).
    """
    total = sum(stake.values())
    by_slot, prev_vote, pos = {}, {}, {}
    for acct, slots in votes.items():
        for i, (a, b) in enumerate(zip([None] + slots, slots)):
            by_slot.setdefault(b, set()).add(acct)
            prev_vote[(acct, b)] = a  # the validator's own previous voted slot
            pos[(acct, b)] = i
    proofs = {}
    for s in by_slot:
        p = {t: select_proof(by_slot[s], stake, total, share, ()) for t, (_, _, share) in VOTE_TYPES.items()}
        if all(v is not None for v in p.values()):
            proofs[s] = p
    windows = {}
    for s in sorted(proofs, reverse=(pick == "last")):
        windows.setdefault(s // every, s)  # keeps the first slot seen in each window
    rows = []
    held = {t: {} for t in VOTE_TYPES}  # type -> {acct: slot of the path the client caches}
    for s in sorted(windows.values()):
        row = {"slot": s, "votes": 0, "hits": 0, "sig_bytes": 0,
               "full": 0, "dxmss": 0, "dxmss_prefix": 0, "ours": 0}
        for k in KS:
            row[f"ours_k{k}"] = row[f"rec_k{k}"] = 0
        for t, (off, sig, _) in VOTE_TYPES.items():
            row["n_" + t] = len(proofs[s][t])
            for acct in proofs[s][t]:
                h_slot = held[t].get(acct)
                if h_slot is not None and h_slot // SLOTS_PER_EPOCH != s // SLOTS_PER_EPOCH:
                    h_slot = None  # new epoch, new tree: the cached path is useless
                row["votes"] += 1
                row["sig_bytes"] += sig
                row["full"] += H
                if h_slot is None:
                    row["dxmss"] += H
                    row["dxmss_prefix"] += H
                    row["ours"] += H
                else:
                    row["hits"] += 1
                    a, b = leaf(h_slot, off), leaf(s, off)
                    # A Delta-XMSS delta is taken against the signer's previous
                    # signature and covers the levels on which those two paths differ.
                    sent = d(leaf(prev_vote[(acct, s)], off), b)
                    # As published, the receiver must hold exactly that previous path.
                    row["dxmss"] += sent if h_slot == prev_vote[(acct, s)] else H
                    # With the prefix rule (Theorem 1) it decodes whenever the delta is long enough.
                    row["dxmss_prefix"] += sent if d(a, b) <= sent else H
                    row["ours"] += d(a, b) - 1
                # Without feedback the validator encodes against its own vote k back,
                # knowing nothing of the client. The client applies the prefix rule;
                # if the delta is too short it asks for a full path, and we count both.
                # ponytail: a full path whenever the vote k back is outside this epoch
                # or our data; a real sender would clamp to its first vote of the epoch.
                i, mine = pos[(acct, s)], votes[acct]
                for k in KS:
                    base = mine[i - k] if i >= k else None
                    if base is None or base // SLOTS_PER_EPOCH != s // SLOTS_PER_EPOCH:
                        row[f"ours_k{k}"] += H
                        continue
                    c = d(leaf(base, off), leaf(s, off)) - 1
                    row[f"ours_k{k}"] += c
                    if h_slot is None or d(leaf(h_slot, off), leaf(s, off)) - 1 > c:
                        row[f"ours_k{k}"] += H
                        row[f"rec_k{k}"] += 1
                held[t][acct] = s
        rows.append(row)
    return rows, len(by_slot), len(by_slot) - len(proofs)


# ---------------------------------------------------------------- report


def pct(xs, q):
    s = sorted(xs)
    return s[min(len(s) - 1, int(q * len(s)))]


def report(title, rows):
    n = len(rows)
    votes_tot = sum(r["votes"] for r in rows)
    hit = sum(r["hits"] for r in rows) / votes_tot
    print(f"### {title}\n")
    print(f"{n} proofs, {votes_tot / n:.1f} votes per proof, cache hit rate {hit:.2%}")
    for t in VOTE_TYPES:
        c = [r["n_" + t] for r in rows]
        print(f"{t}: {min(c)} to {max(c)} votes per proof, mean {sum(c) / n:.1f}")
    print()
    print("| Encoding | Path bytes per vote | Proof bytes, mean | median | p99 | max | vs full paths | Full-path requests per 1,000 votes |")
    print("|---|---|---|---|---|---|---|---|")
    full_mean = sum(r["sig_bytes"] + r["full"] * NODE for r in rows) / n
    for key, label in [("full", "Full path"), ("dxmss", "Delta-XMSS, as published"),
                       ("dxmss_prefix", "Delta-XMSS, prefix rule"), ("ours", "Ours, with feedback")] + [
                           (f"ours_k{k}", f"Ours, no feedback, k = {k}") for k in KS]:
        sizes = [r["sig_bytes"] + r[key] * NODE for r in rows]
        mean = sum(sizes) / n
        per_vote = sum(r[key] for r in rows) * NODE / votes_tot
        rk = key.replace("ours_k", "rec_k")
        rec = f"{1000 * sum(r[rk] for r in rows) / votes_tot:.2f}" if rk != key else ""
        print(f"| {label} | {per_vote:.1f} | {mean:,.0f} | {pct(sizes, 0.5):,} | {pct(sizes, 0.99):,} "
              f"| {max(sizes):,} | {mean / full_mean:.1%} | {rec} |")
    print()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", type=int, nargs="+", default=[459_642_900],
                    help="first slot of each window; several windows are also pooled")
    ap.add_argument("--slots", type=int, default=10_000)
    ap.add_argument("--every", type=int, default=1, help="client checks one slot per window of this many")
    ap.add_argument("--pick", choices=["last", "first"], default="last", help="which slot of the window")
    ap.add_argument("--stake", help="stake snapshot file (default: newest cached)")
    args = ap.parse_args()

    stake, snapshot = load_stake(args.stake)
    pooled = []
    for start in args.start:
        votes = load_votes(start, args.slots)
        unknown = sum(1 for a in votes if a not in stake)
        cast = sum(len(s) for s in votes.values())
        print(f"{len(votes)} validators cast {cast:,} votes in the window; "
              f"{unknown} have no stake in {snapshot} and are skipped")
        votes = {a: s for a, s in votes.items() if a in stake}
        rows, voted, unproved = replay(votes, stake, args.every, args.pick)
        print(f"{voted} slots received votes, {unproved} of them never reached the stake a proof needs\n")
        report(f"Slots {start}..{start + args.slots - 1}, one proof per {args.every} slot(s), "
               f"{args.pick} slot of each window", rows)
        name = f"proofs-{start}-{args.slots}-every{args.every}-{args.pick}.csv"
        with open(os.path.join(HERE, "results", name), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
        pooled += rows
    if len(args.start) > 1:
        report(f"All {len(args.start)} windows pooled", pooled)


if __name__ == "__main__":
    main()
