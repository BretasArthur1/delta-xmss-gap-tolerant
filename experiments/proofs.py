#!/usr/bin/env python3
"""Replay external finalization proofs against real Solana vote participation.

Alpenglow votes do not land on chain, so participation comes from the last
TowerBFT blocks before Alpenglow activated (between slots 459,652,995 and
459,653,042). Each TowerSync vote lists the validator's last 31 voted slots,
so fetching every 16th block rebuilds who voted on which slot.

For each slot the script builds one compact proof (notarization approvals
from 20% of stake, finalization votes from 60%, section 2.3) and counts the
path bytes a client that follows the chain receives under three encodings.

Proxy caveats: TowerBFT participation stands in for Alpenglow participation,
and stake comes from today's getVoteAccounts, not from the window's epoch.

Run:  [RPC_URL=...] python3 experiments/proofs.py [--start S] [--slots N] [--every K]
Writes experiments/results/proofs-<S>-<N>-every<K>.csv and prints a table.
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


def load_stake():
    """{vote account: activated stake}, today's snapshot, cached per day."""
    path = os.path.join(DATA, f"stake-{datetime.date.today()}.json")
    if not os.path.exists(path):
        res = rpc("getVoteAccounts", [{"commitment": "finalized"}])["result"]
        stake = {v["votePubkey"]: v["activatedStake"] for v in res["current"] + res["delinquent"]}
        os.makedirs(DATA, exist_ok=True)
        with open(path, "w") as f:
            json.dump(stake, f)
    with open(path) as f:
        return json.load(f)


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


def replay(votes, stake, every):
    """Path nodes per vote under each encoding, for a client checking every `every`-th slot."""
    total = sum(stake.values())
    by_slot, prev_vote = {}, {}
    for acct, slots in votes.items():
        for a, b in zip([None] + slots, slots):
            by_slot.setdefault(b, set()).add(acct)
            prev_vote[(acct, b)] = a  # the validator's own previous voted slot
    checked = sorted(by_slot)[::every]
    rows = []
    held = {t: {} for t in VOTE_TYPES}  # type -> {acct: slot of the path the client caches}
    for s in checked:
        row = {"slot": s, "votes": 0, "hits": 0, "sig_bytes": 0,
               "full": 0, "dxmss": 0, "ours": 0}
        for t, (off, sig, share) in VOTE_TYPES.items():
            proof = select_proof(by_slot[s], stake, total, share, set(held[t]))
            if proof is None:
                row = None
                break
            for acct in proof:
                h_slot = held[t].get(acct)
                if h_slot is not None and h_slot // SLOTS_PER_EPOCH != s // SLOTS_PER_EPOCH:
                    h_slot = None  # new epoch, new tree: the cached path is useless
                row["votes"] += 1
                row["sig_bytes"] += sig
                row["full"] += H
                if h_slot is None:
                    row["dxmss"] += H
                    row["ours"] += H
                else:
                    row["hits"] += 1
                    a, b = leaf(h_slot, off), leaf(s, off)
                    # Delta-XMSS decodes only from the signer's previous signature
                    row["dxmss"] += d(a, b) if h_slot == prev_vote[(acct, s)] else H
                    row["ours"] += d(a, b) - 1
                held[t][acct] = s
        if row:
            rows.append(row)
    return rows


# ---------------------------------------------------------------- report


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", type=int, default=459_651_900)
    ap.add_argument("--slots", type=int, default=1000)
    ap.add_argument("--every", type=int, default=1, help="client checks every k-th slot")
    args = ap.parse_args()

    votes = load_votes(args.start, args.slots)
    stake = load_stake()
    unknown = sum(1 for a in votes if a not in stake)
    print(f"{len(votes)} validators voted in the window; {unknown} have no stake today and are skipped\n")
    votes = {a: s for a, s in votes.items() if a in stake}

    rows = replay(votes, stake, args.every)
    n = len(rows)
    votes_tot = sum(r["votes"] for r in rows)
    hit = sum(r["hits"] for r in rows) / votes_tot
    print(f"### Slots {args.start}..{args.start + args.slots - 1}, client checks every {args.every}\n")
    print(f"{n} proofs, {votes_tot / n:.1f} votes per proof, cache hit rate {hit:.1%}\n")
    print("| Encoding | Path bytes per vote | Proof bytes (mean) | Proof bytes (max) | vs full paths |")
    print("|---|---|---|---|---|")
    full_mean = sum(r["sig_bytes"] + r["full"] * NODE for r in rows) / n
    for key, label in [("full", "Full path"), ("dxmss", "Delta-XMSS"), ("ours", "Ours, with feedback")]:
        sizes = [r["sig_bytes"] + r[key] * NODE for r in rows]
        mean = sum(sizes) / n
        per_vote = sum(r[key] for r in rows) * NODE / votes_tot
        print(f"| {label} | {per_vote:.1f} | {mean:,.0f} | {max(sizes):,} | {mean / full_mean:.1%} |")

    out = os.path.join(HERE, "results", f"proofs-{args.start}-{args.slots}-every{args.every}.csv")
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
