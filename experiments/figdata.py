"""Writes the small data files the paper's charts read, from results/*.csv.

Usage: python3 experiments/figdata.py   (writes paper/figures/data/)
"""
import csv, glob, math, os

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")
OUT = os.path.join(HERE, "..", "paper", "figures", "data")


def rows(name):
    return list(csv.DictReader(open(os.path.join(RES, name))))


def write(name, header, lines):
    with open(os.path.join(OUT, name), "w") as f:
        f.write(" ".join(header) + "\n")
        for line in lines:
            f.write(" ".join(str(x) for x in line) + "\n")


def exact_levels(g, h):
    """E[d(a, a+g)] for a uniform on [0, 2^h - g): the sum in the proof of Theorem 2,
    with the terms below M equal to 1 and the others not yet bounded."""
    M = math.ceil(math.log2(g)) if g > 1 else 0
    return M + sum(g * (2 ** (h - m) - 1) / (2**h - g) for m in range(M, h))


def check_exact():
    d = lambda a, b: (a ^ b).bit_length()
    for h in (4, 6):
        for g in range(1, 2**h):
            brute = sum(d(a, a + g) for a in range(2**h - g)) / (2**h - g)
            assert abs(brute - exact_levels(g, h)) < 1e-12, (h, g)


def gap():
    check_exact()
    lines = []
    for g in range(1, 257):
        M = math.ceil(math.log2(g)) if g > 1 else 0
        lines.append((g, M + 1, f"{M + 2 * g / 2**M - 1:.4f}", f"{exact_levels(g, 10) - 1:.4f}", f"{exact_levels(g, 19) - 1:.4f}"))
    write("gap.dat", ["g", "simple", "bound", "exact10", "exact19"], lines)
    pre = [r for r in rows("preliminary.csv") if float(r["loss"]) == 0]
    pts = []
    for r in pre:
        per = {"XMSS-SHA2_10_256": 1, "Alpenglow Ax, one vote type, one epoch": 16}.get(r["scenario"])
        if per is None:
            continue
        s = r["strategy"]
        k = 1 if s.startswith("Ours, receiver states") else int(s.split()[2]) if s.startswith("Ours, base") else None
        if k:
            pts.append(("sim10" if per == 1 else "sim19", per * k, r["mean_nodes"]))
    for every, g in (("every1-last", 16), ("every4-last", 64)):
        R = [r for f in glob.glob(os.path.join(RES, f"proofs-*-{every}.csv")) for r in csv.DictReader(open(f))]
        pts.append(("mainnet", g, f"{sum(int(r['ours']) for r in R) / sum(int(r['votes']) for r in R):.3f}"))
    for src in ("sim10", "sim19", "mainnet"):
        write(f"gap-{src}.dat", ["g", "nodes"], [(g, n) for s, g, n in pts if s == src])


def bursty():
    names = {"Delta-XMSS": "dxmss", "Delta-XMSS, prefix rule": "dxmssp", "Ours, with feedback": "fb",
             "Floor, per received message": "floor"}
    R = [r for r in rows("bursty.csv") if r["scenario"] == "XMSS-SHA2_10_256" and float(r["loss"]) == 0.1]
    by = {}
    for r in R:
        s = r["strategy"]
        key = names.get(s) or (s.replace("Ours, k = ", "k") if s.startswith("Ours, k") else
                               "ec" + s.split("n = ")[1].replace(", parity ", "p"))
        burst = 1 / 0.9 if r["mean_burst"] == "iid" else float(r["mean_burst"])
        rec = r["recoveries_per_1000"] or "nan"
        by.setdefault(key, []).append((f"{burst:.3f}", r["mean_bytes"], rec if rec == "nan" or float(rec) > 0 else "nan"))
    for key in ("dxmss", "k1", "k2", "k4", "k8", "k16", "ec16p1", "ec32p1"):
        lines = by[key]
        write(f"bursty-{key}.dat", ["burst", "bytes", "rec"], sorted(lines, key=lambda x: float(x[0])))
    # Panel (b): every strategy at a mean burst of 8, bytes against requests.
    at8 = {key: next(l for l in lines if float(l[0]) == 8) for key, lines in by.items()}
    write("bursty8-ours.dat", ["bytes", "rec"], [at8[f"k{k}"][1:] for k in (1, 2, 4, 8, 16)])
    for key in ("dxmss", "k1", "k2", "k4", "k8", "k16"):
        write(f"bursty8-{key}.dat", ["bytes", "rec"], [at8[key][1:]])
    for n in (16, 32):
        write(f"bursty8-ec{n}.dat", ["bytes", "rec"], [at8[f"ec{n}p1"][1:], at8[f"ec{n}p2"][1:]])
    write("bursty8-floor.dat", ["bytes", "rec"], [(at8["floor"][1], 0.2), (at8["floor"][1], 20)])


gap(); bursty()
