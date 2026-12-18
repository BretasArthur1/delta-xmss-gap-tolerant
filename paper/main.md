# Gap-Tolerant Delta Encoding of XMSS Authentication Paths, with an Application to Post-Quantum Alpenglow

Arthur Bretas Oliveira, Henrique Botti

Inteli, Instituto de Tecnologia e Liderança, São Paulo, SP, Brazil

## Abstract

XMSS attaches an authentication path of `h` hash values to every signature, and consecutive paths mostly repeat. Delta-XMSS sends only the nodes that changed, but the receiver must see every signature in order, and each delta repeats a node the receiver just computed. We define a delta between any two indices: a prefix of the ordinary path that grows with the logarithm of the gap, and whose length alone tells a receiver whether it can decode. Consecutive signatures need one node on average, against two, and we argue that a receiver verifying on arrival cannot be sent fewer. On Solana mainnet votes, external finality proofs for post-quantum Alpenglow shrink from 39.2 KB to 17.0 KB, and to 20.1 KB for a client that checks once per leader window, where Delta-XMSS as published sends full paths.

## 1. Introduction

Hash-based signatures are the conservative route to post-quantum security, since their security rests on a hash function alone, and XMSS [2] is the standardized stateful scheme of this kind. The price is size. Besides the one-time signature itself, every XMSS signature carries an authentication path, one hash value for each level of the signer's Merkle tree, so that the receiver can recompute the root. When a signer produces signatures one after another, most of that path is the same from one signature to the next.

Delta-XMSS [3] takes advantage of this: the signer sends only the nodes that differ from the previous path, two on average, and the receiver patches the path it kept. Two things about the scheme caught our attention. A delta exists only between `idx` and `idx+1`, so a receiver that misses a single signature can no longer rebuild any path that follows; the authors say so themselves. And the topmost node of every delta is one the receiver computed a moment earlier, while verifying the previous signature, so sending it is wasted. Figure 1 shows both on a tree of eight leaves.

*Figure 1.* A tree of height 3. The receiver last verified leaf `a=5` and now gets a signature from leaf `b=6`. Of the three nodes in the path of `b`, our delta carries one, leaf 7. Delta-XMSS also sends `anc_1(a)`, which the receiver computed when it verified `a`, and it has no delta at all unless `a=b−1`. (Source: `paper/figures/example.tex`.)

This paper removes both restrictions. We define a delta from any index `a` to any later index `b`. Its length is set by the highest bit in which `a` and `b` differ, about `log2 g` on average for indices `g` apart, so missing a few signatures costs a few extra nodes. Dropping the node the receiver already has leaves one node on average for consecutive signatures, and none whenever `idx` is even. A delta is always a prefix of the ordinary path, and its length is all a receiver needs to tell whether it can use it. The sender can therefore stay stateless, and a receiver that follows many signers keeps one cached path per public key. Verification is unchanged: the receiver rebuilds the complete path and checks it against the public key, so a stale or corrupted cache can only cause a rejected signature.

We came to the problem from Alpenglow, the consensus protocol Anza designed for Solana [1]. Its post-quantum adaptation, which the authors call Quantumglow and we call post-quantum Alpenglow, replaces aggregate BLS signatures with Ax, a one-time hash-based scheme in the XMSS family. Validators exchange their one-time public keys before each epoch, so consensus itself needs no paths. A light client or a bridge has none of those keys, and proving to it that a block is final means sending each vote with a 456-byte path, next to a signature that can be as small as 24 bytes (Section 2.3). The white paper leaves the format open. Delta-XMSS was not built for this setting, where one proof mixes votes from dozens of validators and any of them may be absent from any proof.

We contribute (i) a delta encoding of authentication paths between any two indices of a Merkle signature tree, with a proof that the receiver rebuilds the correct path and an argument that it cannot be shorter for a receiver that verifies on arrival; (ii) a protocol with a stateless sender, a defined recovery and one cache per public key, whose security reduces to that of the underlying scheme (Section 4); (iii) a cost model for external finalization proofs in post-quantum Alpenglow (Section 2.3); and (iv) an evaluation with a counting simulator under independent and bursty loss, an erasure-coded alternative, an implementation with timings, and a replay of Solana mainnet votes (Section 5).

## 2. Background

### 2.1 XMSS

XMSS [2] combines WOTS+, a one-time signature scheme, with a binary Merkle tree of height `h` whose `2^h` leaves are WOTS+ public keys. The root, with a public seed, is the XMSS public key. A leaf may be used only once, so the signer keeps a counter `idx` of the leaves it has spent, which makes the scheme stateful. A signature carries the index, a randomization value, the WOTS+ signature and the authentication path of leaf `idx`; the verifier recovers the leaf, hashes upward along the path, and accepts if it reaches the root. In XMSS-SHA2_10_256 (`h=10`, 32-byte hashes) that is 2,500 bytes: 4 for the index, 32 for the randomization, 2,144 for WOTS+ and 320 for the path. Only the path grows with the height; at `h=20` it is 640 bytes.

### 2.2 Delta-XMSS

The starting point of Delta-XMSS [3] is that the paths of leaves `idx` and `idx+1` agree everywhere except at levels `0` through `ν(idx)`, where `ν(idx)` is the number of trailing ones in the binary form of `idx`. So the receiver keeps the last path it saw, the sender transmits just the `ν(idx)+1` nodes that differ, and the receiver overwrites those positions. For half of all indices `ν` is zero and a single node is enough, and averaged over all indices it is two. The authors measure encoding and decoding at about 80 CPU cycles or fewer in the common cases, against a median of about 5.7 million cycles for signing, and find that the whole XMSS-SHA2_10_256 signature shrinks by roughly 10% on average. Security is not affected, since the receiver ends up with an ordinary path and verifies it in the ordinary way.

The authors state two limits. Signing has to be strictly sequential, since a skipped index or a lost delta leaves the receiver unable to rebuild any later path, and a receiver that was stateless in standard XMSS now has to keep a path.

### 2.3 Post-quantum Alpenglow and external finalization proofs

In post-quantum Alpenglow [1] every validator signs with Ax, a one-time scheme built on a Winternitz variant with 24-byte hashes. An ordinary Ax signature is 952 bytes at the recommended parameters. Some votes, though, say nothing beyond their type and slot (finalization and skip votes are the main examples), and for those the validator just reveals a 24-byte value that it committed to in advance. Each slot gets 13 leaves, 9 one-time keys and 4 of these commitments, and an epoch has 18,000 slots. The tree therefore has 15 levels across the slots and 4 within a slot, 19 altogether, and its root goes on chain before the epoch begins. A leaf is identified by its slot and message type, so the leaves a validator actually uses are not consecutive.

Third parties do not receive the leaves that validators exchange before each epoch. The white paper observes that finality can be proved to them with the votes themselves, in one of three combinations: notarization votes from 80% of the stake; notarization and finalization votes from 60% each; or, in what it calls a somewhat more compact form, notarization approvals from 20% together with finalization votes from 60%. Since only the roots are on chain, every signature in such a proof has to come with its one-time public key and a path to the root. No format is given.

To see what that costs, we count a signature and a path for each vote. (We charge nothing for the one-time public key, on the assumption that a verifier recomputes it from the signature.) A path is `19 · 24 = 456` bytes, so a finalization vote comes to `24 + 456 = 480` bytes and a notarization approval to `952 + 456 = 1,408`. The cheapest proof takes the largest validators first. On 27 November 2026 Solana mainnet had 654 voting validators; the 8 largest held 21.7% of the stake and the 58 largest held 60.1%. A compact proof for one slot then weighs `8 · 1,408 + 58 · 480 = 39,104` bytes, and `66 · 456 = 30,096` of those, 77%, are paths. With a block every 200 ms that is 1.56 Mbit/s for a client that follows the chain. It is also the best case, because whenever a large validator's vote is unavailable several smaller ones have to stand in for it.

## 3. Related Work

That neighbouring authentication paths overlap is well known, but it has mostly been used to help the signer. Szydlo [4] and the BDS algorithm [5] let a signer produce each path from the previous one with little work and memory. Lemma 1 is the same fact seen from the receiver's side; in those algorithms every signature still carries its full path. Wong and Lam [6] sign a block of packets with one signature over a Merkle tree and have the verifier remember the nodes it has already checked, which saves hashing while the paths travel in full. That is the idea behind the early-stopping variant we set aside in Section 4.

Loss is the subject of a separate literature on authenticating streams. In EMSS [7] each packet carries the hashes of several earlier packets, and other schemes spread the authentication data over packets with an erasure code [8]. Our mode without feedback has the same aim but finds its redundancy inside the tree; Section 5.3 compares the two.

Closest in spirit are two proposals that shorten Merkle proofs by ending them at a node the verifier already trusts. Merkle Tree Ladder mode [9] sends condensed signatures that stop at a signed subtree root, and Merkle Tree Certificates [10] prove inclusion in a tree head the relying party holds. Both send a short proof first and a longer one on a miss, a recovery rule we borrow. Their verifiers compare against a stored value, where ours rebuilds the path and goes back to the public key every time. Compact certificates [11] shrink a quorum proof by revealing only a stake-weighted sample of its signatures. That reduces how many signatures a proof holds, and we reduce what each one carries, so the two combine. The Alpenglow white paper does not sample [1].

## 4. Gap-Tolerant Delta Encoding

### 4.1 Notation

Consider a Merkle tree of height `h` with leaves `0, …, 2^h − 1`. Level 0 holds the leaves and level `h` the root. For a leaf `x` and a level `j`:

- `anc_j(x)` is the node at level `j` with index `⌊x / 2^j⌋`.
- `sib_j(x)` is the node at level `j` with index `⌊x / 2^j⌋ XOR 1`.

So `anc_0(x)` is the leaf itself, `anc_h(x)` is the root, and the authentication path of `x` is `A_x = (sib_0(x), …, sib_{h−1}(x))`. Standard verification starts from the leaf and uses `A_x` to compute `anc_1(x), …, anc_h(x)`, then compares the last one with the public key.

**Definition 1.** For two leaves `a ≠ b`, let `d(a, b)` be the bit length of `a XOR b`. Equivalently, `d(a, b)` is the smallest `d` such that `⌊a / 2^d⌋ = ⌊b / 2^d⌋`.

### 4.2 What two paths share

**Lemma 1.** Let `a ≠ b` and `d = d(a, b)`. Then

1. `sib_j(b) = sib_j(a)` for every `j ≥ d`, and
2. `sib_{d−1}(b) = anc_{d−1}(a)`.

*Proof.* For `j ≥ d` we have `⌊a / 2^j⌋ = ⌊b / 2^j⌋`, so both siblings are the same node. For the second claim, the indices `⌊a / 2^{d−1}⌋` and `⌊b / 2^{d−1}⌋` are different, because `d` is the smallest level where they agree, and they have the same parent, because they agree at level `d`. Two different nodes with the same parent are siblings. ∎

So a receiver that knows the path of `a` needs only levels `0` to `d−2` of the path of `b` (Figure 2). It copies levels `d` and above from `A_a`, and it computed the node at level `d−1` while verifying `a`.

*Figure 2.* The path of `b` as a receiver holding `a` rebuilds it, with `d = d(a, b)`. Every node of the delta lies inside the subtree `T` rooted at `anc_{d−1}(b)`, from which the receiver has seen no signature. (Source: `paper/figures/general.tex`.)

### 4.3 Encoding and decoding

*Receiver state.* After it verifies a signature with index `a`, the receiver stores, for that public key, the index `a`, the path `A_a` and the nodes `anc_0(a), …, anc_{h−1}(a)` it computed. This is `2h` nodes. It replaces the state only after a signature verifies.

*Encode.* To send the path of `b` against a base `a`, the sender transmits the first `d(a, b) − 1` nodes of `A_b`:

`Δ(a→b) = (sib_0(b), …, sib_{d(a,b)−2}(b))`

The delta is a prefix of the ordinary path, so the sender needs nothing beyond what it already has to sign. The base is not sent. The receiver only has to know how many nodes arrived, which the length of the signature tells it; where signatures are not framed, one byte does.

*Decode.* A receiver holding index `a' ≠ b` computes `d' = d(a', b)`. If the delta has fewer than `d' − 1` nodes, the receiver cannot use it. Otherwise it rebuilds `A_b` from the first `d' − 1` nodes of the delta, followed by `anc_{d'−1}(a')` and `sib_{d'}(a'), …, sib_{h−1}(a')` from its state.

It then runs standard verification with this path.

*An example.* In Figure 1, `a=5` and `b=6` differ in their two lowest bits, so `d=2` and the delta is the single node `sib_0(6)`, leaf 7. Delta-XMSS would send that leaf and the parent of leaves 4 and 5.

**Theorem 1 (Correctness).** Let `a' ≠ b`. A receiver whose state is that of `a'`, given the first `c` nodes of `A_b` with `c ≥ d(a', b) − 1`, rebuilds exactly `A_b`.

*Proof.* Let `d' = d(a', b)`. Levels 0 to `d' − 2` come from the delta, which holds at least `d' − 1` nodes. By Lemma 1 applied to `a'` and `b`, the node at level `d' − 1` is `anc_{d'−1}(a')` and the nodes at levels `d'` and above are those of `A_{a'}`. ∎

We call this test, `c ≥ d(a', b) − 1`, the *prefix rule*. It does not ask which index the sender had in mind, and it does not ask that `a'` come before `b`, so signatures that arrive out of order decode as well. What the sender needs is a guarantee about which receivers a given delta serves:

**Lemma 2.** If `a ≤ a' < b`, then `d(a', b) ≤ d(a, b)`.

*Proof.* Let `d = d(a, b)`. Since `x ↦ ⌊x / 2^d⌋` is monotone, `⌊a / 2^d⌋ ≤ ⌊a' / 2^d⌋ ≤ ⌊b / 2^d⌋`, and the two ends are equal. So `a'` and `b` agree at level `d`. ∎

So a delta taken against `a` serves every receiver that holds an index from `a` to `b − 1`. Receivers outside that range are often served too. One that holds an index older than `a` can still decode whenever its path forks from that of `b` no higher than the path of `a` does. A receiver that missed exactly one of a run of consecutive signatures, for example, decodes the next delta whenever `b` is even, which is half the time.

### 4.4 Size of a delta

For consecutive indices, `d(a,a+1) = ν(a)+1`, where `ν(a)` counts the trailing one bits of `a`. The delta therefore has `ν(a)` nodes, against `ν(a)+1` in Delta-XMSS: one on average, and none for every even `a`. Across a gap `g = b−a` its size grows with the logarithm of the gap.

**Theorem 2 (Delta size across a gap).** Let `1 ≤ g < 2^h`, let `a` be uniform on `{0, …, 2^h − g − 1}`, and let `M = ⌈log2 g⌉`. Then

`E[d(a, a+g)] ≤ M + 2g / 2^M ≤ ⌈log2 g⌉ + 2`

The proof is in Appendix A.

A delta carries `d − 1` nodes, so across a gap of `g` it carries on average at most `⌈log2 g⌉ + 1`, and in the worst case `h − 1`, when `a` and `b` lie in different halves of the tree. The proof also gives the exact mean,

`E[d(a, a+g)] = M + Σ_{m=M}^{h−1} g (2^{h−m} − 1) / (2^h − g)`

which tends to the middle expression `M + 2g / 2^M` as the tree grows taller.

Figure 3 sets the theorem against every gap-dependent measurement of Section 5. In the Ax tree, two votes of the same type share their four lowest bits, so the gap in leaves is 16 times the gap in slots. The measured means lie on the curve. Those from the XMSS tree fall a little below it at the larger gaps, 3.93 nodes against 4 at `g=8`, because a tree of height 10 is not much taller than the gap. The mainnet means sit slightly above, at 5.01 and 7.01 nodes, because they include the few votes that needed a full path.

*Figure 3.* Mean delta size across a gap of `g` leaves. The line is the middle expression of Theorem 2 less one, `⌈log2 g⌉ + 2g/2^⌈log2 g⌉ − 1` nodes, and the staircase is the simpler bound. The points are means measured by the simulator and by the mainnet replay. (Source: `paper/figures/gap.tex`.)

*The delta cannot be shorter.* Suppose signatures arrive in index order and the receiver's latest is from leaf `a`. Let `d = d(a, b)` and let `T` be the subtree rooted at `anc_{d−1}(b)`. `T` contains `b` and only leaves larger than `a`, so the receiver has seen no signature from inside it. A signature from a leaf outside `T` shows the receiver that leaf's ancestors and their siblings, and the only one of those that can belong to `T` is its root. The nodes `sib_0(b), …, sib_{d−2}(b)` all lie strictly inside `T`. The receiver has therefore never seen them, whatever it chose to store, and since hash values cannot be guessed each of them has to be sent. Any scheme in which the receiver ends up with the standard path `A_b` must give this receiver at least `d(a, b) − 1` nodes, which is what our delta holds. We call this an argument, since making "cannot be guessed" exact needs a model of the hash function.

Two consequences follow for Section 5. A sender that wants every receiver holding one of the last `k` indices to verify on arrival cannot send less than the delta against the index `k` back. And a code that spreads these nodes over several messages can lower what each message carries, but only by making some receivers wait.

### 4.5 Protocol

The first signature a receiver sees carries a full path. After that there are two modes.

*With feedback.* The receiver states the index it holds, and the sender encodes against it. This fits request and response channels.

*Without feedback.* The sender encodes each signature against the index it signed `k` signatures earlier. By Lemma 2 and Theorem 1, any receiver that verified at least one of the last `k` signatures can decode. A larger `k` tolerates longer runs of loss and costs longer deltas.

In both modes the receiver applies the prefix rule. If the delta is too short for the index it holds, or it holds none, it requests a full path. (It could ask for the missing nodes alone. We charge a full path throughout, which overstates our cost.) The sender keeps no state per receiver. A receiver that follows several signers keeps one state per public key.

### 4.6 Security

The receiver verifies the rebuilt path with the unmodified verification algorithm, against the same public key. If it accepts, the standard verifier accepts the same signature with the same path, so a forgery against our scheme is a forgery against the underlying one. The delta is a prefix of a path that standard XMSS sends in full, so it reveals nothing new. This is the argument Delta-XMSS gives [3], and it carries over because we change only what travels.

The receiver's state is an input to rebuilding and is not trusted. If it is wrong, the rebuilt path leads to a wrong root and the signature is rejected.

*A variant we do not use.* The receiver could stop hashing at level `d' − 1` and compare its result with the stored `sib_{d'−1}(a')`, saving `h − d' + 1` hash evaluations. The stored nodes then become trusted values, and soundness depends on how they are stored and looked up: each must be bound to its public key, level and index, and only nodes from accepted signatures may be kept. We keep the full verification.

## 5. Evaluation

### 5.1 Setup

The simulator, `experiments/sim.py`, counts path nodes, and for bytes that is exact: how many nodes an encoding sends is determined by the leaf indices and by which messages arrive, so no signature has to be produced. Two checks tie it to real trees. Each run begins by exercising the decoding rule on a SHA-256 tree: it rebuilds the path for every combination of base, receiver state and target, and checks the result against the root. And the implementation of Section 5.4 replays loss patterns on real trees, verifying every delivered path against the root; its node and recovery counts equal the simulator's in all 48 runs we compared (`experiments/crosscheck.py`).

A signer emits signatures in index order, and only the first message, which carries a full path, always arrives. We compare full paths; Delta-XMSS as published, where a receiver that missed the previous signature cannot decode and, since the paper does not say how it recovers, we assume it requests a full path; Delta-XMSS with the prefix rule, where the receiver decodes whenever the delta is long enough, which is Theorem 1 applied to Delta-XMSS and shows what our encoding adds beyond a smarter receiver; and the two modes of Section 4. We report path bytes per signature sent, counting any full path that had to be resent, and the number of such recoveries per 1,000 signatures. The scenarios are all of XMSS-SHA2_10_256, the first 20,000 indices of XMSS-SHA2_20_256, and one validator's votes of one type across one epoch of the Ax tree (`h=19`, 24-byte nodes, 18,000 slots).

### 5.2 Independent loss

Each message is lost independently with probability 0, 1%, 5% or 10%. Runs with loss are averaged over 200 trials for XMSS-SHA2_10_256 and 10 for the other two scenarios.

Mean path bytes per signature, and recoveries per 1,000 signatures:

| Strategy | XMSS h=10, 0% loss | 5% loss | 10% loss | Recoveries at 10% | Ax tree, 0% loss | 10% loss |
|---|---|---|---|---|---|---|
| Full path | 320.0 | 320.0 | 320.0 | 0 | 456.0 | 456.0 |
| Delta-XMSS | 63.9 | 79.0 | 92.5 | 89.1 | 144.0 | 184.7 |
| Delta-XMSS, prefix rule | 63.9 | 71.7 | 79.0 | 47.1 | 144.0 | 165.3 |
| Ours, with feedback | 32.0 | 33.6 | 35.3 | 0 | 120.0 | 122.5 |
| Ours, k = 2 | 63.6 | 63.8 | 64.4 | 2.5 | 144.0 | 145.2 |
| Ours, k = 4 | 95.0 | 95.0 | 95.0 | 0.01 | 168.0 | 168.0 |
| Ours, k = 8 | 125.9 | 125.9 | 125.9 | 0 | 191.9 | 191.9 |

With no loss Delta-XMSS sends two nodes per signature and ours sends one, as the analysis predicts (the table of Section 5.2). At 10% loss Delta-XMSS needs a full path 89 times in every 1,000 signatures. The prefix rule alone nearly halves that, because a receiver one signature behind can decode every other delta (Section 4). Our encoding with feedback never needs a full path. Without feedback, every doubling of `k` adds one node to each signature, and by `k=4` recoveries are down to about one signature in 100,000. On the Ax tree the gain over Delta-XMSS is smaller, 120 bytes against 144, because four levels of every path are new in each slot and any encoding of this kind has to send them.

### 5.3 Bursty loss and erasure coding

Real channels lose messages in runs. We model that with a two-state Gilbert channel: every message sent in the bad state is lost, the long-run loss rate is fixed at 1% or 10%, and runs of loss are geometric with a mean of 2, 4 or 8 messages. Independent loss is the special case with a mean run of `1/(1−p)`. Every strategy sees the same loss patterns, 1,000 per setting for XMSS-SHA2_10_256 and 60 for the Ax tree. The independent-loss column repeats Section 5.2 with these larger trial counts, so its figures differ slightly from that table's. For Delta-XMSS and for each `k` the expected number of recoveries has a closed form in the channel parameters, and the simulator checks its counts against it; all 112 comparisons agree within sampling error.

*The coding baseline.* Erasure coding across deltas is the obvious competitor for tolerating loss without feedback, so we built one in the style of [8]. Signatures are grouped in blocks of `n`. Each carries its Delta-XMSS delta and one or two parity nodes of an ideal MDS code over all the delta nodes of its block, so a receiver that has collected as many symbols as the block has delta nodes recovers every delta in it. The sender can compute the parity ahead of time, because paths depend only on indices. A signature verifies on arrival if the prefix rule allows it. Otherwise it waits for its block to decode, and if the block ends undecoded the receiver falls back to requesting full paths. The baseline is generous in two ways (the code is ideal, and the receiver uses our prefix rule) and handicapped in one: it carries Delta-XMSS deltas, one node longer than ours.

*The floor.* By the argument of Section 4.4, a receiver that verifies every signature it receives has to be given `d(a, b) − 1` nodes for each one, where `a` is the previous signature it received. The mean of that quantity over received signatures is a floor for every scheme that ends with the standard path, whatever its delay.

Path bytes per signature and recoveries per 1,000 signatures, XMSS-SHA2_10_256 at 10% loss, on the two extreme channels. The other channels and strategies are in Figure 4 and in `experiments/results/bursty.csv`. Standard errors are at most 0.12 bytes and 0.25 recoveries.

| Strategy | Independent | Mean burst 8 |
|---|---|---|
| Delta-XMSS | 92.6 / 89.5 | 67.9 / 12.4 |
| Delta-XMSS, prefix rule | 79.0 / 47.0 | 67.2 / 10.3 |
| Ours, with feedback | 35.3 / 0 | 40.4 / 0 |
| Ours, k = 1 | 47.0 / 47.0 | 35.3 / 10.3 |
| Ours, k = 4 | 95.0 / 0.02 | 96.5 / 4.5 |
| Ours, k = 8 | 125.9 / 0 | 126.5 / 1.8 |
| Coded Delta-XMSS, n = 16, parity 1 | 96.4 / 1.6 | 97.7 / 5.7 |
| Coded Delta-XMSS, n = 32, parity 1 | 95.9 / 0.1 | 97.0 / 3.6 |
| Floor | 35.3 | 33.2 |

*Figure 4.* XMSS-SHA2_10_256 at 10% loss. (a) Recoveries per 1,000 signatures against the mean burst length, with one parity node for the codes; a setting with no recoveries has no point. (b) Path bytes per signature against recoveries at a mean burst of 8. The code's points near 97 bytes have one parity node and those near 128 have two. (Source: `paper/figures/bursty.tex`.)

Bursts help the schemes that pay once per run of loss and hurt a fixed `k` (Figure 4a). At the same 10% loss rate Delta-XMSS needs a seventh as many recoveries at a mean burst of 8 as under independent loss, because there are fewer runs, while `k=8` goes from none to 1.8, because more runs are longer than it tolerates.

Measured in bytes, the smallest `k` wins on every channel. `k=1`, our encoding with a full path after each miss, costs 47.0 bytes under independent loss and 35.3 at a mean burst of 8, two bytes above the floor. A recovery costs ten nodes once, and a larger `k` costs a node on every signature. What `k` buys is fewer round trips: at a mean burst of 8, `k=1` needs 10.3 recoveries per 1,000 signatures and `k=16` needs 0.4. So `k` should be chosen by what a round trip costs the application.

Against the code, at equal bytes, the result depends on the channel (Figure 4b). With `k=4` and one parity node, both near 96 bytes, ours needs fewer recoveries under independent loss (0.02 against 0.1 to 1.6), and at a mean burst of 8 it falls between the two block sizes (4.5 against 5.7 and 3.6). The pattern repeats one node up, with `k=8` against two parity nodes. The code pays in delay for what it gains: 2% to 10% of signatures wait for their block, for 4 to 5 messages with blocks of 16 and 9 to 10 with blocks of 32, where ours verifies every signature on arrival. A code built on our shorter delta would save at best one node per signature, the step from one parity node to two at equal bytes. Going by the points with two parity nodes, we expect it would then need fewer recoveries than ours on every channel here, still at the price of delay. We did not build it.

On the Ax tree the code does worse, because a delta there is six nodes and one parity node covers less of it. At 10% loss and a mean burst of 8, `k=4` needs 4.6 recoveries per 1,000 at 170 bytes, and the code needs 7.5 to 8.5 at 171 to 172 bytes with one parity node and still 5.0 to 6.8 with two. Under independent loss it is 0.015 against 17 to 23.

With feedback there are no recoveries on any channel. Its bytes rise with burst length, from 35.3 to 40.4, because the sender goes on sizing deltas for a receiver that is not hearing them; per signature that does arrive it stays at the floor. At 1% loss the ordering of the strategies is the same and every figure is smaller.

### 5.4 Implementation and cost

`pathdelta/` is a small Rust library with the encoder, the receiver state and the decoder, and no unsafe code. Its tests are exhaustive for a tree of height 6: from every leaf a receiver might hold, for every other leaf and every prefix length, decoding succeeds exactly when the prefix rule says it should and yields the true path, including when the held index is the later one. A tampered delta or a corrupted cache is rejected and leaves the state unchanged.

We timed it in the setting of the Delta-XMSS benchmark [3]: XMSS-SHA2_10_256, from index `idx` to `idx+1`, for indices with 0 to 5 trailing ones. Encoding copies the delta out of the path. Decoding rebuilds the full path from the delta and the cache.

| `idx → idx+1` | `ν` | XMSS (B) | Delta-XMSS (B) | Ours (B) | Encode, i5 (ticks / ns) | Decode, i5 (ticks / ns) | Encode, M3 (ns) | Decode, M3 (ns) |
|---|---|---|---|---|---|---|---|---|
| 0 → 1 | 0 | 320 | 32 | 0 | 7.0 / 3.2 | 27.9 / 12.7 | 1.6 | 6.5 |
| 1 → 2 | 1 | 320 | 64 | 32 | 8.8 / 4.0 | 24.6 / 11.2 | 3.7 | 8.2 |
| 3 → 4 | 2 | 320 | 96 | 64 | 9.4 / 4.3 | 24.6 / 11.1 | 2.7 | 6.7 |
| 7 → 8 | 3 | 320 | 128 | 96 | 12.4 / 5.6 | 27.2 / 12.3 | 2.9 | 6.0 |
| 15 → 16 | 4 | 320 | 160 | 128 | 12.8 / 5.8 | 27.8 / 12.6 | 3.2 | 5.9 |
| 31 → 32 | 5 | 320 | 192 | 160 | 13.8 / 6.3 | 27.5 / 12.5 | 3.7 | 6.1 |

We ran it on two machines (the table of Section 5.4). One is an Intel Core i5-9500T under Linux 7.3, pinned to one core. It has no SHA instructions, so SHA-256 runs in software, and there we read the time-stamp counter as well as the clock; the counter ticks at 2.2 GHz while the core ran at about 3.5 GHz, so a tick is about 1.6 core cycles. The other is an Apple M3 Max, where the `sha2` crate uses the CPU's SHA instructions and user code cannot read a cycle counter. Both used Rust 1.100. Each figure is the median of 101 rounds of 20,000 calls, and on the Intel machine the median of three such runs, which differed by at most 1.6 ns on any encode or decode figure but one (a decode at 15.8 ns against 12.5 and 12.7).

Delta-XMSS reports 2.6 to 15 ns for encoding and 4.8 to 21 ns for decoding on an Intel i5-12500H, about 80 cycles or fewer in the common cases. On the older Intel core ours take 3.2 to 6.3 ns and 11 to 13 ns, which is roughly 11 to 22 and 39 to 45 core cycles. The machines differ, so we claim only that the costs are of the same size.

Both are small next to verification. The ten hashes that check the path take 5.8 µs on the Intel machine and about 530 ns on the M3 Max, so decoding adds 0.2% and a little over 1%. Decoding, checking the path and replacing the receiver's state together take 5.81 to 5.82 µs on the Intel machine, against 5.79 for the check alone; on the M3 Max we cannot tell the two apart. On the Ax tree decoding takes 13 to 14 ns and 8.4 ns on the two machines, against 5.5 µs and about 510 ns for the path check. Our tree hash is plain SHA-256 of the two children, truncated to 24 bytes for Ax; the keyed hash of RFC 8391 is slower, which would make decoding's share smaller still.

*Whole signatures.* We also put the receiver inside the XMSS reference implementation [12], the C code that Delta-XMSS builds on. A 15-line patch makes verification hand back the nodes it computes. A test program signs with 1,023 leaves of an XMSS-SHA2_10_256 key in order (the reference code cannot sign with the last leaf) and verifies each signature after the first in two ways: as the reference code produced it, and as our receiver gets it, rebuilding the signature from the delta and its state, running the unmodified `xmss_sign_open`, and replacing the state. Every rebuilt signature was identical to the original and verified. On the Intel machine a verification takes 2.3 million ticks, about 1.0 ms. The median difference between the two ways was 19 ticks in one run and −21 in the other, below what this measurement can see. Timed alone, rebuilding the path takes 15 to 23 ticks, about 9 ns, one part in 100,000 of a verification.

### 5.5 Alpenglow finalization proofs

Section 2.3 priced a compact proof from a stake snapshot. Our savings rest on a further assumption: that the validators in one slot's proof are mostly those in the previous one, so the client already holds a path for each. We checked both against real participation.

Alpenglow votes do not land on chain, so we used TowerBFT slots from before Solana mainnet switched to Alpenglow, between slots 459,652,995 and 459,653,042. Every TowerBFT vote lists the validator's 31 most recent voted slots, so reading every 16th block recovers who voted on which slot. We took three windows of 10,000 slots. The first starts at slot 459,642,900 and ends just before the switch, and the other two start exactly one and ten Solana epochs earlier, a rule we fixed before looking at them. Each crosses one Ax epoch boundary, where every validator has a new tree and the client's cached paths are useless. For each slot `experiments/proofs.py` builds the compact proof largest stake first and counts the path bytes a client receives under each encoding. Stake comes from one snapshot, taken on 11 December 2026; the 17 to 25 validators per window that voted but hold no stake in it are left out. TowerBFT participation stands in for Alpenglow participation, which no public record shows.

We follow two clients. One checks every slot. The other checks one proof per leader window of four slots. Finalizing a block also finalizes its ancestors [1], so this client checks the last slot of each window that has a proof, and that one proof covers the window.

Of the 29,961 slots that received votes, 19 never reached 60% of the stake. These look like minority forks, and they get no proof. In the others, notarization approvals came from 8 validators in almost every proof and from 13 at most. Finalization took 58.2 votes on average and up to 170 when large validators had not voted, which is why the full-path proof averages a little above the 39,104 bytes of Section 2.3. Across all proofs the every-slot client already held a path for 99.96% of the votes.

Proof size (signatures and paths) over 29,942 proofs from three windows of 10,000 mainnet slots:

| | Full path | Delta-XMSS | Ours | Ours, one proof per leader window |
|---|---|---|---|---|
| Proof bytes, mean | 39,183 | 18,563 | 16,970 | 20,141 |
| Path bytes per vote | 456.0 | 144.4 | 120.3 | 168.3 |

The three windows agree to within half a percent (17,005, 16,946 and 16,960 bytes with our encoding), so the result does not depend on which stretch of the chain we picked. For a client that checks every slot, paths fall from 456 bytes per vote to 120 and a proof from 39.2 KB to 17.0 KB (the first table of Section 5.5), which at one block every 200 ms is 0.68 Mbit/s in place of 1.57. The per-vote figures match the single-validator simulation of the table of Section 5.2, so real participation costs almost nothing over the model. Delta-XMSS comes close for this client, because it sees each validator's votes in order.

The two encodings separate for the client that checks once per leader window, whose path for a validator is four slots old. Our delta for that gap is seven nodes, 168 bytes per vote, and the proof is 20.1 KB. A Delta-XMSS delta is taken against the validator's previous vote, and for the last slot of a window it is five nodes, too few for a receiver four slots behind even under the prefix rule. So Delta-XMSS sends this client a full path for every vote, 39.2 KB per proof. The outcome depends on which slot the client checks. At the first slot of each window the Delta-XMSS deltas are long enough for a receiver that applies the prefix rule, at 193 bytes per vote against our 169 and 21.8 KB per proof against 20.2 KB. As published, Delta-XMSS sends full paths in both cases.

*Without feedback.* The figures so far assume the client says which slot it verified last. If it cannot, each validator's path can be encoded against that validator's own vote `k` votes back, with no knowledge of the client, and a client whose cached path is too old needs a recovery. We replayed this mode on the same votes. For each recovery we charge the delta it could not use as well as the full path.

Path bytes per vote and recoveries per 1,000 votes, all three windows:

| Encoding | Every slot | Leader window, last slot |
|---|---|---|
| Ours, with feedback | 120.3 / 0 | 168.3 / 0 |
| Ours, k = 1 | 120.5 / 0.90 | 551.9 / 999.9 |
| Ours, k = 2 | 144.5 / 0.86 | 575.5 / 998.8 |
| Ours, k = 4 | 168.6 / 0.86 | 168.4 / 0.35 |
| Ours, k = 8 | 192.8 / 0.86 | 192.5 / 0.27 |
| Ours, k = 16 | 217.1 / 0.75 | 216.8 / 0.25 |

For the client that checks every slot, `k=1` costs 0.2 bytes per vote more than feedback, and 0.9 votes in 1,000 need a recovery (the second table of Section 5.5). A larger `k` hardly lowers that, because those votes come from validators that were not in the client's recent proofs, and each doubling of `k` adds 24 bytes to every vote. The leader-window client needs `k=4`: with `k=1` or `k=2` every delta is too short, and it pays for a delta and a full path on each vote, more than full paths alone. At `k=4` it pays six bytes per proof more than with feedback. Without feedback the sender cannot fit each client. It has to choose `k` for the client that checks least often, and a proof built with `k=4` costs the every-slot client 20.2 KB where feedback would give it 17.0 KB.

Two kinds of proof cost well above the mean. The first proof of an Ax epoch costs as much as full paths under every encoding, once per epoch of an hour. The largest come from slots with low turnout: slot 459,643,036 needed 178 votes, 131 of them from validators outside the previous proof, and cost 78.2 KB with our encoding. Half of our proofs are at or under 16.9 KB and 99% under 24.9 KB. Part of the tail may come from the proxy: a TowerBFT validator can skip a slot and vote on its child, and if Alpenglow validators vote on each slot more consistently, real proofs will need fewer replacement votes. We measured neither that nor loss on the client's own link.

## 6. Discussion and Limitations

The evaluation has limits. The loss model has two states, and real links are messier. The coding baseline is one design, and a code built around our deltas might do better (Section 5.3). The timings come from two machines, neither of them the one Delta-XMSS was measured on. And TowerBFT participation stands in for Alpenglow's.

The encoding is not free for the receiver. It keeps `2h` nodes per public key, twice what Delta-XMSS keeps, where a standard XMSS verifier keeps nothing. On the Ax tree that is 912 bytes for each validator and vote type, or about 60 KB for the 66 votes of a compact proof. We think that is acceptable for a client.

A receiver that can tell the sender what it holds never needs a second full path. Without feedback, a larger `k` is worth having only where asking the sender again is slow or costly (Section 5.3). A receiver with no way to ask at all is a different case: a run of loss longer than its deltas cover leaves it stranded, and it needs redundancy that does not depend on a request, such as an erasure code, with its delay, or a full path at intervals, the keyframes that Delta-XMSS proposes as future work [3].

For Alpenglow's external proofs the feedback channel should cost nothing extra. No proof protocol has been defined [1], so we assume a light client gets its proofs by request: it asks a node for the proof of a slot, and the request can say which slot it verified last. Nearly every validator in a proof was also in the previous one (Section 5.5), so that one number tells the server which path the client holds for almost all of them, and the prefix rule catches the rest. The server keeps no state for the client. A bridge is the same case with the receiver on another chain: the contract's cached paths are public, so the relayer reads which slot the contract accepted last and encodes against it. A bridge pays for storage, about 60 KB for a compact proof, and for hashing, which is where stopping the climb at a cached node (Section 4) may be worth the trust it places in the cache. We have not costed either on a real chain.

The saving is bounded. Only the path shrinks, and in XMSS the path is the small part: 12.8% of an XMSS-SHA2_10_256 signature. How much of the path can go depends on how close together consecutive leaves are. A validator's next vote of the same type in the Ax tree is 16 leaves away, which makes four levels of every path new and puts the mean delta at five nodes where adjacent leaves would give one. Ordering the tree with message types above slots would make those votes adjacent, but it changes what the on-chain root commits to, so it would be a change to the protocol.

Our encoding changes only how paths travel. A client still has to learn each validator's root for every new epoch from somewhere it trusts, and the compact proof still stands on notarization approvals from 20% of the stake, which in our snapshot means the 8 largest validators.

## 7. Conclusion

A delta between any two indices of a Merkle signature tree can be a prefix of the standard path: one node on average for consecutive signatures, about `log2 g` across a gap of `g`, and decodable by a receiver that knows only its length. We argue that it cannot be shorter for a receiver that verifies each signature on arrival. For post-quantum Alpenglow, a replay of 30,000 slots of mainnet participation gives external finality proofs of 17.0 KB in place of 39.2 KB for a client that follows every slot, and 20.1 KB for one that checks once per leader window, where Delta-XMSS sends full paths as published and, given our decoding rule, 21.8 KB or full paths depending on the slot checked. What remains is on the Alpenglow side: a wire format for the proof, a measurement against real Alpenglow votes once they can be observed, and the cost of the receiver's state and hashing inside a bridge contract.

## Code and data availability

The simulator, the implementation, the replay and benchmark programs, the cached mainnet votes and stake snapshot, and the result file behind every table are at https://github.com/BretasArthur1/delta-xmss-finalization-proofs. The scripts in `experiments/` regenerate each table from them.

## References

1. Quentin Kniep, Jakub Sliwinski, Roger Wattenhofer. *Solana Alpenglow Consensus: Increased Bandwidth, Reduced Latency.* White Paper v1.2, Anza, July 2026.
2. Andreas Hülsing, Denis Butin, Stefan-Lukas Gazdag, Joost Rijneveld, Aziz Mohaisen. *XMSS: eXtended Merkle Signature Scheme.* RFC 8391, 2018.
3. Antônio Augusto Tavares Ribeiro André, Routo Terada, Victor Takashi Hayashi, Bryan Kano Ferreira. *Delta-XMSS: Incremental State Optimization for Post-Quantum Hash-Based Signatures.* SBSeg 2026.
4. Michael Szydlo. *Merkle Tree Traversal in Log Space and Time.* EUROCRYPT 2004.
5. Johannes Buchmann, Erik Dahmen, Michael Schneider. *Merkle Tree Traversal Revisited.* PQCrypto 2008.
6. Chung Kei Wong, Simon S. Lam. *Digital Signatures for Flows and Multicasts.* IEEE/ACM Transactions on Networking 7(4), 1999.
7. Adrian Perrig, Ran Canetti, J. D. Tygar, Dawn Song. *Efficient Authentication and Signing of Multicast Streams over Lossy Channels.* IEEE Symposium on Security and Privacy, 2000.
8. Jung Min Park, Edwin K. P. Chong, Howard Jay Siegel. *Efficient Multicast Stream Authentication Using Erasure Codes.* ACM Transactions on Information and System Security 6(2), 2003.
9. Andrew Fregly, Joseph Harvey, Burton S. Kaliski Jr., Swapneel Sheth. *Merkle Tree Ladder Mode: Reducing the Size Impact of NIST PQC Signature Algorithms in Practice.* CT-RSA 2023.
10. David Benjamin, Devon O'Brien, Bas Westerbaan, and others. *Merkle Tree Certificates.* IETF Internet-Draft draft-ietf-plants-merkle-tree-certs, work in progress.
11. Silvio Micali, Leonid Reyzin, Georgios Vlachos, Riad S. Wahby, Nickolai Zeldovich. *Compact Certificates of Collective Knowledge.* IEEE Symposium on Security and Privacy, 2021.
12. The XMSS reference code authors. *XMSS reference code, accompanying RFC 8391.* https://github.com/XMSS/xmss-reference, commit 171ccbd, 2021.

## Appendix A. Proof of Theorem 2

*Proof.* By Definition 1, `d(a, b) > m` exactly when `⌊a / 2^m⌋ ≠ ⌊b / 2^m⌋`. Since `d` takes values in `{1, …, h}`,

`E[d(a, a+g)] = Σ_{m=0}^{h−1} Pr[d(a, a+g) > m]`

We split the sum at `M`, which is at most `h` because `g < 2^h`.

For `m < M` we have `2^m < g` and bound the probability by 1. There are `M` such terms.

For `m ≥ M` we have `2^m ≥ g`. The quotients `⌊a / 2^m⌋` and `⌊(a+g) / 2^m⌋` differ exactly when the interval `(a, a+g]` contains a multiple of `2^m`, and since the interval has length `g ≤ 2^m` it contains at most one. Because `0 < a + g < 2^h`, that multiple is `t = i · 2^m` for some `1 ≤ i ≤ 2^{h−m} − 1`. For each such `t` the values of `a` with `t ∈ (a, a+g]` are `t − g, …, t − 1`, which are `g` values, all in the range of `a` because `t ≥ 2^m ≥ g` and `t ≤ 2^h − 2^m ≤ 2^h − g`. So

`Pr[d(a, a+g) > m] = g (2^{h−m} − 1) / (2^h − g) ≤ g / 2^m`

where the inequality rearranges to `2^h − 2^m ≤ 2^h − g`, that is, `g ≤ 2^m`.

Adding both parts,

`E[d(a, a+g)] ≤ M + Σ_{m≥M} g / 2^m = M + 2g / 2^M`

and `2g / 2^M ≤ 2` because `2^M ≥ g`. ∎

The first part of the sum is in fact exact: for `m<M` we have `g>2^m`, which forces the two quotients apart, so each of those probabilities is 1. The second part was computed exactly before its last step. This gives the exact mean stated after Theorem 2.
