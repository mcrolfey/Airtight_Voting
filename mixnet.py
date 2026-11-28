"""Verifiable re-encryption mix-net (cut-and-choose shuffle proof, Fiat-Shamir).

Each mixer permutes and re-encrypts the list of encrypted ballots, and proves it
did so honestly without revealing the permutation. As long as ONE mixer is
honest, nobody can link an output ballot to an input (i.e. to a credential).

Soundness is 2^-rounds per mixer. Production would use a compact shuffle proof
(e.g. Terelius-Wikstrom / Bayer-Groth) instead of cut-and-choose.
"""
import secrets
from crypto import H, reencrypt


def _perm(n):
    p = list(range(n))
    for i in range(n - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        p[i], p[j] = p[j], p[i]
    return p


def _bits(label, cts, out, shadows, rounds):
    h = H("mix", label, cts, out, shadows)
    return [(h >> k) & 1 for k in range(rounds)]


def shuffle(G, pk, cts, label, rounds=40):
    n = len(cts)
    pi = _perm(n)
    s = [G.rand() for _ in range(n)]
    out = [reencrypt(G, pk, cts[pi[i]], s[i]) for i in range(n)]

    shadows = []
    for _ in range(rounds):
        sig = _perm(n)
        t = [G.rand() for _ in range(n)]
        shadows.append((sig, t, [reencrypt(G, pk, cts[sig[i]], t[i]) for i in range(n)]))

    bits = _bits(label, cts, out, [sh for _, _, sh in shadows], rounds)
    responses = []
    for b, (sig, t, _) in zip(bits, shadows):
        if b == 0:  # open: input -> shadow
            responses.append(("open", sig, t))
        else:       # link: shadow -> output
            inv = {v: j for j, v in enumerate(sig)}
            rho = [inv[pi[i]] for i in range(n)]
            u = [(s[i] - t[rho[i]]) % G.q for i in range(n)]
            responses.append(("link", rho, u))
    return out, {"shadows": [sh for _, _, sh in shadows], "responses": responses}


def verify_shuffle(G, pk, cts, out, proof, label, rounds=40):
    n = len(cts)
    if len(out) != n or len(proof["shadows"]) != rounds:
        return False
    if not all(G.in_subgroup(c[0]) and G.in_subgroup(c[1]) for c in out):
        return False
    bits = _bits(label, cts, out, proof["shadows"], rounds)
    for b, sh, (kind, perm, rnd) in zip(bits, proof["shadows"], proof["responses"]):
        if sorted(perm) != list(range(n)) or len(sh) != n or len(rnd) != n:
            return False
        if b == 0:
            if kind != "open" or any(tuple(sh[i]) != reencrypt(G, pk, cts[perm[i]], rnd[i]) for i in range(n)):
                return False
        else:
            if kind != "link" or any(tuple(out[i]) != reencrypt(G, pk, sh[perm[i]], rnd[i]) for i in range(n)):
                return False
    return True
