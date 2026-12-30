"""Verifiable re-encryption mix-net with a Terelius-Wikstrom shuffle proof.

Each mixer permutes and re-encrypts the encrypted ballots, then proves in zero knowledge
that the output is exactly the input, shuffled. As long as ONE mixer is honest, nobody can
link an output ballot to an input (i.e. to a credential).

The proof (Terelius & Wikstrom 2010, in the form given by Haenni et al. 2017) commits to a
permutation matrix and shows that (a) it really is a permutation and (b) the same permutation
relates input to output. Size and time are linear in the number of ballots. It replaced a
40-round cut-and-choose proof whose 2^-40 soundness could be ground offline.
"""
import hashlib
import secrets

from crypto import H, reencrypt

_GEN_CACHE = {}


def _generators(G, n):
    """h, h_1..h_n: hashed into the group, so nobody knows discrete logs between them."""
    gens = _GEN_CACHE.setdefault((G.p, G.g), [])
    size = (G.p.bit_length() + 7) // 8 + 16
    while len(gens) < n + 1:
        seed = repr(("airtight-generator", G.p, G.g, len(gens))).encode()
        x = int.from_bytes(hashlib.shake_256(seed).digest(size), "big") % G.p
        h = x * x % G.p
        assert h > 1
        gens.append(h)
    return gens[0], gens[1:n + 1]


def _perm(n):
    p = list(range(n))
    for i in range(n - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        p[i], p[j] = p[j], p[i]
    return p


def _prod(G, xs):
    acc = 1
    for x in xs:
        acc = acc * x % G.p
    return acc


def _statement(G, pk, cts, out, c, label):
    return H("shuffle", G.p, G.q, G.g, pk, label, cts, out, c)


def shuffle(G, pk, cts, label):
    p, q, g, n = G.p, G.q, G.g, len(cts)
    h0, h = _generators(G, n)
    pi = _perm(n)
    s = [G.rand() for _ in range(n)]
    out = [reencrypt(G, pk, cts[pi[i]], s[i]) for i in range(n)]

    # commit to the permutation, then derive one unpredictable weight per input ballot
    r, c = [G.rand() for _ in range(n)], [0] * n
    for i in range(n):
        c[pi[i]] = pow(g, r[pi[i]], p) * h[i] % p
    st = _statement(G, pk, cts, out, c, label)
    u = [H("u", st, i) % q for i in range(n)]
    up = [u[pi[i]] for i in range(n)]

    # commitment chain: shows prod(up) == prod(u)
    rh, chain, prev = [G.rand() for _ in range(n)], [], h0
    for i in range(n):
        prev = pow(g, rh[i], p) * pow(prev, up[i], p) % p
        chain.append(prev)

    v, r2 = 1, 0
    for i in range(n - 1, -1, -1):
        r2 = (r2 + rh[i] * v) % q
        v = v * up[i] % q
    r1 = sum(r) % q
    r3 = sum(a * b for a, b in zip(r, u)) % q
    r4 = sum(a * b for a, b in zip(s, up)) % q

    w1, w2, w3, w4 = (G.rand() for _ in range(4))
    wh, wp = [G.rand() for _ in range(n)], [G.rand() for _ in range(n)]
    t1, t2 = pow(g, w1, p), pow(g, w2, p)
    t3 = pow(g, w3, p) * _prod(G, (pow(h[i], wp[i], p) for i in range(n))) % p
    t4a = pow(g, -w4, p) * _prod(G, (pow(out[i][0], wp[i], p) for i in range(n))) % p
    t4b = pow(pk, -w4, p) * _prod(G, (pow(out[i][1], wp[i], p) for i in range(n))) % p
    th = [pow(g, wh[i], p) * pow(chain[i - 1] if i else h0, wp[i], p) % p for i in range(n)]
    e = H("shuffle-challenge", st, chain, t1, t2, t3, t4a, t4b, th) % q
    return out, {
        "c": c, "chain": chain, "e": e,
        "s": [(w1 + e * r1) % q, (w2 + e * r2) % q, (w3 + e * r3) % q, (w4 + e * r4) % q],
        "sh": [(a + e * b) % q for a, b in zip(wh, rh)],
        "sp": [(a + e * b) % q for a, b in zip(wp, up)],
    }


def verify_shuffle(G, pk, cts, out, proof, label):
    p, q, g, n = G.p, G.q, G.g, len(cts)
    try:
        c, chain, e, sh, sp = (proof[k] for k in ("c", "chain", "e", "sh", "sp"))
        s1, s2, s3, s4 = proof["s"]
        # every length is checked: a short list must never mean "fewer checks"
        if any(len(x) != n for x in (out, c, chain, sh, sp)) or any(len(ct) != 2 for ct in out):
            return False
        if not all(isinstance(x, int) and 0 <= x < q for x in (e, s1, s2, s3, s4, *sh, *sp)):
            return False
        if not all(G.in_subgroup(x) for x in (*c, *chain, *(y for ct in out for y in ct))):
            return False
    except (KeyError, TypeError, ValueError):
        return False
    h0, h = _generators(G, n)
    st = _statement(G, pk, cts, out, c, label)
    u = [H("u", st, i) % q for i in range(n)]
    pu = 1
    for x in u:
        pu = pu * x % q
    c1 = _prod(G, c) * pow(_prod(G, h), -1, p) % p
    c2 = (chain[-1] if n else h0) * pow(h0, -pu, p) % p
    c3 = _prod(G, (pow(c[i], u[i], p) for i in range(n)))
    a = _prod(G, (pow(cts[i][0], u[i], p) for i in range(n)))
    b = _prod(G, (pow(cts[i][1], u[i], p) for i in range(n)))

    t1 = pow(c1, -e, p) * pow(g, s1, p) % p
    t2 = pow(c2, -e, p) * pow(g, s2, p) % p
    t3 = pow(c3, -e, p) * pow(g, s3, p) * _prod(G, (pow(h[i], sp[i], p) for i in range(n))) % p
    t4a = pow(a, -e, p) * pow(g, -s4, p) * _prod(G, (pow(out[i][0], sp[i], p) for i in range(n))) % p
    t4b = pow(b, -e, p) * pow(pk, -s4, p) * _prod(G, (pow(out[i][1], sp[i], p) for i in range(n))) % p
    th = [pow(chain[i], -e, p) * pow(g, sh[i], p) * pow(chain[i - 1] if i else h0, sp[i], p) % p
          for i in range(n)]
    return e == H("shuffle-challenge", st, chain, t1, t2, t3, t4a, t4b, th) % q
