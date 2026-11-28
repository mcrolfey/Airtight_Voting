"""Cryptographic primitives for the voting prototype.

PROTOTYPE ONLY. Not audited, not constant-time, demo-sized parameters.
Production would use a vetted library, standard groups (or elliptic curves),
and ideally post-quantum-safe constructions for long-term ballot privacy.
"""
import hashlib
import secrets
from dataclasses import dataclass

_SMALL_PRIMES = [p for p in range(3, 3000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


# ---------------------------------------------------------------- hashing
def canon(x):
    """Canonical form so hashing is deterministic regardless of dict order."""
    if isinstance(x, dict):
        return tuple(sorted((k, canon(v)) for k, v in x.items()))
    if isinstance(x, (list, tuple)):
        return tuple(canon(v) for v in x)
    return x


def H(*parts) -> int:
    return int.from_bytes(hashlib.sha256(repr(canon(parts)).encode()).digest(), "big")


# ---------------------------------------------------------------- primes
def is_probable_prime(n, rounds=40):
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(c):
            return c


def safe_prime(bits):
    """p = 2q + 1 with p, q prime."""
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        p = 2 * q + 1
        if any(q % s == 0 or p % s == 0 for s in _SMALL_PRIMES):
            continue
        if is_probable_prime(q) and is_probable_prime(p):
            return p, q


# ---------------------------------------------------------------- group
@dataclass(frozen=True)
class Group:
    """Prime-order-q subgroup of Z_p* (quadratic residues), generator g."""
    p: int
    q: int
    g: int

    @staticmethod
    def generate(bits=256):
        p, q = safe_prime(bits)
        return Group(p, q, 4)  # 4 = 2^2 is a QR != 1, so it generates the order-q subgroup

    def rand(self):
        return secrets.randbelow(self.q - 1) + 1

    def in_subgroup(self, x):
        return isinstance(x, int) and 1 <= x < self.p and pow(x, self.q, self.p) == 1

    def chal(self, *parts):
        return H(*parts) % self.q


# ---------------------------------------------------------------- ElGamal
def elgamal_encrypt(G, pk, m, r=None):
    r = G.rand() if r is None else r
    return (pow(G.g, r, G.p), m * pow(pk, r, G.p) % G.p), r


def reencrypt(G, pk, ct, s):
    return (ct[0] * pow(G.g, s, G.p) % G.p, ct[1] * pow(pk, s, G.p) % G.p)


# ---------------------------------------------------------------- Schnorr
def keygen(G):
    x = G.rand()
    return x, pow(G.g, x, G.p)


def schnorr_sign(G, x, msg):
    k = G.rand()
    R = pow(G.g, k, G.p)
    e = G.chal("sig", R, pow(G.g, x, G.p), msg)
    return (R, (k + e * x) % G.q)


def schnorr_verify(G, y, msg, sig):
    R, s = sig
    if not G.in_subgroup(R):
        return False
    e = G.chal("sig", R, y, msg)
    return pow(G.g, s, G.p) == R * pow(y, e, G.p) % G.p


# ---------------------------------------------------------------- ZK proofs
def prove_dlog(G, base, x, context):
    """Non-interactive proof of knowledge of x with X = base^x."""
    w = G.rand()
    t = pow(base, w, G.p)
    X = pow(base, x, G.p)
    e = G.chal("dlog", base, X, t, context)
    return (t, (w + e * x) % G.q)


def verify_dlog(G, base, X, proof, context):
    t, z = proof
    if not G.in_subgroup(t):
        return False
    e = G.chal("dlog", base, X, t, context)
    return pow(base, z, G.p) == t * pow(X, e, G.p) % G.p


def prove_eq(G, g1, h1, g2, h2, x, context):
    """Chaum-Pedersen: log_g1(h1) == log_g2(h2) == x."""
    w = G.rand()
    t1, t2 = pow(g1, w, G.p), pow(g2, w, G.p)
    e = G.chal("eq", g1, h1, g2, h2, t1, t2, context)
    return (t1, t2, (w + e * x) % G.q)


def verify_eq(G, g1, h1, g2, h2, proof, context):
    t1, t2, z = proof
    if not (G.in_subgroup(t1) and G.in_subgroup(t2) and G.in_subgroup(h2)):
        return False
    e = G.chal("eq", g1, h1, g2, h2, t1, t2, context)
    return (pow(g1, z, G.p) == t1 * pow(h1, e, G.p) % G.p
            and pow(g2, z, G.p) == t2 * pow(h2, e, G.p) % G.p)


# ---------------------------------------------------------------- threshold
def shamir_split(G, secret, n, k):
    coeffs = [secret] + [G.rand() for _ in range(k - 1)]
    return {i: sum(c * pow(i, j, G.q) for j, c in enumerate(coeffs)) % G.q
            for i in range(1, n + 1)}


def lagrange(G, i, ids):
    num = den = 1
    for j in ids:
        if j != i:
            num = num * j % G.q
            den = den * (j - i) % G.q
    return num * pow(den, -1, G.q) % G.q


def combine_decryption(G, ct, shares):
    """shares: {trustee_id: ct[0]^x_i}. Returns plaintext group element."""
    ids = sorted(shares)
    acc = 1
    for i in ids:
        acc = acc * pow(shares[i], lagrange(G, i, ids), G.p) % G.p
    return ct[1] * pow(acc, -1, G.p) % G.p


# ---------------------------------------------------------------- blind RSA
def _fdh(n, msg: str):
    nb = (n.bit_length() + 7) // 8
    out, ctr = b"", 0
    while len(out) < nb + 16:
        out += hashlib.sha256(ctr.to_bytes(4, "big") + msg.encode()).digest()
        ctr += 1
    return int.from_bytes(out, "big") % n


class RSAKey:
    def __init__(self, n, e, d):
        self.n, self.e, self._d = n, e, d

    @staticmethod
    def generate(bits=2048):
        e = 65537
        while True:
            p, q = random_prime(bits // 2), random_prime(bits // 2)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e != 0:
                return RSAKey(p * q, e, pow(e, -1, phi))

    def sign_blinded(self, blinded):
        return pow(blinded, self._d, self.n)


def rsa_blind(n, e, msg):
    while True:
        r = secrets.randbelow(n - 2) + 2
        try:
            pow(r, -1, n)
            break
        except ValueError:
            continue
    return _fdh(n, msg) * pow(r, e, n) % n, r


def rsa_unblind(n, blind_sig, r):
    return blind_sig * pow(r, -1, n) % n


def rsa_verify(n, e, msg, sig):
    return isinstance(sig, int) and 0 < sig < n and pow(sig, e, n) == _fdh(n, msg)
