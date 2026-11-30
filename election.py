"""Election roles, ballot rules, counting (House IRV + Senate STV) and the public verifier.

One credential per voter per election event; each voter casts one ballot per contest
(e.g. their House division and their state's Senate contest), each as its own tx.
"""
import secrets
from dataclasses import dataclass, field
from fractions import Fraction
from itertools import permutations

from crypto import (canon, elgamal_encrypt, keygen, schnorr_sign, schnorr_verify,
                    prove_dlog, verify_dlog, prove_eq, verify_eq, combine_decryption,
                    lagrange, dkg_public, RSAKey, rsa_blind, rsa_unblind, rsa_verify)
from ledger import block_hash
from mixnet import shuffle, verify_shuffle


class VerificationError(Exception):
    pass


@dataclass
class Contest:
    cid: str
    kind: str                       # "house" | "senate"
    candidates: list                # ballot-paper order
    vacancies: int = 1
    groups: dict = field(default_factory=dict)   # senate: group name -> candidates in group order


@dataclass
class ElectionParams:
    """Published at genesis: the public trust anchor every verifier starts from."""
    election_id: str
    G: object
    contests: dict                  # cid -> Contest
    election_pk: int
    trustee_pub: dict
    threshold: int
    issuer_n: int
    issuer_e: int
    writer_pks: dict
    booth_pks: dict
    dkg_commitments: dict = field(default_factory=dict)   # dealer -> Feldman commitments
    dkg_qualified: list = field(default_factory=list)     # dealers not disqualified


# ---------------------------------------------------------------- ballot codecs
class HouseCodec:
    """Full preferential: a formal ballot is a complete ranking. Encoded as g^(index+1)."""
    def __init__(self, G, contest):
        self.G, self.candidates = G, contest.candidates
        self.perms = list(permutations(range(len(self.candidates))))
        self.index = {p: i for i, p in enumerate(self.perms)}
        self.table = {pow(G.g, i + 1, G.p): p for i, p in enumerate(self.perms)}

    def encode(self, ranking):
        perm = tuple(self.candidates.index(c) for c in ranking)
        return pow(self.G.g, self.index[perm] + 1, self.G.p)

    def decode(self, m):
        p = self.table.get(m)
        return None if p is None else [self.candidates[i] for i in p]


class SenateCodec:
    """Encodes the voter's actual marks {'atl': [groups in order], 'btl': [candidates in order]}
    as a bit string mapped into the group. Too many orderings for a lookup table, so
    we embed the integer directly: m if m is a quadratic residue, else p - m.

    Capacity: ~(group bits - 1). The 256-bit demo group fits ~40 BTL preferences;
    a 3072-bit production group fits a full NSW-size (~80 candidate) ballot."""
    GB, CB = 5, 7   # bits per group index / candidate index

    def __init__(self, G, contest):
        self.G, self.contest = G, contest
        self.groups = list(contest.groups)
        self.cands = contest.candidates
        assert len(self.groups) < 2 ** self.GB and len(self.cands) < 2 ** self.CB

    def encode(self, ballot):
        bits = "1"   # sentinel
        bits += format(len(ballot["atl"]), f"0{self.GB}b")
        bits += "".join(format(self.groups.index(g), f"0{self.GB}b") for g in ballot["atl"])
        bits += format(len(ballot["btl"]), f"0{self.CB}b")
        bits += "".join(format(self.cands.index(c), f"0{self.CB}b") for c in ballot["btl"])
        m = int(bits, 2)
        if m >= self.G.q:
            raise ValueError("ballot too large for this group size")
        return m if pow(m, self.G.q, self.G.p) == 1 else self.G.p - m

    def decode(self, x):
        """Returns marks dict, or None if the plaintext isn't a well-formed ballot."""
        G = self.G
        m = x if x <= G.q else G.p - x
        s = bin(m)[2:]
        if not s.startswith("1"):
            return None
        pos = 1

        def read(n):
            nonlocal pos
            if pos + n > len(s):
                raise ValueError
            v = int(s[pos:pos + n], 2)
            pos += n
            return v
        try:
            atl = [read(self.GB) for _ in range(read(self.GB))]
            btl = [read(self.CB) for _ in range(read(self.CB))]
        except ValueError:
            return None
        if pos != len(s) or len(set(atl)) != len(atl) or len(set(btl)) != len(btl):
            return None
        if any(g >= len(self.groups) for g in atl) or any(c >= len(self.cands) for c in btl):
            return None
        return {"atl": [self.groups[g] for g in atl], "btl": [self.cands[c] for c in btl]}


def make_codec(G, contest):
    return (HouseCodec if contest.kind == "house" else SenateCodec)(G, contest)


def cred_message(eid, cred_pk):
    return repr(("credential", eid, cred_pk))


BODY_FIELDS = ("type", "election", "contest", "cred_pk", "cred_sig", "ct", "pok", "channel", "nonce")


def ballot_body(tx):
    return {k: tx[k] for k in BODY_FIELDS}


# ---------------------------------------------------------------- roles
class CredentialIssuer:
    """Electoral commission: checks the roll, blind-signs ONE anonymous credential per voter."""
    def __init__(self, roll, rsa_bits=2048):
        self.key = RSAKey.generate(rsa_bits)
        self.roll = set(roll)
        self.issued = set()

    def issue(self, voter_id, blinded):
        if voter_id not in self.roll:
            raise PermissionError(f"{voter_id} not on the roll")
        if voter_id in self.issued:
            raise PermissionError(f"{voter_id} already has a credential")
        self.issued.add(voter_id)
        return self.key.sign_blinded(blinded)


class PollingBooth:
    """Crosses the voter off the roll and attests presence. Booth ballots override remote ones."""
    def __init__(self, booth_id, G, eid):
        self.booth_id, self.G, self.eid = booth_id, G, eid
        self.sk, self.pk = keygen(G)
        self.marked_off = set()
        self.queue = []

    def mark_off(self, voter_id):
        if voter_id in self.marked_off:
            raise PermissionError(f"{voter_id} already voted in person")
        self.marked_off.add(voter_id)

    def attest(self, tx):
        tx["booth_id"] = self.booth_id
        tx["booth_sig"] = schnorr_sign(self.G, self.sk,
                                       ("booth", self.eid, tx["contest"], tx["cred_pk"], tuple(tx["ct"])))
        return tx

    def hold(self, tx):
        """Booth ballots are NOT posted immediately: posting one seconds after a roll
        mark-off would let an observer match ballot to voter by timing."""
        self.queue.append(tx)

    def release(self, submit, min_batch=10, closing=False):
        """Post queued ballots in a random order, only once a batch is big enough
        (or polls close). Returns how many were released."""
        if len(self.queue) < min_batch and not closing:
            return 0
        batch, self.queue = self.queue, []
        for i in range(len(batch) - 1, 0, -1):
            j = secrets.randbelow(i + 1)
            batch[i], batch[j] = batch[j], batch[i]
        for tx in batch:
            submit(tx)
        return len(batch)


class VoterDevice:
    """Voter's phone/PC, or the booth computer. `cheat` simulates malware."""
    def __init__(self, params, cheat=None):
        self.params, self.cheat = params, cheat
        self.codecs = {cid: make_codec(params.G, c) for cid, c in params.contests.items()}
        self.sk, self.pk = keygen(params.G)
        self.cred_sig = None

    def obtain_credential(self, issuer, voter_id):
        p = self.params
        msg = cred_message(p.election_id, self.pk)
        blinded, r = rsa_blind(p.issuer_n, p.issuer_e, msg)
        sig = rsa_unblind(p.issuer_n, issuer.issue(voter_id, blinded), r)
        assert rsa_verify(p.issuer_n, p.issuer_e, msg, sig)
        self.cred_sig = sig

    def prepare(self, contest, ballot):
        """Encrypt. The voter may now either CAST or CHALLENGE (Benaloh)."""
        actual = self.cheat if self.cheat is not None else ballot
        m = self.codecs[contest].encode(actual)
        ct, r = elgamal_encrypt(self.params.G, self.params.election_pk, m)
        return {"contest": contest, "ct": ct, "r": r, "shown": ballot}

    def challenge(self, prepared):
        return prepared["contest"], prepared["ct"], prepared["shown"], prepared["r"]

    def cast(self, prepared, channel="remote", booth=None):
        p, ct = self.params, prepared["ct"]
        pok = prove_dlog(p.G, p.G.g, prepared["r"], (p.election_id, prepared["contest"], self.pk, ct[1]))
        return self.build_tx(prepared["contest"], ct, pok, channel, booth)

    def build_tx(self, contest, ct, pok, channel, booth=None):
        p = self.params
        tx = {"type": "ballot", "election": p.election_id, "contest": contest, "cred_pk": self.pk,
              "cred_sig": self.cred_sig, "ct": tuple(ct), "pok": pok,
              "channel": channel, "nonce": secrets.token_hex(8)}
        tx["sig"] = schnorr_sign(p.G, self.sk, ballot_body(tx))
        return booth.attest(tx) if booth else tx


def benaloh_check(params, contest, ct, shown, r):
    """Run on a SECOND, independent device: does ct really encrypt what was shown?"""
    codec = make_codec(params.G, params.contests[contest])
    return elgamal_encrypt(params.G, params.election_pk, codec.encode(shown), r)[0] == tuple(ct)


class Trustee:
    def __init__(self, tid, share, G):
        self.tid, self.G, self._x = tid, G, share
        self.pub = pow(G.g, share, G.p)

    def partial_decrypt(self, ct, context):
        G = self.G
        d = pow(ct[0], self._x, G.p)
        return d, prove_eq(G, G.g, self.pub, ct[0], d, self._x, context)


# ---------------------------------------------------------------- ledger rules
def validate_tx(params, tx, seen):
    G, eid = params.G, params.election_id
    try:
        if tx.get("type") != "ballot" or tx.get("election") != eid:
            return False, "wrong type/election"
        if tx["contest"] not in params.contests:
            return False, "unknown contest"
        y = tx["cred_pk"]
        if not G.in_subgroup(y):
            return False, "bad credential key"
        if not rsa_verify(params.issuer_n, params.issuer_e, cred_message(eid, y), tx["cred_sig"]):
            return False, "credential not signed by the electoral commission"
        ct = tuple(tx["ct"])
        if len(ct) != 2 or not all(G.in_subgroup(c) for c in ct):
            return False, "malformed ciphertext"
        if ct in seen:
            return False, "duplicate ciphertext (replay/copy)"
        if not verify_dlog(G, G.g, ct[0], tx["pok"], (eid, tx["contest"], y, ct[1])):
            return False, "invalid proof of knowledge (copied ballot?)"
        if not schnorr_verify(G, y, ballot_body(tx), tx["sig"]):
            return False, "bad voter signature"
        if tx["channel"] == "booth":
            bpk = params.booth_pks.get(tx.get("booth_id"))
            if bpk is None or not schnorr_verify(G, bpk, ("booth", eid, tx["contest"], y, ct), tx.get("booth_sig")):
                return False, "booth ballot without valid booth attestation"
        elif tx["channel"] != "remote":
            return False, "unknown channel"
        return True, "ok"
    except (KeyError, TypeError, ValueError) as e:
        return False, f"malformed tx: {e!r}"


def final_ballots(txs, contest):
    """Per contest: last ballot per credential counts; any in-person ballot beats remote."""
    latest = {}
    for tx in txs:
        if tx["contest"] != contest:
            continue
        cur = latest.get(tx["cred_pk"])
        if tx["channel"] == "booth" or cur is None or cur["channel"] != "booth":
            latest[tx["cred_pk"]] = tx
    return [tuple(latest[k]["ct"]) for k in sorted(latest)], set(latest)


# ---------------------------------------------------------------- counting
def _tiebreak(c, counts, history, candidates):
    """Lowest = fewest now, then fewest at most recent differing earlier count,
    then later on the ballot paper (deterministic stand-in for drawing lots)."""
    return (counts[c], tuple(h.get(c, 0) for h in reversed(history)), -candidates.index(c))


def count_house(ballots, contest):
    """Instant-runoff. Informal (None) ballots excluded."""
    cands = contest.candidates
    formal = [b for b in ballots if b]
    continuing, rounds = list(cands), []
    while True:
        counts = {c: 0 for c in continuing}
        for b in formal:
            for c in b:
                if c in counts:
                    counts[c] += 1
                    break
        total = sum(counts.values())
        top = max(continuing, key=lambda c: counts[c])
        if counts[top] * 2 > total or len(continuing) == 1:
            rounds.append({"counts": counts, "action": f"{top} elected (absolute majority)"})
            return {"elected": [top], "informal": len(ballots) - len(formal), "counts": rounds}
        low = min(continuing, key=lambda c: _tiebreak(c, counts, [r["counts"] for r in rounds], cands))
        rounds.append({"counts": counts, "action": f"{low} excluded"})
        continuing.remove(low)


def senate_preferences(marks, contest):
    """Commonwealth Electoral Act s268/269 (post-2016), simplified:
    BTL is formal with >= 6 sequential preferences and takes precedence;
    otherwise ATL is formal with >= 1 group, expanded to that group's candidates in order."""
    if marks is None:
        return None
    if len(marks["btl"]) >= 6:
        return marks["btl"]
    if marks["atl"]:
        return [c for g in marks["atl"] for c in contest.groups[g]]
    return None


def stv_aec(prefs, cands, seats):
    """Senate STV following Commonwealth Electoral Act s273 (post-2016):
    - Droop quota; votes are WHOLE numbers: each parcel counts floor(papers x transfer value)
      (fractions are 'lost by fraction', as in AEC counts).
    - Surplus: weighted inclusive Gregory - ALL the elected candidate's papers move on,
      each parcel's TV multiplied by surplus / candidate's total. Largest surplus first.
    - Exclusion: papers move in parcels, highest transfer value first, one count per parcel;
      anyone reaching quota is elected and receives nothing further; their surplus waits
      until the exclusion finishes.
    - Ties: fewest at most recent count where they differed, else later on ballot paper
      (stand-in for the AEC drawing lots). Bulk exclusion (s273(13A)) not used: it changes
      the number of counts, not who is elected.
    prefs: list of candidate-name sequences (formal ballots only)."""
    n = len(prefs)
    quota = n // (seats + 1) + 1
    pos = [0] * n
    cont = set(cands)
    parcels = {c: [] for c in cands}          # c -> [(tv, [paper ids])]
    elected, pending, log, history = [], [], [], []

    def votes(c):
        return sum(len(ids) * tv.numerator // tv.denominator for tv, ids in parcels[c])

    def distribute(ids, tv):
        buckets = {}
        for i in ids:
            pr, k = prefs[i], pos[i]
            while k < len(pr) and pr[k] not in cont:
                k += 1
            pos[i] = k
            if k < len(pr):
                buckets.setdefault(pr[k], []).append(i)
        for c in sorted(buckets, key=cands.index):
            parcels[c].append((tv, buckets[c]))

    def new_count(action):
        tot = {c: votes(c) for c in cont}
        newly = sorted((c for c in cont if tot[c] >= quota), key=lambda c: (-tot[c], cands.index(c)))
        for c in newly:
            elected.append(c)
            cont.discard(c)
            pending.append((c, tot[c]))
        if newly:
            action += " | elected: " + ", ".join(newly)
        history.append(tot)
        log.append({"counts": dict(tot), "action": action})

    distribute(range(n), Fraction(1))
    new_count("first preferences")
    while len(elected) < seats:
        if not pending and len(cont) <= seats - len(elected):
            rest = sorted(cont, key=lambda c: (-history[-1][c], cands.index(c)))
            elected += rest
            log[-1]["action"] += " | elected (remaining vacancies): " + ", ".join(rest)
            break
        if pending:
            pending.sort(key=lambda x: -(x[1] - quota))
            c, total = pending.pop(0)
            surplus = total - quota
            ps, parcels[c] = parcels[c], []
            if surplus > 0:
                f = Fraction(surplus, total)
                for tv, ids in ps:
                    distribute(ids, tv * f)
            new_count(f"{c} surplus {surplus} distributed")
            continue
        low = min(cont, key=lambda c: (history[-1][c], tuple(h.get(c, 0) for h in reversed(history[:-1])),
                                      -cands.index(c)))
        cont.discard(low)
        ps, parcels[low] = parcels[low], []
        by_tv = {}
        for tv, ids in ps:
            by_tv.setdefault(tv, []).extend(ids)
        for tv in sorted(by_tv, reverse=True):
            distribute(by_tv[tv], tv)
            new_count(f"{low} excluded (parcel TV {float(tv):.6f})")
            if len(elected) >= seats:
                break
    return elected[:seats], quota, log


def count_senate(ballots, contest):
    prefs = [senate_preferences(b, contest) for b in ballots]
    formal = [p for p in prefs if p]
    elected, quota, log = stv_aec(formal, contest.candidates, contest.vacancies)
    return {"elected": elected, "quota": quota, "informal": len(ballots) - len(formal), "counts": log}


def count(contest, ballots):
    return (count_house if contest.kind == "house" else count_senate)(ballots, contest)


# ---------------------------------------------------------------- tally
def run_tally(params, blocks, trustees, cid, n_mixers=3):
    G, eid = params.G, params.election_id
    contest = params.contests[cid]
    codec = make_codec(G, contest)
    txs = [tx for b in blocks for tx in b.txs]
    cts, _ = final_ballots(txs, cid)
    mixes, cur = [], cts
    for k in range(n_mixers):   # in reality: independent organisations
        out, proof = shuffle(G, params.election_pk, cur, label=(eid, cid, k))
        mixes.append({"out": out, "proof": proof})
        cur = out
    decs, plains = [], []
    for i, ct in enumerate(cur):
        shares = {t.tid: t.partial_decrypt(ct, (eid, cid, "dec", i)) for t in trustees[:params.threshold]}
        decs.append(shares)
        plains.append(codec.decode(combine_decryption(G, ct, {k: v[0] for k, v in shares.items()})))
    return {"input": cts, "mixes": mixes, "decryptions": decs,
            "plaintexts": plains, "result": count(contest, plains)}


# ---------------------------------------------------------------- verifier
def verify_election(params, blocks, transcripts, issued_count):
    """What ANY member of the public runs. Uses only public data.
    transcripts: cid -> transcript, for every contest."""
    G, eid = params.G, params.election_id
    checks = []

    def need(cond, msg):
        if not cond:
            raise VerificationError(msg)

    need(params.dkg_qualified and len(params.dkg_qualified) >= params.threshold,
         "election key was not produced by a distributed key generation")
    pk, pub = dkg_public(G, params.dkg_commitments, params.dkg_qualified, sorted(params.trustee_pub))
    need(pk == params.election_pk and pub == params.trustee_pub,
         "election key / trustee shares don't match the public DKG commitments")
    checks.append(f"election key derived from public DKG commitments of {len(params.dkg_qualified)} "
                  f"qualified trustees (no single party ever held it)")
    ids = sorted(params.trustee_pub)[:params.threshold]
    acc = 1
    for i in ids:
        acc = acc * pow(params.trustee_pub[i], lagrange(G, i, ids), G.p) % G.p
    need(acc == params.election_pk, "trustee key shares inconsistent with election key")
    checks.append("trustee key shares are consistent with the election public key")

    quorum = 2 * ((len(params.writer_pks) - 1) // 3) + 1
    prev, seen, txs = "genesis", set(), []
    for i, b in enumerate(blocks):
        need(b.height == i and b.prev == prev, f"block {i}: broken chain link")
        h = block_hash(b.height, b.prev, b.txs)
        need(h == b.hash, f"block {i}: hash mismatch (contents altered)")
        good = {w for w, s in b.sigs.items()
                if w in params.writer_pks and schnorr_verify(G, params.writer_pks[w], ("block", h), s)}
        need(len(good) >= quorum, f"block {i}: only {len(good)} valid writer signatures, need {quorum}")
        for tx in b.txs:
            ok, why = validate_tx(params, tx, seen)
            need(ok, f"block {i}: invalid ballot tx ({why})")
            seen.add(tuple(tx["ct"]))
            txs.append(tx)
        prev = h
    checks.append(f"{len(blocks)} blocks, each with a BFT quorum of writer signatures; {len(txs)} ballot txs all valid")

    voters = set()
    need(set(transcripts) == set(params.contests), "missing or extra contest transcript")
    for cid, contest in params.contests.items():
        tr = transcripts[cid]
        codec = make_codec(G, contest)
        cts, creds = final_ballots(txs, cid)
        voters |= creds
        need(canon(cts) == canon(tr["input"]), f"{cid}: tally input differs from ballots on chain")
        need(len(tr["mixes"]) >= 1, f"{cid}: no mixing performed")
        cur = cts
        for k, mix in enumerate(tr["mixes"]):
            need(verify_shuffle(G, params.election_pk, cur, mix["out"], mix["proof"], label=(eid, cid, k)),
                 f"{cid}: mixer {k} shuffle proof FAILED")
            cur = mix["out"]
        need(len(cur) == len(tr["decryptions"]) == len(tr["plaintexts"]), f"{cid}: decryption count mismatch")
        plains = []
        for i, (ct, shares) in enumerate(zip(cur, tr["decryptions"])):
            good = {tid: d for tid, (d, proof) in shares.items()
                    if tid in params.trustee_pub
                    and verify_eq(G, G.g, params.trustee_pub[tid], ct[0], d, proof, (eid, cid, "dec", i))}
            need(len(good) >= params.threshold, f"{cid} ballot {i}: not enough valid decryption shares")
            plains.append(codec.decode(combine_decryption(G, ct, dict(sorted(good.items())[:params.threshold]))))
        need(plains == tr["plaintexts"], f"{cid}: published ballots don't match decryptions")
        need(count(contest, plains) == tr["result"], f"{cid}: announced result is wrong")
        checks.append(f"{cid}: re-vote rule, {len(tr['mixes'])} shuffle proofs, {len(plains)} decryption proofs OK; "
                      f"recount agrees: {', '.join(tr['result']['elected'])}")
    need(len(voters) <= issued_count, f"{len(voters)} credentials voted but only {issued_count} issued (ballot stuffing)")
    checks.append(f"{len(voters)} distinct credentials voted <= {issued_count} credentials issued")
    return checks
