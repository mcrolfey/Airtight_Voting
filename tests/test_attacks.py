"""Attack and correctness tests.   Run:  python -m unittest discover tests

AIRTIGHT_BITS=2048 runs the same tests on the production-size group.
"""
import copy
import dataclasses
import os
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from crypto import (DKGParticipant, Group, canon, dkg_public, elgamal_encrypt, keygen, rfc3526_group,
                    schnorr_sign)
from election import (Contest, CredentialIssuer, ElectionParams, PollingBooth, Trustee, VerificationError,
                      VoterDevice, ballot_body, count_senate, final_ballots, make_codec, run_tally,
                      validate_tx, verify_election)
from ledger import Ledger, Writer, block_hash, quorum_size
from mixnet import shuffle, verify_shuffle
from record import load, save

BITS = int(os.environ.get("AIRTIGHT_BITS", "256"))
G = rfc3526_group(BITS) if BITS >= 2048 else Group.generate(BITS)
SEN = Contest("SEN", "senate", list("abcdefgh"), 2, {"X": ["a", "b", "c"], "Y": ["d", "e", "f"]})
HOR = Contest("HOR", "house", ["P", "Q", "R"])
VOTES = [["P", "Q", "R"], ["Q", "P", "R"], ["Q", "R", "P"], ["R", "Q", "P"]]


class Election:
    def __init__(self):
        parts = {i: DKGParticipant(i, G, 3, 2) for i in (1, 2, 3)}
        comm = {i: p.commitments for i, p in parts.items()}
        for d in parts.values():
            for p in parts.values():
                assert p.receive(d.tid, d.share_for(p.tid), d.commitments)
        self.trustees = [Trustee(i, p.final_share([1, 2, 3]), G) for i, p in parts.items()]
        pk, pub = dkg_public(G, comm, [1, 2, 3], [1, 2, 3])
        roll = [f"v{i}" for i in range(5)]
        self.issuers = [CredentialIssuer(n, roll, rsa_bits=1024) for n in ("A", "B")]
        self.writers = [Writer(i, G) for i in range(4)]
        self.booth = PollingBooth("booth", G, "T")
        self.params = ElectionParams("T", G, {"HOR": HOR, "SEN": SEN}, pk, pub, 2,
                                     {i.name: (i.key.n, i.key.e) for i in self.issuers}, 5,
                                     {w.wid: w.pk for w in self.writers}, {"booth": self.booth.pk},
                                     comm, [1, 2, 3], n_mixers=2)
        self.ledger = Ledger(G, self.writers, lambda t, s: validate_tx(self.params, t, s),
                             self.params.fingerprint())
        self.devices = []
        for v, vote in zip(roll, VOTES):
            d = VoterDevice(self.params)
            d.obtain_credential(self.issuers, v)
            self.devices.append(d)
            self.ledger.submit(d.cast(d.prepare("HOR", vote)))
            self.ledger.submit(d.cast(d.prepare("SEN", {"atl": ["Y", "X"], "btl": []})))
            self.ledger.run()
        self.close = self.ledger.close()
        self.tr = {c: run_tally(self.params, self.ledger.blocks, self.close, self.trustees, c)
                   for c in ("HOR", "SEN")}
        self.issued = {"A": 4, "B": 4}

    def record(self):
        return copy.deepcopy([self.params, self.ledger.blocks, self.close, self.tr, self.issued])


class _Lazy:
    """Builds the shared election on first use, so tests that don't need it start instantly."""
    def __getattr__(self, name):
        self.__dict__.update(vars(Election()))
        return self.__dict__[name]

    record = Election.record


E = _Lazy()


class Shuffle(unittest.TestCase):
    def setUp(self):
        self.x, self.pk = keygen(G)
        self.cts = [self.enc(i + 1) for i in range(5)]
        self.out, self.proof = shuffle(G, self.pk, self.cts, "L")

    def enc(self, i):
        return elgamal_encrypt(G, self.pk, pow(G.g, i, G.p))[0]

    def ok(self, out=None, proof=None, cts=None, label="L"):
        return verify_shuffle(G, self.pk, cts or self.cts, out or self.out, proof or self.proof, label)

    def test_honest_and_correct(self):
        self.assertTrue(self.ok())
        dec = lambda c: c[1] * pow(c[0], -self.x, G.p) % G.p
        self.assertEqual(sorted(map(dec, self.cts)), sorted(map(dec, self.out)))

    def test_cheating_outputs(self):
        self.assertFalse(self.ok(out=[self.enc(9)] + self.out[1:]))
        self.assertFalse(self.ok(out=[self.out[0], self.out[0]] + self.out[2:]))   # duplicate one, drop one
        self.assertFalse(self.ok(out=self.out[:-1]))
        self.assertFalse(self.ok(label="other"))
        self.assertFalse(self.ok(cts=self.cts[::-1]))

    def test_every_proof_part_matters(self):
        for k, v in self.proof.items():
            bads = [v + 1] if isinstance(v, int) else [[], v[:-1], [v[0] + 1] + v[1:], v[1:] + v[:1]]
            for bad in bads:
                self.assertFalse(self.ok(proof={**self.proof, k: bad}), k)
            self.assertFalse(self.ok(proof={a: b for a, b in self.proof.items() if a != k}), k)


class Ballots(unittest.TestCase):
    def setUp(self):
        self.d = E.devices[0]
        self.tx = self.d.cast(self.d.prepare("HOR", VOTES[0]))

    def bad(self, tx, why):
        ok, got = validate_tx(E.params, tx, set())
        self.assertFalse(ok)
        self.assertIn(why, got)

    def test_valid(self):
        self.assertEqual(validate_tx(E.params, self.tx, set()), (True, "ok"))

    def test_rejections(self):
        self.bad({**self.tx, "note": "I am v0"}, "unexpected fields")
        self.bad({**self.tx, "seq": 99}, "voter signature")
        self.bad({**self.tx, "contest": "SEN"}, "proof of knowledge")
        self.bad({**self.tx, "cred_sig": {"A": self.tx["cred_sig"]["A"]}}, "every issuer")
        self.bad(self.d.cast(self.d.prepare("HOR", VOTES[0]), "booth"), "fields")
        fake = PollingBooth("booth", G, "T")
        self.bad(self.d.cast(self.d.prepare("HOR", VOTES[0]), "booth", fake), "attestation")

    def test_copied_ballot(self):
        thief = E.devices[1]
        self.bad(thief.build_tx("HOR", self.tx["ct"], self.tx["pok"], "remote"), "proof of knowledge")

    def test_challenged_ballot_cannot_be_cast(self):
        p = self.d.prepare("HOR", VOTES[0])
        self.d.challenge(p)
        with self.assertRaises(ValueError):
            self.d.cast(p)

    def test_writers_cannot_reorder_revotes(self):
        new = self.d.cast(self.d.prepare("HOR", VOTES[1]))
        for order in ([self.tx, new], [new, self.tx]):
            self.assertEqual(final_ballots(order, "HOR")[0], [new["ct"]])

    def test_booth_beats_later_remote(self):
        b = self.d.cast(self.d.prepare("HOR", VOTES[1]), "booth", E.booth)
        later = self.d.cast(self.d.prepare("HOR", VOTES[2]))
        for order in ([b, later], [later, b]):
            self.assertEqual(final_ballots(order, "HOR")[0], [b["ct"]])


class Verifier(unittest.TestCase):
    def caught(self, change, why):
        rec = E.record()
        rec = change(rec) or rec
        with self.assertRaises(VerificationError) as cm:
            verify_election(*rec)
        self.assertIn(why, str(cm.exception))

    def test_honest_record_and_file_round_trip(self):
        self.assertEqual(Counter(map(tuple, E.tr["HOR"]["plaintexts"])), Counter(map(tuple, VOTES)))
        self.assertEqual(E.tr["HOR"]["result"]["elected"], ["Q"])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "r.json")
            save(path, *E.record())
            self.assertEqual(len(verify_election(*load(path))), 5)

    def test_chain(self):
        self.caught(lambda r: r[1].pop() and None, "doesn't end where")
        self.caught(lambda r: r.__setitem__(2, None), "closing certificate")
        self.caught(lambda r: [r[2]["sigs"].pop(k) for k in (0, 1)] and None, "quorum")
        self.caught(lambda r: r[1][0].txs.pop() and None, "hash mismatch")
        self.caught(lambda r: r[0].contests["HOR"].candidates.reverse(), "broken chain link")

    def test_validly_signed_block_with_bad_ballot(self):
        def change(r):       # even a full writer quorum can't get a forged ballot past the verifier
            b = r[1][-1]
            b.txs[0] = {**b.txs[0], "seq": 77}
            b.hash = block_hash(b.height, b.prev, b.txs)
            b.sigs = {w.wid: schnorr_sign(G, w.sk, ("block", b.hash)) for w in E.writers}
        self.caught(change, "voter signature")

    def test_tally(self):
        self.caught(lambda r: r[3]["HOR"]["mixes"].pop() and None, "expected 2 mixers")
        self.caught(lambda r: r[3]["HOR"]["mixes"][0]["out"].reverse(), "shuffle proof FAILED")
        self.caught(lambda r: r[3]["HOR"]["decryptions"][0].pop(1) and None, "decryption shares")
        self.caught(lambda r: r[3]["HOR"]["plaintexts"].reverse()
                    or r[3]["HOR"]["plaintexts"].append(["P", "Q", "R"]), "count mismatch")
        self.caught(lambda r: r[3]["HOR"]["result"].__setitem__("elected", ["P"]), "result is wrong")
        self.caught(lambda r: r[3].pop("SEN") and None, "contest transcript")
        self.caught(lambda r: r[3].__setitem__("SEN", {}), "malformed")

    def test_issuer_counts(self):
        self.caught(lambda r: r[4].update(A=3), "disagree")
        self.caught(lambda r: r[4].update(A=3, B=3), "stuffing")
        self.caught(lambda r: r[4].update(A=6, B=6), "stuffing")     # more than enrolled

    def test_rigged_parameters(self):
        def params(**kw):
            return lambda r: r.__setitem__(0, dataclasses.replace(r[0], **kw))
        self.caught(params(G=Group(G.p, G.q, G.p - 1)), "group")
        self.caught(params(G=Group(15, 7, 4)), "group")
        self.caught(params(dkg_qualified=[1, 1]), "distinct trustees")
        self.caught(params(threshold=1), "threshold")
        self.caught(params(election_pk=pow(G.g, 5, G.p)), "DKG commitments")
        self.caught(params(writer_pks={i: E.writers[0].pk for i in range(4)}), "duplicated")

    def test_trustee_refuses_unshuffled_ballots(self):
        with self.assertRaises(VerificationError):
            E.trustees[0].decrypt_contest(E.params, E.ledger.blocks, E.close, "HOR", [])


class Rules(unittest.TestCase):
    def test_any_two_quorums_share_an_honest_writer(self):
        for n in range(1, 60):
            f, q = (n - 1) // 3, quorum_size(n)
            self.assertGreater(2 * q - n, f)       # overlap contains an honest writer
            self.assertLessEqual(q, n - f)         # honest writers alone can still finish

    def test_senate_codec_and_formality(self):
        codec = make_codec(G, SEN)
        for b in ({"atl": ["Y", "X"], "btl": []}, {"atl": [], "btl": list("hgfedcba")}, {"atl": [], "btl": []}):
            self.assertEqual(canon(codec.decode(codec.encode(b))), canon(b))
        votes = [{"atl": ["X"], "btl": list("abc")}] * 4 + [{"atl": ["X"], "btl": list("defabc")}] * 2 \
            + [{"atl": [], "btl": list("abc")}]
        # a: 4 votes, quota 3; surplus 1 goes to b. b (1) then c (1) are excluded, so d (2) wins seat 2
        r = count_senate(votes, SEN)
        self.assertEqual((r["quota"], r["informal"], r["elected"]), (3, 1, ["a", "d"]))


if __name__ == "__main__":
    unittest.main()
