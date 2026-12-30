"""End-to-end demo: a simulated federal election (one House division + NSW Senate) with attacks.

Run:  python demo.py
"""
import copy
import dataclasses
import csv
import random
import sys
import time
from collections import Counter

from crypto import Group, rfc3526_group, elgamal_encrypt, canon, DKGParticipant, dkg_public, rsa_blind, rsa_unblind
from election import (Contest, ElectionParams, CredentialIssuer, PollingBooth, VoterDevice,
                      Trustee, validate_tx, run_tally, verify_election, benaloh_check,
                      make_codec, cred_message, VerificationError)
from ledger import Ledger, Writer, tx_id
from record import save, load

rng = random.Random(2026)   # only for simulated voter preferences, not crypto

HOUSE = Contest("HOR-PARRAMATTA", "house", ["ALVAREZ", "BROWN", "CHEN", "DUNCAN", "EVANS"])
HOUSE_W = [30, 28, 22, 12, 8]

SENATE_GROUPS = {
    "A-PROGRESS": ["NGUYEN", "OKAFOR", "PATEL"],
    "B-COALITION": ["QUINN", "ROSSI", "SMITH"],
    "C-GREENLEAF": ["TAN", "UREN"],
    "D-RURAL": ["VOSS", "WALSH"],
    "E-LIBERTY": ["XU", "YATES"],
}
UNGROUPED = ["ZAMMIT", "ABBOTT"]
SENATE = Contest("SENATE-NSW", "senate",
                 [c for g in SENATE_GROUPS.values() for c in g] + UNGROUPED,
                 vacancies=6, groups=SENATE_GROUPS)
GROUP_W = [34, 31, 15, 11, 9]


def weighted_order(items, weights):
    pool, w, out = list(items), list(weights), []
    while pool:
        i = rng.choices(range(len(pool)), weights=w)[0]
        out.append(pool.pop(i))
        w.pop(i)
    return out


def house_vote():
    return weighted_order(HOUSE.candidates, HOUSE_W)


def senate_vote():
    groups = weighted_order(SENATE_GROUPS, GROUP_W)
    if rng.random() < 0.7:                                      # above the line
        k = len(groups) if rng.random() < 0.8 else rng.randint(1, len(groups) - 1)
        return {"atl": groups[:k], "btl": []}
    order = []                                                   # below the line
    for g in groups:
        members = SENATE_GROUPS[g][:]
        if rng.random() < 0.3:
            rng.shuffle(members)
        order += members
    order += UNGROUPED
    if rng.random() < 0.3:                                       # some voters favour an independent
        order.insert(rng.randint(0, 3), order.pop(order.index(rng.choice(UNGROUPED))))
    return {"atl": [], "btl": order[:rng.randint(6, len(order))]}


def section(t):
    print(f"\n=== {t} " + "=" * (70 - len(t)))


def main():
    t0 = time.time()
    section("Setup")
    bits = int(sys.argv[sys.argv.index("--group") + 1]) if "--group" in sys.argv else 256
    if bits in (2048, 3072):
        G = rfc3526_group(bits)
        print(f"group: RFC 3526 {bits}-bit MODP group (production size; slow in pure Python)")
    else:
        G = Group.generate(bits)
        print(f"group: {bits}-bit random safe prime (DEMO SIZE - use --group 3072 for production size)")
    eid = "FED2028"

    # Distributed key generation: 5 trustees, threshold 3. Trustee 5 is malicious and
    # sends trustee 2 a bad share; trustee 2's complaint gets trustee 5 disqualified.
    N, K = 5, 3
    parts = {i: DKGParticipant(i, G, N, K) for i in range(1, N + 1)}
    commitments = {i: p.commitments for i, p in parts.items()}
    disqualified = set()
    for d, dealer in parts.items():
        for j, recv in parts.items():
            share = dealer.share_for(j)
            if d == 5 and j == 2:
                share = (share + 1) % G.q          # cheating dealer
            if not recv.receive(d, share, commitments[d]):
                print(f"[DKG] trustee {j} complains: share from trustee {d} doesn't match its commitments")
                disqualified.add(d)
    qualified = sorted(set(parts) - disqualified)
    trustees = [Trustee(j, parts[j].final_share(qualified), G) for j in parts]
    election_pk, trustee_pub = dkg_public(G, commitments, qualified, sorted(parts))
    assert all(trustee_pub[t.tid] == t.pub for t in trustees)
    print(f"[DKG] trustee(s) {sorted(disqualified)} disqualified; key built jointly by {qualified}. "
          f"No one ever held the whole key. Any {K} of {N} trustees can decrypt.")

    roll = [f"VOTER-{i:03d}" for i in range(1, 81)]
    # two independent organisations each check the roll and sign every credential
    issuers = [CredentialIssuer(name, roll) for name in ("COMMISSION", "INDEPENDENT-AUDITOR")]
    writers = [Writer(i, G) for i in range(4)]
    booth = PollingBooth("PARRAMATTA-NORTH-1", G, eid)
    contests = {HOUSE.cid: HOUSE, SENATE.cid: SENATE}
    params = ElectionParams(eid, G, contests, election_pk, {t.tid: t.pub for t in trustees}, 3,
                            {i.name: (i.key.n, i.key.e) for i in issuers}, len(roll),
                            {w.wid: w.pk for w in writers},
                            {booth.booth_id: booth.pk},
                            dkg_commitments=commitments, dkg_qualified=qualified)
    ledger = Ledger(G, writers, lambda tx, seen: validate_tx(params, tx, seen),
                    genesis=params.fingerprint())
    print(f"election fingerprint (published before voting): {params.fingerprint()}")
    print(f"{len(roll)} enrolled voters, {len(writers)} ledger writers (tolerates 1 malicious), 1 polling booth")
    print(f"contests: {HOUSE.cid} (IRV, 1 seat), {SENATE.cid} (STV, {SENATE.vacancies} seats, "
          f"{len(SENATE.groups)} groups + {len(UNGROUPED)} ungrouped)")

    truth = {HOUSE.cid: {}, SENATE.cid: {}}   # simulation-only ground truth
    devices = {}
    for vid in roll[:75]:     # 5 voters don't vote
        dev = VoterDevice(params)
        dev.obtain_credential(issuers, vid)
        devices[vid] = dev

    def vote(vid, cid, ballot, channel="remote", to=None):
        dev = devices[vid]
        tx = dev.cast(dev.prepare(cid, ballot), channel=channel, booth=booth if channel == "booth" else None)
        if channel == "booth":
            booth.hold(tx)                          # batched to hide timing
            booth.release(ledger.submit)
        else:
            ledger.submit(tx, to=to)
        return tx

    section("Voting")
    # A: malware on V001's phone, caught by Benaloh challenge (Senate ballot)
    v, dev = "VOTER-001", devices["VOTER-001"]
    wanted = senate_vote()
    dev.cheat = {"atl": ["E-LIBERTY", "D-RURAL"], "btl": []}
    ok = benaloh_check(params, *dev.challenge(dev.prepare(SENATE.cid, wanted)))
    print(f"[A] {v} challenges phone's Senate encryption -> {'OK' if ok else 'MISMATCH: malware detected!'}")
    dev.cheat = None
    ok = benaloh_check(params, *dev.challenge(dev.prepare(SENATE.cid, wanted)))
    print(f"[A] {v} re-checks on clean device -> {'OK' if ok else 'MISMATCH'}")
    vote(v, SENATE.cid, wanted)
    truth[SENATE.cid][v] = wanted
    truth[HOUSE.cid][v] = house_vote()
    vote(v, HOUSE.cid, truth[HOUSE.cid][v])

    # B: re-vote in both contests
    v = "VOTER-002"
    vote(v, HOUSE.cid, house_vote()); vote(v, SENATE.cid, senate_vote())
    ledger.run()
    truth[HOUSE.cid][v], truth[SENATE.cid][v] = house_vote(), senate_vote()
    vote(v, HOUSE.cid, truth[HOUSE.cid][v]); vote(v, SENATE.cid, truth[SENATE.cid][v])
    print(f"[B] {v} voted twice in each contest; only the second votes should count")

    # C: coerced at home, overrides in person (both contests), coerced again
    v = "VOTER-003"
    coerced_h = ["DUNCAN", "EVANS", "ALVAREZ", "BROWN", "CHEN"]
    coerced_s = {"atl": ["D-RURAL"], "btl": []}
    real_h = ["CHEN", "ALVAREZ", "BROWN", "EVANS", "DUNCAN"]
    real_s = {"atl": [], "btl": ["TAN", "UREN", "NGUYEN", "OKAFOR", "PATEL", "ZAMMIT", "ABBOTT"]}
    vote(v, HOUSE.cid, coerced_h); vote(v, SENATE.cid, coerced_s)
    ledger.run()
    booth.mark_off(v)
    vote(v, HOUSE.cid, real_h, "booth"); vote(v, SENATE.cid, real_s, "booth")
    ledger.run()
    vote(v, HOUSE.cid, coerced_h); vote(v, SENATE.cid, coerced_s)
    truth[HOUSE.cid][v], truth[SENATE.cid][v] = real_h, real_s
    print(f"[C] {v} coerced remotely, voted in person, coerced again; in-person must win in both")

    # D: censorship by writer 0
    v = "VOTER-004"
    writers[0].censor.add(devices[v].pk)
    truth[HOUSE.cid][v], truth[SENATE.cid][v] = house_vote(), senate_vote()
    txh = vote(v, HOUSE.cid, truth[HOUSE.cid][v], to=[0])
    txs = vote(v, SENATE.cid, truth[SENATE.cid][v], to=[0])
    ledger.run()
    print(f"[D] {v} submitted only to malicious writer 0. Receipts: {ledger.receipt(txh)}, {ledger.receipt(txs)}")
    ledger.submit(txh, to=[1, 2, 3]); ledger.submit(txs, to=[1, 2, 3])
    ledger.run()
    print(f"[D] resubmitted to other writers. Receipts: blocks {ledger.receipt(txh)[0]}, {ledger.receipt(txs)[0]}")

    # E: attacks that must be rejected
    truth[HOUSE.cid]["VOTER-006"], truth[SENATE.cid]["VOTER-006"] = house_vote(), senate_vote()
    tx6 = vote("VOTER-006", SENATE.cid, truth[SENATE.cid]["VOTER-006"])
    vote("VOTER-006", HOUSE.cid, truth[HOUSE.cid]["VOTER-006"])
    ledger.run()
    copy_tx = devices["VOTER-007"].build_tx(SENATE.cid, tx6["ct"], tx6["pok"], "remote")
    forged = VoterDevice(params)
    forged.cred_sig = {i.name: 12345 for i in issuers}
    forged_tx = forged.cast(forged.prepare(SENATE.cid, senate_vote()))
    d8 = devices["VOTER-008"]
    fake_booth = PollingBooth(booth.booth_id, G, eid)        # right name, wrong signing key
    unattested = d8.cast(d8.prepare(HOUSE.cid, house_vote()), channel="booth", booth=fake_booth)
    wrong_contest = d8.build_tx("SENATE-VIC", tx6["ct"], tx6["pok"], "remote")
    half = VoterDevice(params)      # corrupt commission signs an extra credential on its own
    n0, e0 = params.issuer_keys["COMMISSION"]
    blinded, rr = rsa_blind(n0, e0, cred_message(eid, half.pk))
    half.cred_sig = {"COMMISSION": rsa_unblind(n0, issuers[0].key.sign_blinded(blinded), rr)}
    stuffed = half.cast(half.prepare(HOUSE.cid, HOUSE.candidates))
    attacks = [("ballot stuffed by a corrupt commission acting alone", stuffed), ("copied Senate ciphertext", copy_tx), ("forged credential", forged_tx),
               ("fake in-person ballot", unattested), ("ballot for a contest that doesn't exist", wrong_contest)]
    for _, t in attacks:
        ledger.submit(t)
    ledger.run()
    for name, t in attacks:
        print(f"[E] {name}: " + ("ACCEPTED (bad!)" if ledger.receipt(t)
                                  else "REJECTED - " + ledger.rejections.get(tx_id(t), "?")))
    for who in ("VOTER-005", "NOT-ENROLLED"):
        try:
            issuers[0].issue(who, 42)
        except PermissionError as e:
            print(f"[E] credential request: REFUSED - {e}")

    # F: Senate formality edge cases
    v = "VOTER-009"
    truth[HOUSE.cid][v] = house_vote(); vote(v, HOUSE.cid, truth[HOUSE.cid][v])
    truth[SENATE.cid][v] = {"atl": [], "btl": []}; vote(v, SENATE.cid, truth[SENATE.cid][v])
    v = "VOTER-010"
    truth[HOUSE.cid][v] = house_vote(); vote(v, HOUSE.cid, truth[HOUSE.cid][v])
    truth[SENATE.cid][v] = {"atl": ["C-GREENLEAF", "A-PROGRESS"], "btl": ["TAN", "UREN", "NGUYEN"]}
    vote(v, SENATE.cid, truth[SENATE.cid][v])
    print("[F] VOTER-009 casts a blank Senate ballot (informal); VOTER-010 marks only 3 BTL + 2 ATL "
          "(BTL informal, ATL saves the vote)")

    special = {f"VOTER-{i:03d}" for i in range(1, 11)} - {"VOTER-005", "VOTER-007", "VOTER-008"}
    for vid in devices:
        if vid in special:
            continue
        channel = "booth" if rng.random() < 0.4 else "remote"
        if channel == "booth":
            booth.mark_off(vid)
        truth[HOUSE.cid][vid], truth[SENATE.cid][vid] = house_vote(), senate_vote()
        vote(vid, HOUSE.cid, truth[HOUSE.cid][vid], channel)
        vote(vid, SENATE.cid, truth[SENATE.cid][vid], channel)
    n_final = booth.release(ledger.submit, closing=True)
    print(f"[G] booth ballots are posted in shuffled batches of >= 10, never one-by-one after a mark-off "
          f"({n_final} released at close of poll)")
    ledger.run()
    print(f"ledger: {len(ledger.blocks)} blocks, {sum(len(b.txs) for b in ledger.blocks)} ballot txs")

    close = ledger.close()
    print(f"polls closed: writers certify {close['height']} blocks as the complete chain")

    transcripts = {}
    for contest in (HOUSE, SENATE):
        section(f"Tally {contest.cid} (mix-net -> threshold decryption -> {contest.kind.upper()} count)")
        tr = run_tally(params, ledger.blocks, close, trustees, contest.cid)
        transcripts[contest.cid] = tr
        res = tr["result"]
        print(f"{len(tr['plaintexts'])} ballots, {res['informal']} informal"
              + (f", quota {res['quota']}" if "quota" in res else ""))
        for i, rnd in enumerate(res["counts"], 1):
            top = sorted(rnd["counts"].items(), key=lambda kv: -float(kv[1]))
            print(f"  count {i:>2}: " + ", ".join(f"{c} {n}" for c, n in top))
            print(f"            -> {rnd.get('action', '').strip(' |')}")
        print(f"ELECTED: {', '.join(res['elected'])}")

        fn = f"published_ballots_{contest.cid}.csv"
        with open(fn, "w", newline="") as f:
            w = csv.writer(f)
            if contest.kind == "house":
                w.writerow(["ballot"] + [f"pref_{i}" for i in range(1, len(contest.candidates) + 1)])
                for i, b in enumerate(tr["plaintexts"], 1):
                    w.writerow([i] + (b or ["INVALID"]))
            else:
                w.writerow(["ballot", "above_the_line", "below_the_line"])
                for i, b in enumerate(tr["plaintexts"], 1):
                    w.writerow([i, " > ".join(b["atl"]) if b else "INVALID", " > ".join(b["btl"]) if b else ""])
        print(f"anonymous ballots published to {fn}")

        counted = Counter(repr(canon(b)) for b in tr["plaintexts"])
        expected = Counter(repr(canon(b)) for b in truth[contest.cid].values())
        assert counted == expected, f"{contest.cid}: tally does not match intent!"
        print("ground truth check: every intended ballot counted exactly once; coerced/superseded ones excluded")

    issued = {i.name: len(i.issued) for i in issuers}
    save("election_record.json", params, ledger.blocks, close, transcripts, issued)
    section("Public verification (from the published file only)")
    for c in verify_election(*load("election_record.json")):
        print("  PASS", c)
    print(f"\nanyone can repeat this:\n  python verify.py election_record.json --expect {params.fingerprint()}")

    section("Tamper tests (verifier must catch each)")
    senate_codec = make_codec(G, SENATE)
    base = {"params": params, "blocks": ledger.blocks, "close": close, "transcripts": transcripts, "issued": issued}

    def tamper(name, fn):
        rec = copy.deepcopy(base)
        fn(rec)
        attempt(name, *rec.values())

    def swap_all(rec):          # the attack that beat the previous version
        mix = rec["transcripts"][SENATE.cid]["mixes"][1]
        fake = senate_codec.encode({"atl": ["E-LIBERTY"], "btl": []})
        mix["out"] = [elgamal_encrypt(G, election_pk, fake)[0] for _ in mix["out"]]
        for k, v in mix["proof"].items():
            if isinstance(v, list):
                mix["proof"][k] = []

    sen = lambda rec: rec["transcripts"][SENATE.cid]
    tamper("mixer replaces every ballot, sends an empty proof", swap_all)
    tamper("mixer swaps one ballot", lambda r: sen(r)["mixes"][1]["out"].__setitem__(
        0, elgamal_encrypt(G, election_pk, senate_codec.encode({"atl": ["E-LIBERTY"], "btl": []}))[0]))
    tamper("a mixer is skipped", lambda r: sen(r)["mixes"].pop())
    tamper("ballot altered after decryption", lambda r: sen(r)["plaintexts"].__setitem__(
        0, {"atl": ["E-LIBERTY"], "btl": []}))
    tamper("wrong senator announced", lambda r: sen(r)["result"]["elected"].__setitem__(5, "ABBOTT"))
    tamper("wrong quota announced", lambda r: sen(r)["result"].__setitem__("quota", 1))
    tamper("wrong House winner announced", lambda r: r["transcripts"][HOUSE.cid]["result"].__setitem__("elected", ["EVANS"]))
    tamper("ballot deleted from a block", lambda r: r["blocks"][1].txs.pop())
    tamper("last block quietly dropped", lambda r: r["blocks"].pop())
    tamper("authority swaps in its own election key", lambda r: r.__setitem__(
        "params", dataclasses.replace(params, election_pk=pow(G.g, 12345, G.p))))
    tamper("candidate order changed after voting", lambda r: r["params"].contests[HOUSE.cid].candidates.reverse())
    tamper("one issuer reports fewer credentials", lambda r: r["issued"].__setitem__("COMMISSION", 40))
    print(f"\ndone in {time.time() - t0:.1f}s")


def attempt(name, *args):
    try:
        verify_election(*args)
        print(f"  MISSED  {name}  <-- BUG")
    except VerificationError as e:
        print(f"  CAUGHT  {name}: {e}")


if __name__ == "__main__":
    main()
