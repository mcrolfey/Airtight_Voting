# Airtight Voting

A research prototype of an **end-to-end verifiable voting system for Australian elections**. Anyone can recount the result from public data without trusting any single organisation, and no one can link a ballot to a voter.

> ⚠️ **Prototype only.** The cryptography uses demo-size keys and has not been audited. The system is not legal for use under current electoral Acts. See [THREAT_MODEL.md](THREAT_MODEL.md) for the known gaps.

## How it works

1. **Anonymous credentials.** Two independent issuers each check the roll and blind-sign one credential per voter. Neither learns which credential belongs to whom, and neither can stuff ballots alone.
2. **Encrypted ballots.** Ballots are encrypted on the voter's device or a booth computer. A Benaloh cast-or-challenge check catches a device that changes the vote.
3. **Public ledger.** A fixed set of independent writers orders ballots into blocks; a block needs signatures from a quorum of writers, which tolerates f < n/3 bad writers. At close of polls they certify the final block, so none can be dropped later. Anyone can run a verifier node. Writers can't forge ballots, and voters get inclusion receipts, so censorship can be detected and routed around.
4. **Re-voting.** The voter's last vote counts, and an in-person vote always overrides a remote one. This helps against casual coercion only: **the system is not coercion-resistant**, because re-votes are visible on the ledger and a voter can prove how they voted.
5. **Mix-net.** Verifiable shuffles (Terelius-Wikström proofs) unlink ballots from credentials. Trustees check every shuffle before decrypting.
6. **Threshold decryption.** The election key is created by distributed key generation, so no one ever holds the whole key. Any 3 of 5 trustees can decrypt, each with a proof that the decryption is correct.
7. **Public anonymous ballots and the count.** Decrypted ballots are published with no identity attached. The House count is instant-runoff; the Senate count is STV following AEC rules.
8. **Verifier.** Anyone can recheck every signature, proof and count from one published file.

## Run

Requires Python 3.9+, no dependencies.

```
python demo.py                 # fast, demo-size 256-bit group
python demo.py --group 3072    # production-size RFC 3526 group (much slower in pure Python)
```

This simulates a federal election with one House division and the NSW Senate, including attacks: phone malware, coercion, writer censorship, copied ballots, forged credentials, ballot stuffing and tampering after the vote. The attacks shown are rejected or caught.

## Verify an election yourself

The demo writes `election_record.json`, which holds all the public data and no secrets. Anyone can check it:

```
python verify.py election_record.json --expect FINGERPRINT
```

The fingerprint identifies the election's rules and keys, and must be published before voting starts. The demo prints it.

## Test

```
python -m unittest discover tests
```

Set the environment variable `AIRTIGHT_BITS=2048` to run the same tests on a production-size group (a few minutes).

## Validated against a real AEC count

```
python validate_aec.py aec-senate-formalpreferences-27966-TAS.zip
```

Download the file from the [AEC 2022 Senate downloads page](https://results.aec.gov.au/27966/Website/SenateDownloadsMenu-27966-Csv.htm). Run on all 361,048 formal ballots from the 2022 Tasmanian Senate election, the STV count reproduces the official quota (51,579) and all six senators in order of election.

## Files

| File | Purpose |
|---|---|
| `crypto.py` | ElGamal, Schnorr signatures, zero-knowledge proofs, Shamir secret sharing, blind RSA |
| `mixnet.py` | Verifiable re-encryption shuffle |
| `ledger.py` | Permissioned-write, public-read BFT bulletin board |
| `election.py` | Roles, ballot rules, House IRV and Senate STV counts, public verifier |
| `record.py` | Saves and loads the public election record |
| `verify.py` | Standalone verifier for a published record |
| `tests/` | Attack and correctness tests |
| `demo.py` | End-to-end simulation with attacks |
| `validate_aec.py` | Checks the STV count against official AEC data |
| `THREAT_MODEL.md` | What each party can and cannot do if corrupted, and the known gaps |
