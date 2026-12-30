# Threat model: verifiable ledger voting prototype

Scope: a federal election event with a House of Reps division (full preferential IRV) and a state Senate contest (STV, above/below the line). The design goal is that
**anyone can verify the result without trusting any single organisation**, while no one
can link a ballot to a voter.

## Roles and what happens if each is corrupted

| Role | Who (proposal) | If corrupted, they CAN | They CANNOT | Mitigation |
|---|---|---|---|---|
| **Credential issuers** | 2+ independent bodies, e.g. AEC and an auditor | **All** colluding: mint extra credentials (ballot stuffing), up to the number of enrolled non-voters without detection. Any one alone: refuse a voter | Learn which credential is whose (blind signature) | Every credential needs every issuer's signature; issuers' counts must agree; verifier checks votes ≤ issued ≤ enrolled; audit issued count against roll mark-offs; voters can complain if refused |
| **Ledger writers** | 7–21 orgs: commissions, parties, universities, media, NGOs | Censor ballots; stall the chain (> f bad); delay ballots, though the voter's signed sequence number decides which one counts; with ≥ n/3 colluding: sign two conflicting chains | Forge or alter ballots (each is voter-signed and carries proofs) | Voter submits to several writers and gets a signed inclusion receipt; missing receipt means resubmit or go in person; conflicting signed blocks are cryptographic evidence of misconduct; extended voting period |
| **Mixers** | 3+ independent orgs | Nothing undetectable. A dishonest shuffle fails its proof | Break ballot/credential unlinking unless **all** mixers collude | Many mixers in different jurisdictions |
| **Trustees** | k-of-n (e.g. 5-of-9) | With ≥ k colluding: decrypt individual ballots **before** mixing (links ballot to credential, and timing could link to a person) | Fake a decryption (Chaum-Pedersen proofs) | Diverse trustees; each checks the closed chain and all shuffles before decrypting; distributed key generation (implemented, with bad-share disqualification); hardware security modules; k high enough |
| **Voter device** | Phone/PC or booth machine | Change the vote before encryption; leak the vote | Avoid detection at scale (Benaloh challenge) | Cast-or-challenge, open-source reproducible app, in-person option |
| **Booth** | Polling place | Attest a voter who wasn't there (override someone's remote vote) | Create credentials | Booth attestations are logged and auditable; roll mark-off reconciliation; ballots released in shuffled batches so timing can't link them to mark-offs |
| **Node operators (anyone)** | Public | Nothing. They only read and verify | Change anything | n/a. More verifiers means more scrutiny |

### So yes, fixed writers can be corrupted. Why it's still the right choice

With fully open writing (proof-of-work or proof-of-stake), "corrupted" means *whoever can buy
the most hashpower or stake*. For a federal election that's a foreign state or a billionaire,
and they don't need to be identified. With fixed writers, corruption requires bribing or hacking
*more than a third of named, legally accountable, mutually hostile organisations*, and the
damage is limited to censorship, which voters can detect and route around.

## Accepted risks (by decision)

- **Coercion: only weakly mitigated.** Earlier versions of this document overstated this.
  Re-voting and in-person override work only against a coercer who doesn't check the ledger.
  Every ballot shows its credential key, so a coercer who saw yours can **watch for a re-vote or
  in-person vote**. A voter can also **prove how they voted** by revealing their device's
  encryption randomness, so votes can be sold. A coercer who takes the device takes the
  credential with it (gap 7). Real coercion resistance needs a different design (JCJ/Civitas or
  deniable re-voting). Until then, only supervised in-person voting protects against this.
- **Public ballots and fingerprinting:** decrypted, anonymous ballots are published. A buyer could
  demand a unique preference pattern. With 5 candidates (120 orderings) this is weak. For Senate
  below-the-line it's strong (the AEC already publishes this data today).

## Known gaps in this prototype (must be fixed before any real use)

1. ~~Demo-size group.~~ **Partly fixed:** `python demo.py --group 3072` (or `2048`) uses the
   standard RFC 3526 groups, rebuilt from the RFC's formula and primality-checked at startup.
   The default stays at 256 bits only so the pure-Python demo runs fast. **Still open:**
   *long-term* privacy. The ledger is permanent, so a future quantum computer could decrypt
   today's ElGamal ciphertexts. That needs post-quantum or "everlasting privacy" schemes.
2. ~~Trusted dealer.~~ **Fixed:** the election key is created by joint-Feldman distributed key
   generation (`DKGParticipant`). No one ever holds the whole key. Shares are checked against
   public commitments, and a trustee who sends a bad share is disqualified (the demo shows this).
   The public verifier re-derives the election key and every trustee's share from the
   commitments, so a swapped-in key is caught. **Remaining:** joint-Feldman lets a dealer
   slightly bias the public key (this doesn't leak it). Production should use GJKR.
3. ~~Cut-and-choose shuffle proof.~~ **Fixed:** replaced with a Terelius-Wikström proof. The old
   verifier had a critical bug: it accepted an *empty* proof, so one mixer could replace every
   ballot undetected. Its 40 rounds were also weak enough to cheat by brute force offline.
   **Remaining:** the new proof is our own implementation and needs expert review.
4. No proof that a ballot is well-formed. Malformed ballots decrypt as informal. Acceptable,
   but they reveal "someone cast garbage".
5. Plain-hash blind RSA. Production should use RFC 9474 (RSABSSA-PSS).
6. Writers are simulated in one process. A real deployment needs a real BFT implementation
   (e.g. CometBFT/HotStuff), networking, key ceremonies and HSMs.
7. In-person override reuses the voter's credential. If the voter has lost their device or it
   was confiscated, they need a way to revoke it anonymously at the booth. **Open problem.**
   The JCJ/Civitas fake-credential approach is one direction.
8. ~~Booth timing side channel.~~ **Fixed:** booths hold ballots and post them in shuffled
   batches of at least 10 (or at close of poll), so a ballot can't be matched to a mark-off by
   time. **Remaining:** a small booth with very few voters still has a small anonymity set.
   Release at close of poll there.
9. No accessibility, multilingual or usability work. These are critical for compulsory voting.
10. The Senate STV count follows the AEC rules: whole-vote truncation, weighted inclusive Gregory
    surpluses, and exclusions moved in parcels by transfer value. On all 361,048 real formal
    ballots from the 2022 Tasmanian Senate (`validate_aec.py`), it matches the official quota and
    all six senators in election order. Remaining differences: ties use a fixed rule instead of
    drawing lots, bulk exclusion isn't used, and only one state and election has been checked,
    and only on the final result, not count by count. State upper houses and
    optional-preferential rules aren't implemented.
11. Senate ballots go into one ciphertext. The demo group fits about 34 preferences below the line.
    A 3072-bit group fits a full NSW-size ballot. Larger contests would need ballots split across
    several ciphertexts that are shuffled together.
12. The fingerprint of the election parameters must be published widely *before* voting, and
    verifiers must compare it (`verify.py --expect`). Otherwise someone could publish a completely
    fake election that is consistent with itself.
13. Trustee disqualification during key generation, and issuers' credential counts, are reported
    but not backed by signed public evidence.
14. Not legal under current electoral Acts. It would need legislation, formal certification and
    years of public review.
