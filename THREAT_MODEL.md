# Threat model: verifiable ledger voting prototype

Scope: a federal election event with a House of Reps division (full preferential IRV) and a state Senate contest (STV, above/below the line). The design goal is that
**anyone can verify the result without trusting any single organisation**, while no one
can link a ballot to a voter.

## Roles and what happens if each is corrupted

| Role | Who (proposal) | If corrupted, they CAN | They CANNOT | Mitigation |
|---|---|---|---|---|
| **Credential issuer** | AEC / state commission | Mint extra credentials (ballot stuffing); refuse a voter | Learn which credential is whose (blind signature) | Publish issued count per division; verifier checks votes ≤ issued; audit issued count against roll mark-offs; voters can complain if refused |
| **Ledger writers** | 7–21 orgs: commissions, parties, universities, media, NGOs | Censor ballots; stall the chain (> f bad); with > n/3 colluding: sign two conflicting chains | Forge or alter ballots (each is voter-signed and carries proofs) | Voter submits to several writers and gets a signed inclusion receipt; missing receipt means resubmit or go in person; conflicting signed blocks are cryptographic evidence of misconduct; extended voting period |
| **Mixers** | 3+ independent orgs | Nothing undetectable. A dishonest shuffle fails its proof | Break ballot/credential unlinking unless **all** mixers collude | Many mixers in different jurisdictions |
| **Trustees** | k-of-n (e.g. 5-of-9) | With ≥ k colluding: decrypt individual ballots **before** mixing (links ballot to credential, and timing could link to a person) | Fake a decryption (Chaum-Pedersen proofs) | Diverse trustees; distributed key generation; hardware security modules; k high enough |
| **Voter device** | Phone/PC or booth machine | Change the vote before encryption; leak the vote | Avoid detection at scale (Benaloh challenge) | Cast-or-challenge, open-source reproducible app, in-person option |
| **Booth** | Polling place | Attest a voter who wasn't there (override someone's remote vote) | Create credentials | Booth attestations are logged and auditable; roll mark-off reconciliation |
| **Node operators (anyone)** | Public | Nothing. They only read and verify | Change anything | n/a. More verifiers means more scrutiny |

### So yes, fixed writers can be corrupted. Why it's still the right choice

With fully open writing (proof-of-work or proof-of-stake), "corrupted" means *whoever can buy
the most hashpower or stake*. For a federal election that's a foreign state or a billionaire,
and they don't need to be identified. With fixed writers, corruption requires bribing or hacking
*more than a third of named, legally accountable, mutually hostile organisations*, and the
damage is limited to censorship, which voters can detect and route around.

## Accepted risks (by decision)

- **Coercion:** mitigated by re-voting (last vote counts) and in-person override. It isn't eliminated.
  A coercer who confiscates your credential device can still be overridden in person.
- **Public ballots and fingerprinting:** decrypted, anonymous ballots are published. A buyer could
  demand a unique preference pattern. With 5 candidates (120 orderings) this is weak. For Senate
  below-the-line it's strong (the AEC already publishes this data today).

## Known gaps in this prototype (must be fixed before any real use)

1. Demo-size 256-bit group. Production needs ≥ 3072-bit or elliptic curves, plus a plan for
   *long-term* privacy (the ledger is permanent, so post-quantum or "everlasting privacy" schemes).
2. Trustee key uses a trusted dealer. Production needs distributed key generation (Pedersen/GJKR).
3. Cut-and-choose shuffle proof. Production needs a compact proof (Bayer-Groth / Terelius-Wikström).
4. No proof that a ballot is well-formed. Malformed ballots decrypt as informal. Acceptable,
   but they reveal "someone cast garbage".
5. Plain-hash blind RSA. Production should use RFC 9474 (RSABSSA-PSS).
6. Writers are simulated in one process. A real deployment needs a real BFT implementation
   (e.g. CometBFT/HotStuff), networking, key ceremonies and HSMs.
7. In-person override reuses the voter's credential. If the voter has lost their device or it
   was confiscated, they need a way to revoke it anonymously at the booth. **Open problem.**
   The JCJ/Civitas fake-credential approach is one direction.
8. Timing side channel: a booth ballot is posted moments after a mark-off. Mitigate by batching
   booth ballots.
9. No accessibility, multilingual or usability work. These are critical for compulsory voting.
10. The Senate STV count follows the AEC rules: whole-vote truncation, weighted inclusive Gregory
    surpluses, and exclusions moved in parcels by transfer value. On all 361,048 real formal
    ballots from the 2022 Tasmanian Senate (`validate_aec.py`), it matches the official quota and
    all six senators in election order. Remaining differences: ties use a fixed rule instead of
    drawing lots, bulk exclusion isn't used, and only one state and election has been checked,
    and only on the final result, not count by count. State upper houses and
    optional-preferential rules aren't implemented.
11. Senate ballots go into one ciphertext. The demo group fits about 40 preferences below the line.
    A 3072-bit group fits a full NSW-size ballot. Larger contests would need ballots split across
    several ciphertexts that are shuffled together.
12. Not legal under current electoral Acts. It would need legislation, formal certification and
    years of public review.
