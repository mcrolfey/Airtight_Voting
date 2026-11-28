"""Permissioned-write, public-read bulletin board ("the blockchain").

A fixed set of independent writers order ballots into blocks; a block is final
when 2f+1 of n writers sign it (BFT quorum, tolerates f < n/3 bad writers).
Writers CANNOT forge or alter ballots (every ballot carries its own voter
signature + credential + proofs); the worst they can do is censor or stall.
Anyone can replicate the chain and verify everything (see election.verify_election).
"""
from dataclasses import dataclass, field
from crypto import H, keygen, schnorr_sign


def tx_id(tx):
    return format(H("tx", tx), "064x")


def block_hash(height, prev, txs):
    return format(H("block", height, prev, txs), "064x")


@dataclass
class Block:
    height: int
    prev: str
    txs: list
    proposer: int
    hash: str
    sigs: dict = field(default_factory=dict)


class Writer:
    def __init__(self, wid, G, censor=()):
        self.wid = wid
        self.sk, self.pk = keygen(G)
        self.mempool = []
        self.censor = set(censor)   # credential keys this (malicious) writer refuses to include


class Ledger:
    def __init__(self, G, writers, validate):
        self.G, self.writers, self.validate = G, writers, validate
        f = (len(writers) - 1) // 3
        self.quorum = 2 * f + 1
        self.blocks = []
        self.rejections = {}   # tx_id -> reason
        self.round = 0         # proposer rotates every round (view change), even if no block

    def submit(self, tx, to=None):
        for wid in (to if to is not None else range(len(self.writers))):
            self.writers[wid].mempool.append(tx)

    def _chain_state(self):
        ids, seen = set(), set()
        for b in self.blocks:
            for tx in b.txs:
                ids.add(tx_id(tx))
                seen.add(tuple(tx["ct"]))
        return ids, seen

    def receipt(self, tx):
        tid = tx_id(tx)
        for b in self.blocks:
            if any(tx_id(t) == tid for t in b.txs):
                return b.height, b.hash
        return None

    def step(self):
        height = len(self.blocks)
        proposer = self.writers[self.round % len(self.writers)]
        self.round += 1
        prev = self.blocks[-1].hash if self.blocks else "genesis"
        ids, seen = self._chain_state()

        txs, keep = [], []
        for tx in proposer.mempool:
            tid = tx_id(tx)
            if tid in ids:
                continue
            if tx.get("cred_pk") in proposer.censor:
                keep.append(tx)            # silently sits on it
                continue
            ok, why = self.validate(tx, seen)
            if ok:
                txs.append(tx)
                seen.add(tuple(tx["ct"]))
                ids.add(tid)
            else:
                self.rejections[tid] = why
        proposer.mempool = keep
        if not txs:
            return None

        h = block_hash(height, prev, txs)
        block = Block(height, prev, txs, proposer.wid, h)
        _, base_seen = self._chain_state()
        for w in self.writers:   # each writer independently re-validates before signing
            s = set(base_seen)
            good = True
            for tx in txs:
                ok, _ = self.validate(tx, s)
                if not ok:
                    good = False
                    break
                s.add(tuple(tx["ct"]))
            if good:
                block.sigs[w.wid] = schnorr_sign(self.G, w.sk, ("block", h))
        if len(block.sigs) < self.quorum:
            return None
        self.blocks.append(block)
        included = {tx_id(t) for t in txs}
        for w in self.writers:
            w.mempool = [t for t in w.mempool if tx_id(t) not in included]
        return block

    def run(self):
        idle = 0
        while idle < len(self.writers):
            idle = 0 if self.step() else idle + 1
