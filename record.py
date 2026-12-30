"""Save and load the public election record: everything needed to re-verify, and nothing secret."""
import json
from dataclasses import asdict

from crypto import Group
from election import Contest, ElectionParams, VerificationError
from ledger import Block


def save(path, params, blocks, close, transcripts, issued_counts):
    data = {"format": "airtight-voting-record-1", "params": asdict(params),
            "blocks": [asdict(b) for b in blocks], "close": close,
            "transcripts": transcripts, "issued_counts": issued_counts}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f)


def _int_keys(d):
    return {int(k): v for k, v in d.items()}     # JSON turns integer keys into strings


def load(path):
    """Returns the arguments for election.verify_election."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        if data["format"] != "airtight-voting-record-1":
            raise ValueError("unknown record format")
        p = data["params"]
        p["G"] = Group(**p["G"])
        p["contests"] = {k: Contest(**c) for k, c in p["contests"].items()}
        for k in ("trustee_pub", "writer_pks", "dkg_commitments"):
            p[k] = _int_keys(p[k])
        blocks = [Block(**{**b, "sigs": _int_keys(b["sigs"])}) for b in data["blocks"]]
        close = data["close"] and {**data["close"], "sigs": _int_keys(data["close"]["sigs"])}
        for tr in data["transcripts"].values():
            tr["decryptions"] = [_int_keys(d) for d in tr["decryptions"]]
        return ElectionParams(**p), blocks, close, data["transcripts"], data["issued_counts"]
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise VerificationError(f"malformed election record: {e!r}") from e
