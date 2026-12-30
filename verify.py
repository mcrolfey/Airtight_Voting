"""Independently verify a published election. Needs only the record file, and trusts nobody.

Usage:  python verify.py election_record.json [--expect FINGERPRINT]

The fingerprint identifies the election's rules and keys. It must be published BEFORE voting
(newspapers, party websites...). Pass it with --expect: without it, you only know the record
is consistent with itself, not that it is the real election.
"""
import argparse
import sys

from election import VerificationError, verify_election
from record import load


def main():
    ap = argparse.ArgumentParser(description="Verify a published election record")
    ap.add_argument("record")
    ap.add_argument("--expect", metavar="FINGERPRINT", help="fingerprint published before voting")
    a = ap.parse_args()
    try:
        args = load(a.record)
        fp = args[0].fingerprint()
        print("election:   ", args[0].election_id)
        print("fingerprint:", fp)
        if a.expect and a.expect.lower() != fp:
            raise VerificationError("fingerprint differs from the one published before voting")
        for c in verify_election(*args):
            print("  PASS", c)
    except (VerificationError, OSError) as e:
        print("  FAIL", e)
        return 1
    print("VERIFIED" if a.expect else "CONSISTENT, but not checked against a pre-published fingerprint (--expect)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
