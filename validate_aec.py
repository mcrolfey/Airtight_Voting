"""Check our Senate STV count against an official AEC result.

Feeds every real formal ballot from the AEC's published formal-preferences file into
election.stv_aec and compares the quota and senators elected (in order) with the official result.

Usage:  python validate_aec.py <aec-senate-formalpreferences-27966-TAS.zip>
Data:   https://results.aec.gov.au/27966/Website/SenateDownloadsMenu-27966-Csv.htm
"""
import csv
import io
import sys
import time
import zipfile

from election import stv_aec

# Official 2022 Tasmanian Senate result (results.aec.gov.au/27966, Senators elected page)
OFFICIAL = {
    "quota": 51579,
    "elected": ["DUNIAM", "URQUHART", "WHISH-WILSON", "POLLEY", "ASKEW", "TYRRELL"],
}


def sequence(marks):
    """Return box indices numbered 1,2,3... stopping at the first missing or repeated number.
    A lone tick or cross counts as 1 (savings provision)."""
    nums = {}
    for i, v in enumerate(marks):
        v = v.strip()
        if v in ("*", "/"):
            v = "1"
        if v.isdigit():
            nums.setdefault(int(v), []).append(i)
    out, k = [], 1
    while len(nums.get(k, [])) == 1:
        out.append(nums[k][0])
        k += 1
    return out


def load(path):
    with zipfile.ZipFile(path) as z:
        name = z.namelist()[0]
        rows = csv.reader(io.TextIOWrapper(z.open(name), encoding="utf-8-sig", newline=""))
        header = next(rows)
        cols = header[6:]
        # group columns come first ("A:Party name"); candidate columns start when a prefix repeats
        seen, n_groups = set(), 0
        for h in cols:
            g = h.split(":")[0]
            if g in seen:
                break
            seen.add(g)
            n_groups += 1
        groups = [h.split(":")[0] for h in cols[:n_groups]]
        cands = cols[n_groups:]
        members = {g: [c for c in cands if c.split(":")[0] == g] for g in groups}
        prefs, atl_n, btl_n = [], 0, 0
        for r in rows:
            marks = r[6:] + [""] * (len(cols) - len(r[6:]))
            btl = sequence(marks[n_groups:])
            if len(btl) >= 6:
                prefs.append([cands[i] for i in btl])
                btl_n += 1
                continue
            atl = sequence(marks[:n_groups])
            if atl:
                prefs.append([c for i in atl for c in members[groups[i]]])
                atl_n += 1
        return prefs, cands, groups, atl_n, btl_n


def main(path):
    t0 = time.time()
    prefs, cands, groups, atl_n, btl_n = load(path)
    print(f"{len(prefs):,} formal ballots ({atl_n:,} above the line, {btl_n:,} below), "
          f"{len(groups)} groups, {len(cands)} candidates  [{time.time() - t0:.1f}s]")
    elected, quota, log = stv_aec(prefs, cands, 6)
    surname = [c.split(":", 1)[1].split(" ")[0] for c in elected]
    print(f"counted in {len(log)} counts  [{time.time() - t0:.1f}s]\n")
    print(f"{'':10}{'ours':>14}{'official':>14}")
    print(f"{'quota':10}{quota:>14,}{OFFICIAL['quota']:>14,}   {'MATCH' if quota == OFFICIAL['quota'] else 'DIFFERENT'}")
    for i, (a, b) in enumerate(zip(surname, OFFICIAL["elected"]), 1):
        print(f"{'seat ' + str(i):10}{a:>14}{b:>14}   {'MATCH' if a == b else 'DIFFERENT'}")
    ok = quota == OFFICIAL["quota"] and surname == OFFICIAL["elected"]
    print("\nRESULT:", "matches the official AEC result" if ok else "DOES NOT MATCH the official result")
    print("\nlast 5 counts:")
    for e in log[-5:]:
        top = sorted(e["counts"].items(), key=lambda kv: -kv[1])[:4]
        print(f"  {e['action'][:90]}\n     " + ", ".join(f"{c.split(':',1)[1]} {v:,}" for c, v in top))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
