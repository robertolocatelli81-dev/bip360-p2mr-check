# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Runs the BIP 360 test vectors (bitcoin/bips, bip-0360/ref-impl/common/tests/data) through the independent reading.
Usage: run_vectors.py <data dir>. Prints one line per vector and a summary; exit 1 on any disagreement.

Invalid spends: every expected error of the vectors is listed in INVALID with the reason this reading must give, or
None when the spend is invalid only at a layer this reading does not have (signature, sighash): then it must reach
script execution. An expected error that is not in the list is a disagreement."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from p2mr_check.p2mr import P2MRError, construct, validate  # noqa: E402


# expected error of an invalidSpending vector -> the reason validate() must give (None: it must pass to execution)
INVALID = {
    "invalid signature": None,
    "invalid hash type": None,
    "witness program mismatch": "Merkle root does not match the witness program",
    "invalid control byte": "low bit of the control byte is not 1",
    "fewer than two witness elements": "witness stack has fewer than two elements",
    "empty witness": "witness stack has fewer than two elements",
    "annex with fewer than two remaining witness elements": "two elements and the last one starts with 0x50",
    "invalid control block size": "control block length is not 1 + 32m with 0 <= m <= 128",
}


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def parse_witnesses(raw: bytes):
    """Per input witness stacks of a segwit transaction (BIP 144)."""
    i = 4

    def cs():
        nonlocal i
        b = raw[i]
        i += 1
        if b < 0xFD:
            return b
        n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[b]
        v = int.from_bytes(raw[i:i + n], "little")
        i += n
        return v
    if raw[4:6] != b"\x00\x01":
        return None
    i = 6
    nin = cs()
    for _ in range(nin):
        i += 36
        n = cs()
        i += n + 4
    nout = cs()
    for _ in range(nout):
        i += 8
        n = cs()
        i += n
    wits = []
    for _ in range(nin):
        st = []
        for _ in range(cs()):
            n = cs()
            st.append(raw[i:i + n])
            i += n
        wits.append(st)
    return wits


def main(d):
    bad = 0
    for f in ("p2mr_construction.json", "p2mr_pqc_construction.json"):
        for t in load(os.path.join(d, f))["test_vectors"]:
            g, e = t["given"], t["expected"]
            try:
                c = construct(g.get("scriptTree"), g.get("internalPubkey"))
                got = {"scriptPubKey": c.script_pubkey.hex(), "bip350Address": c.address,
                       "scriptPathControlBlocks": [x.hex() for x in c.control_blocks]}
                inter = {"leafHashes": [x.hex() for x in c.leaf_hashes], "merkleRoot": c.merkle_root.hex()}
                diff = [k for k in got if k in e and e[k] != got[k]] + \
                       [k for k in inter if k in t.get("intermediary", {}) and t["intermediary"][k] != inter[k]]
                if "error" in e:
                    diff.append("expected error: " + e["error"])
                verdict = "OK" if not diff else "DIFF " + ", ".join(diff)
            except P2MRError as ex:
                verdict = "OK (error)" if "error" in e else f"DIFF raised {ex}"
            bad += verdict.startswith("DIFF")
            print(f"{f[:-5]:28} {t['id'][:58]:58} {verdict}")
    sp = load(os.path.join(d, "p2mr_spending.json"))
    for grp in sp["scriptPathSpending"]:
        g = grp["given"]
        for inp in grp.get("inputSpending", []):
            gi, ei = inp["given"], inp["expected"]
            spk = bytes.fromhex(g["utxosSpent"][gi["txinIndex"]]["scriptPubKey"])
            wit = [bytes.fromhex(x) for x in ei["witness"]]
            o = validate(spk[2:], wit)
            verdict = "OK" if o.ok else "DIFF " + o.reason
            bad += verdict.startswith("DIFF")
            print(f"{'spending':28} {'input ' + str(gi['txinIndex']):58} {verdict} ({o.reason})")
    fails = passes = 0
    for t in sp["invalidSpending"]:
        raw = bytes.fromhex(t["given"]["rawTx"])
        spk = bytes.fromhex(t["given"]["utxoSpent"]["scriptPubKey"])
        wits = parse_witnesses(raw)
        o = validate(spk[2:], wits[0] if wits else [])
        err = t["expected"].get("error")
        note = "fails here" if not o.ok else "passes to script execution (signature not checked here)"
        if err not in INVALID:
            verdict = "DIFF expected error not in the list of this bench"
        elif INVALID[err] is None:
            verdict = "OK" if o.ok and o.execute else "DIFF must reach script execution"
        else:
            verdict = "OK" if not o.ok and o.reason == INVALID[err] else "DIFF must fail with: " + INVALID[err]
        bad += verdict.startswith("DIFF")
        fails += not o.ok
        passes += o.ok
        print(f"{'invalidSpending':28} {t['id'][:58]:58} {verdict} expected «{err}»: {note} — {o.reason}")
    print(f"invalid spends: {fails} fail at this layer, {passes} pass to script execution")
    bad += selfcheck()
    print("disagreements:", bad)
    return 1 if bad else 0


def selfcheck():
    """Rules of the text that no vector of the three files exercises; returns the number of failures."""
    from p2mr_check.p2mr import check_leaf_version, compact_size, leaf_hash, branch_hash
    bad = 0

    def raises(f, *a, **k):
        try:
            f(*a, **k)
        except P2MRError:
            return True
        return False
    leaf = {"id": 0, "script": "51", "leafVersion": 0xC0}
    lh = leaf_hash(b"\x51")
    checks = {
        "CompactSize 252/253/65535/65536": [compact_size(n).hex() for n in (252, 253, 65535, 65536)] == ["fc", "fdfd00", "fdffff", "fe00000100"],
        "odd leaf version": raises(check_leaf_version, 0xC1),
        "leaf version 0x50": raises(check_leaf_version, 0x50),
        "leaf version 0xc0 and 0xc4 accepted": not raises(check_leaf_version, 0xC0) and not raises(check_leaf_version, 0xC4),
        "duplicate leaf id": raises(construct, [leaf, leaf]),
        "internal key refused": raises(construct, leaf, "00" * 32),
        "empty tree refused": raises(construct, None) and raises(construct, []),
        "three children refused": raises(construct, [leaf, leaf, leaf]),
        "program of 31 bytes": validate(lh[:31], [b"\x51", b"\xc1"]).reason == "witness program is not 32 bytes",
        "tree of depth 128 built, 129 refused": not raises(construct, chain(128)) and raises(construct, chain(129)),
        "depth zero succeeds without execution": (lambda o: o.ok and not o.execute)(validate(lh, [b"\x51", b"\xc1"])),
        "empty control block": not validate(lh, [b"\x51", b""]).ok,
        "depth 128 accepted, 129 refused": validate_depth(lh, 128) and not validate_depth(lh, 129),
        "annex removed, then two elements needed": validate(lh, [b"\x51", b"\xc1", b"\x50"]).annex == b"\x50",
        "branch hash is order-independent": branch_hash(lh, bytes(32)) == branch_hash(bytes(32), lh),
    }
    for name, ok in checks.items():
        bad += not ok
        print(f"{'selfcheck':28} {name[:58]:58} {'OK' if ok else 'DIFF'}")
    return bad


def chain(depth):
    """A script tree whose deepest leaf is at the given depth."""
    t = {"id": 0, "script": "51", "leafVersion": 0xC0}
    for i in range(1, depth + 1):
        t = [t, {"id": i, "script": "52", "leafVersion": 0xC0}]
    return t


def validate_depth(lh, m):
    """A spend through m all-zero siblings is accepted when the program is the root built the same way."""
    from p2mr_check.p2mr import branch_hash
    k = lh
    for _ in range(m):
        k = branch_hash(k, bytes(32))
    return validate(k, [b"\x51", b"\xc1" + bytes(32) * m]).ok


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: run_vectors.py <bip-0360/ref-impl/common/tests/data dir>")
    sys.exit(main(sys.argv[1]))
