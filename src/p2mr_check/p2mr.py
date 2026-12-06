# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""An independent reading of BIP 360 (Pay-to-Merkle-Root), written from the text of the specification only
(bitcoin/bips master 8a959f1, read 2026-12-06), not from its reference implementation.

Covers: the leaf and branch hashes, the Merkle root and the control blocks of a script tree, the scriptPubKey and the
bech32m address (segwit v2), and the P2MR part of script validation up to the point where the leaf script would be
executed (BIP 360 "Script Validation"). It does not execute scripts and does not check signatures."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union

LEAF_TAPSCRIPT = 0xC0
MAX_DEPTH = 128               # "m is an integer between 0 and 128, inclusive"
ANNEX_TAG = 0x50


class P2MRError(ValueError):
    """A rule of BIP 360 that the input breaks; the message names it."""


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def check_leaf_version(v: int) -> None:
    """BIP 341: a leaf version is even (its low bit is the control byte's parity bit) and not 0x50 (the annex tag)."""
    if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= 0xFF:
        raise P2MRError("leaf version: an integer 0..255")
    if v & 1:
        raise P2MRError("leaf version must be even")
    if v == ANNEX_TAG:
        raise P2MRError("leaf version 0x50 is the annex tag")


def leaf_hash(script: bytes, leaf_version: int = LEAF_TAPSCRIPT) -> bytes:
    check_leaf_version(leaf_version)
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def branch_hash(a: bytes, b: bytes) -> bytes:
    """Children sorted lexicographically (BIP 341)."""
    return tagged_hash("TapBranch", a + b if a < b else b + a)


Tree = Union[dict, list]


@dataclass(frozen=True)
class Construction:
    leaf_hashes: List[bytes]           # in leaf-id order
    merkle_root: bytes
    control_blocks: List[bytes]        # in leaf-id order
    script_pubkey: bytes
    address: str


def _walk(tree: Tree, depth: int, leaves: Dict[int, Tuple[bytes, int, bytes]]) -> Tuple[bytes, List[Tuple[int, List[bytes]]]]:
    """(node hash, [(leaf id, Merkle path from the leaf up)]) of a BIP 341 test-vector tree: a dict is a leaf
    {id, script, leafVersion}, a list of two is a branch."""
    if depth > MAX_DEPTH:
        raise P2MRError(f"script tree deeper than {MAX_DEPTH}")
    if isinstance(tree, dict):
        try:
            lid, script, ver = tree["id"], bytes.fromhex(tree["script"]), tree["leafVersion"]
        except (KeyError, TypeError, ValueError) as e:
            raise P2MRError(f"leaf: {e}") from None
        if lid in leaves:
            raise P2MRError(f"duplicate leaf id {lid}")
        h = leaf_hash(script, ver)
        leaves[lid] = (h, ver, script)
        return h, [(lid, [])]
    if isinstance(tree, list) and len(tree) == 2:
        ha, pa = _walk(tree[0], depth + 1, leaves)
        hb, pb = _walk(tree[1], depth + 1, leaves)
        return branch_hash(ha, hb), [(i, p + [hb]) for i, p in pa] + [(i, p + [ha]) for i, p in pb]
    raise P2MRError("script tree node: a leaf object or a list of exactly two nodes")


def construct(script_tree: Optional[Tree], internal_pubkey: Optional[str] = None, hrp: str = "bc") -> Construction:
    if internal_pubkey is not None:
        raise P2MRError("P2MR has no internal key")
    if script_tree is None or script_tree == []:
        raise P2MRError("P2MR requires a script tree with at least one leaf")
    leaves: Dict[int, Tuple[bytes, int, bytes]] = {}
    root, paths = _walk(script_tree, 0, leaves)
    order = sorted(leaves)
    path_of = dict(paths)
    cbs = [bytes([leaves[i][1] | 1]) + b"".join(path_of[i]) for i in order]
    spk = bytes([0x52, 0x20]) + root
    return Construction([leaves[i][0] for i in order], root, cbs, spk, segwit_address(hrp, 2, root))


# ── validation (BIP 360 "Script Validation"), up to script execution ───────────────────────────────────────────
@dataclass(frozen=True)
class Outcome:
    ok: bool                 # False: the spend fails; True: it succeeds, or goes on to script execution
    reason: str
    execute: bool = False    # True: the leaf script must now be executed (BIP 342 for 0xC0)
    leaf_version: Optional[int] = None
    script: Optional[bytes] = None
    stack: Tuple[bytes, ...] = ()
    annex: Optional[bytes] = None
    depth: Optional[int] = None


def validate(q: bytes, witness: Sequence[bytes], *, require_parity_bit: bool = True) -> Outcome:
    """The steps of BIP 360 in order. require_parity_bit: the text says the low bit of c[0] "is unused and must be 1"
    without a "Fail if" step; True reads "must" as a failure (the choice is reported by this function's caller)."""
    if len(q) != 32:
        return Outcome(False, "witness program is not 32 bytes")
    w = list(witness)
    if len(w) < 2:
        return Outcome(False, "witness stack has fewer than two elements")
    if len(w) == 2 and len(w[-1]) > 0 and w[-1][0] == ANNEX_TAG:
        return Outcome(False, "two elements and the last one starts with 0x50")
    annex = None
    if len(w) >= 3 and len(w[-1]) > 0 and w[-1][0] == ANNEX_TAG:
        annex = w.pop()
    if len(w) < 2:
        return Outcome(False, "fewer than two elements after the annex")
    s, c = w[-2], w[-1]
    if len(c) < 1 or (len(c) - 1) % 32 or (len(c) - 1) // 32 > MAX_DEPTH:
        return Outcome(False, "control block length is not 1 + 32m with 0 <= m <= 128")
    m = (len(c) - 1) // 32
    if require_parity_bit and not c[0] & 1:
        return Outcome(False, "low bit of the control byte is not 1")
    v = c[0] & 0xFE
    k = tagged_hash("TapLeaf", bytes([v]) + compact_size(len(s)) + s)
    for j in range(m):
        e = c[1 + 32 * j:33 + 32 * j]
        k = tagged_hash("TapBranch", k + e if k < e else e + k)
    if k != q:
        return Outcome(False, "Merkle root does not match the witness program")
    if m == 0:
        return Outcome(True, "depth zero: succeeds without executing the script", False, v, s, tuple(w[:-2]), annex, 0)
    return Outcome(True, "execute the leaf script", True, v, s, tuple(w[:-2]), annex, m)


# ── bech32m (BIP 350), from the BIP 173 / 350 text ──────────────────────────────────────────────────────────────
CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3


def _polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (b >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int) -> List[int]:
    acc = bits = 0
    out = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits:
        out.append((acc << (tobits - bits)) & maxv)
    return out


def segwit_address(hrp: str, version: int, program: bytes) -> str:
    data = [version] + _convertbits(program, 8, 5)
    pm = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ BECH32M_CONST
    return hrp + "1" + "".join(CHARSET[d] for d in data + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])
