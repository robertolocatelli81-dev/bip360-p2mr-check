# bip360-p2mr-check

An independent reading of [BIP 360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (Pay-to-Merkle-Root,
Draft), written from the text of the specification at bitcoin/bips 8a959f1 (read 2026-12-06), before reading the code
of its reference implementation: leaf and branch hashes, the Merkle root and the control blocks of a script tree, the
scriptPubKey and the bech32m address (segwit v2), and the P2MR validation steps up to script execution. It does not
execute scripts and does not check signatures.

## Measured

`tests/run_vectors.py` runs the three vector files of `bip-0360/ref-impl/common/tests/data` (bitcoin/bips 8a959f1)
and asserts every outcome: 0 disagreements on the construction vectors and on the valid spends; of the 10 invalid
spends, 8 fail at the P2MR layer for the expected reason and 2 need signature and sighash checks, which this reading
does not implement. The CI fetches the vectors at that commit and checks their SHA-256 instead of copying them here:
the vector files carry no license statement of their own.

## License

Apache-2.0 (LICENSE). BIP 360 is by its authors (see its header), licensed BSD-3-Clause.
