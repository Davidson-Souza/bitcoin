#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Require one real stateless SHRINCS signature for a native v2 signet challenge.

The independent Python oracle signs BIP325's virtual transaction, not a real
transaction spend. No wallet, activation override, or transaction workload is
needed. All deterministic secrets below are public test material.
"""

from copy import deepcopy
import importlib.machinery
import importlib.util
from pathlib import Path
import subprocess

from feature_shrincs import sha256, signature_hash
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.crypto import shrincs as ref
from test_framework.messages import CBlockHeader, from_hex, ser_string, ser_string_vector
from test_framework.script import CScript, OP_2
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class SignetShrincsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.chain = "signet"
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.secret, self.public = ref.shrincs_keygen(bytes(range(48)), bytes([1, 2]))
        self.challenge = CScript([OP_2, sha256(self.public)])
        self.extra_args = [[
            f"-signetchallenge={self.challenge.hex()}",
            "-prune=550", "-par=1", "-rpcthreads=1",
        ] for _ in range(self.num_nodes)]

    def setup_network(self):
        # Submit independently: neither acceptance nor rejection may depend on
        # the other node's relay or cached validation result.
        self.setup_nodes()

    def skip_test_if_missing_module(self):
        self.skip_if_no_bitcoin_util()

    def grind(self, block):
        result = subprocess.run([
            self.options.bitcoinutil, "grind", CBlockHeader.serialize(block).hex(),
        ], check=True, capture_output=True, text=True, timeout=120)
        header = from_hex(CBlockHeader(), result.stdout.strip())
        block.nNonce = header.nNonce
        block.rehash()
        return block

    def finish(self, block, stack):
        solution = ser_string(b"") + ser_string_vector(stack)
        return self.miner.finish_block(
            deepcopy(block), solution, f"{self.options.bitcoinutil} grind")

    def submit(self, block, *, valid=False):
        for node in self.nodes:
            tip = node.getbestblockhash()
            assert_equal(node.submitblock(block.serialize().hex()), None if valid else "bad-signet-blksig")
            assert_equal(node.getbestblockhash(), block.hash if valid else tip)

    def digest(self, block, challenge=None):
        # signet_txs adds the empty SIGNET_HEADER push to a coinbase copy. This
        # is precisely the merkle root after the node clears the solution.
        to_sign, to_spend = self.miner.signet_txs(block, self.challenge if challenge is None else challenge)
        return signature_hash(to_sign, [to_spend.vout[0]], 0)

    def run_test(self):
        loader = importlib.machinery.SourceFileLoader(
            "signet_miner", str(Path(self.config["environment"]["SRCDIR"]) / "contrib" / "signet" / "miner"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        self.miner = importlib.util.module_from_spec(spec)
        loader.exec_module(self.miner)

        node = self.nodes[0]
        for peer in self.nodes:
            assert_equal(peer.getblockchaininfo()["signet_challenge"], self.challenge.hex())
        assert_equal(len(self.public), 48)
        assert_equal(bytes(self.challenge[:2]), b"\x52\x20")
        tip = node.getbestblockhash()
        header = node.getblockheader(tip)
        block = create_block(int(tip, 16), create_coinbase(1), header["time"] + 1)
        block.nBits = int(header["bits"], 16)
        add_witness_commitment(block)
        # The miner appends serialized pushes to raw script bytes.
        block.vtx[0].vout[-1].scriptPubKey = bytes(block.vtx[0].vout[-1].scriptPubKey)

        self.log.info("Unknown-witness anyone-can-spend behavior must not authorize signet blocks")
        # Before SCRIPT_VERIFY_SHRINCS was included in the signet flags, this
        # native v2 challenge accepted a block with no solution whatsoever.
        self.submit(self.grind(deepcopy(block)))
        self.submit(self.finish(block, []))

        digest = self.digest(block)
        signature = ref.shrincs_sign(digest, b"", self.secret, None, None)
        assert_equal(signature[0], ref.FXMSS_HEIGHT)  # stateless path, no leaf state
        assert ref.shrincs_verify(digest, signature, b"", self.public)

        self.log.info("Missing signatures, malformed keys, and corrupt signatures fail")
        corrupt = bytearray(signature)
        corrupt[-1] ^= 1
        for stack in [
            [b"", self.public],
            [signature],
            [signature, self.public[:-1]],
            [signature, self.public + b"\x00"],
            [bytes(corrupt), self.public],
            [signature, self.public, b"extra"],
        ]:
            self.submit(self.finish(block, stack))

        self.log.info("Even a valid signature under a different key fails the challenge hash commitment")
        other_secret, other_public = ref.shrincs_keygen(bytes(reversed(range(48))), bytes([1, 2]))
        assert sha256(other_public) != sha256(self.public)
        other_signature = ref.shrincs_sign(digest, b"", other_secret, None, None)
        assert ref.shrincs_verify(digest, other_signature, b"", other_public)
        self.submit(self.finish(block, [other_signature, other_public]))
        assert self.digest(block, CScript([OP_2, sha256(other_public)])) != digest

        self.log.info("Authorization binds block time and merkle-committed transaction contents")
        changed_time = deepcopy(block)
        changed_time.nTime += 1
        assert self.digest(changed_time) != digest
        self.submit(self.finish(changed_time, [signature, self.public]))
        changed_transaction = deepcopy(block)
        # Lowering the reward is otherwise valid and changes the coinbase txid.
        # Rebuild the header root in finish_block; rejection must not be for a
        # stale root or witness commitment (coinbase wtxid is defined as zero).
        changed_transaction.vtx[0].vout[0].nValue -= 1
        assert self.digest(changed_transaction) != digest
        self.submit(self.finish(changed_transaction, [signature, self.public]))

        self.log.info("A single authorized signature accepts; proof-of-work nonce is not signed")
        changed_nonce = deepcopy(block)
        changed_nonce.nNonce ^= 0xffffffff
        assert_equal(self.digest(changed_nonce), digest)
        authorized = self.finish(changed_nonce, [signature, self.public])
        # Although serialized as a virtual witness, the solution is stored in
        # the coinbase scriptPubKey and therefore pays full base-data weight.
        base_delta = len(authorized.serialize(with_witness=False)) - len(block.serialize(with_witness=False))
        assert base_delta > len(signature) + len(self.public)
        assert_equal(len(authorized.serialize()) - len(block.serialize()), base_delta)
        assert_equal(authorized.get_weight() - block.get_weight(), 4 * base_delta)
        self.submit(authorized, valid=True)
        for peer in self.nodes:
            assert_equal(peer.getblockcount(), 1)
            assert_equal(peer.getblock(authorized.hash)["weight"], authorized.get_weight())


if __name__ == "__main__":
    SignetShrincsTest(__file__).main()
