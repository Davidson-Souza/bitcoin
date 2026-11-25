#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Run a public-capable SHRINCS signet with full mixed-path transaction blocks.

This experimental reference signer is non-constant-time, not a production wallet.
The persistent block key signs STATELESSLY only; each full transaction workload
uses a fresh, disposable stateful key whose entire leaf range is burned first.
Share shrincs-participant.conf, never the private key, RPC cookie, or datadir.
All participants need a node implementing SHRINCS signet authorization.
"""

import argparse
from dataclasses import dataclass
import fcntl
from functools import lru_cache
import hashlib
import importlib.machinery
import importlib.util
import json
import math
import multiprocessing
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "test" / "functional"))

from feature_shrincs import signature_hash  # noqa: E402
from test_framework.authproxy import AuthServiceProxy, JSONRPCException  # noqa: E402
from test_framework.crypto import shrincs as ref  # noqa: E402
from test_framework.messages import (  # noqa: E402
    CBlockHeader, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut,
    from_hex, ser_compact_size, ser_string, ser_string_vector,
)
from test_framework.script import CScript, CScriptOp, OP_2, OP_TRUE  # noqa: E402

_loader = importlib.machinery.SourceFileLoader("signet_miner", str(Path(__file__).with_name("miner")))
_spec = importlib.util.spec_from_loader(_loader.name, _loader)
miner = importlib.util.module_from_spec(_spec)
_loader.exec_module(miner)

MAX_WEIGHT = 4_000_000
BOOTSTRAP_BLOCKS = 100
TREE_DEPTH = 12
LEAF_CAPACITY = 1 << TREE_DEPTH
FEE = 1000
RETARGET_INTERVAL = 2016
TARGET_TIMESPAN = 14 * 24 * 60 * 60
SIGNET_POW_LIMIT = int("00000377ae000000000000000000000000000000000000000000000000000000", 16)
_cache_enabled = False
_worker_secret = None
STOP = threading.Event()


def progress(message):
    print(message, flush=True)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class CandidateAbandoned(Exception):
    """The tip changed or shutdown was requested; never reuse this workload key."""


def check_running():
    if STOP.is_set():
        raise CandidateAbandoned()


def enable_tree_cache():
    """Bound every cache, including the underlying cache inherited by workers."""
    global _cache_enabled
    if not _cache_enabled:
        ref.zeros = lru_cache(maxsize=128)(ref.zeros)
        ref.fxmss_node = lru_cache(maxsize=2 * LEAF_CAPACITY)(ref.fxmss_node)
        ref.xmss_node = lru_cache(maxsize=32768)(ref.xmss_node)
        _cache_enabled = True


def worker_init(secret):
    global _worker_secret
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    enable_tree_cache()
    _worker_secret = secret


def sign_message(digest, counter):
    if counter is not None:
        require(0 <= counter < LEAF_CAPACITY, "Stateful leaf capacity exceeded")
        require(ref.shrincs_sf_leaf_select(_worker_secret[64:66], counter) is not None,
                "Stateful signing must not fall back to stateless")
    signature = ref.shrincs_sign(digest, b"", _worker_secret, counter, None)
    require(signature is not None, "Reference signing failed")
    require((signature[0] == ref.FXMSS_HEIGHT) == (counter is None), "Wrong signature path")
    return signature


def transaction_weight(tx):
    return 3 * len(tx.serialize_without_witness()) + len(tx.serialize())


def block_weight(block):
    return 3 * len(block.serialize(with_witness=False)) + len(block.serialize())


def attach_signature(tx, signature, public):
    tx.wit.vtxinwit = [CTxInWitness()]
    tx.wit.vtxinwit[0].scriptWitness.stack = [signature, public]


def next_spend(previous, index, fee=FEE):
    previous.rehash()
    spent = previous.vout[index]
    require(spent.nValue >= fee, "Spend chain exhausted its funds")
    tx = CTransaction()
    tx.vin = [CTxIn(COutPoint(previous.sha256, index), nSequence=0xfffffffe)]
    tx.vout = [CTxOut(spent.nValue - fee, spent.scriptPubKey)]
    tx.rehash()
    return tx, signature_hash(tx, [spent], 0)


def durable_write(path, contents, mode=0o600):
    """Atomically publish data with permissions set before writing any bytes."""
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf8") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def durable_json(path, value):
    durable_write(path, json.dumps(value, indent=2) + "\n")


def append_metrics(path, value):
    # One bounded record per block; no in-memory history or quadratic rewrites.
    with path.open("a", encoding="utf8") as stream:
        stream.write(json.dumps(value, separators=(",", ":")) + "\n")
        stream.flush()
        os.fsync(stream.fileno())


def load_identity(datadir):
    key_path = datadir / "shrincs-signer-key.json"
    run_path = datadir / "shrincs-run.json"
    chain_exists = (datadir / "signet").exists()
    if run_path.exists():
        run = json.loads(run_path.read_text())
        require(run.get("version") == 1 and run.get("challenge", "").startswith("5220"),
                "Legacy OP_TRUE or incompatible datadir cannot be migrated")
        require(key_path.exists(), "Existing signet is missing its private signer key")
    else:
        require(not chain_exists, "Existing chain has no SHRINCS identity; refusing migration")
        run = None
    enable_tree_cache()
    if key_path.exists():
        descriptor = os.open(key_path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(descriptor, encoding="utf8") as stream:
            metadata = os.fstat(stream.fileno())
            require(stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600,
                    "Signer key must be a regular file with mode 0600")
            key = json.load(stream)
        require(key.get("version") == 1, "Unsupported signer key format")
        seed = bytes.fromhex(key["seed"])
        require(len(seed) == 48, "Invalid signer seed length")
    else:
        require(run is None, "Missing private signer key")
        seed = secrets.token_bytes(48)
        key = None
    # The persistent signer never uses its stateful tree; keep key generation cheap.
    secret, public = ref.shrincs_keygen(seed, bytes([ref.FXMSS_SHAPE_BALANCED, 2]))
    challenge = bytes(CScript([OP_2, hashlib.sha256(public).digest()])).hex()
    identity = {"version": 1, "public_key": public.hex(), "challenge": challenge}
    if key is not None:
        require(all(key.get(field) == value for field, value in identity.items()),
                "Private signer key/public identity mismatch")
    else:
        durable_json(key_path, {**identity, "seed": seed.hex()})
    if run is not None:
        require(all(run.get(field) == value for field, value in identity.items()),
                "Run configuration/private signer challenge mismatch")
        require(isinstance(run.get("bootstrap_start"), int), "Missing bootstrap timestamp")
    else:
        run = {**identity, "bootstrap_start": int(time.time()) - BOOTSTRAP_BLOCKS * 600,
               "resumable": True, "block_signing": "stateless", "transaction_tree_depth": TREE_DEPTH}
        durable_json(run_path, run)
    return secret, public, run


class LocalSignet:
    def __init__(self, args):
        self.args = args
        self.process = None
        self.rpc = None
        self.log = None
        self.lock = None

    def start(self):
        self.args.datadir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = (self.args.datadir / "shrincs-generator.lock").open("a")
        try:
            fcntl.flock(self.lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Another generator owns this datadir") from None
        self.secret, self.public, self.run = load_identity(self.args.datadir)
        check_running()
        self.challenge = self.run["challenge"]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        common = ["signet=1", f"signetchallenge={self.challenge}",
                  "vbparams=shrincs:-1:9223372036854775807", "dnsseed=0", "fixedseeds=0",
                  "[signet]", f"port={self.args.port}"]
        common.extend(f"addnode={peer}" for peer in self.args.addnode)
        durable_write(self.args.datadir / "shrincs-participant.conf", "\n".join(common) + "\n", 0o644)
        signer = common + ["server=1", "daemon=0", "disablewallet=1", "prune=0",
                           f"listen={self.args.listen}", "discover=0", "listenonion=0", "natpmp=0",
                           "rpcbind=127.0.0.1", "rpcallowip=127.0.0.1", f"rpcport={port}",
                           "par=1", "rpcthreads=1"]
        signer.extend(f"bind={address}" for address in self.args.bind)
        if self.args.listen == 0:
            signer.append("connect=0")
        config = self.args.datadir / "shrincs-signer.conf"
        durable_write(config, "\n".join(signer) + "\n")
        self.log = (self.args.datadir / "daemon-console.log").open("ab")
        command = [str(self.args.bitcoind), f"-datadir={self.args.datadir}", f"-conf={config}", "-nosettings"]
        # Own child shutdown: terminal SIGINT must not close RPC before the
        # generator records its final tip and stops the daemon gracefully.
        self.process = subprocess.Popen(command, stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True)
        deadline = time.monotonic() + self.args.startup_timeout
        cookie_path = self.args.datadir / "signet" / ".cookie"
        last_error = None
        while time.monotonic() < deadline:
            check_running()
            require(self.process.poll() is None, f"bitcoind exited; see {self.log.name}")
            try:
                user, password = cookie_path.read_text().strip().split(":", 1)
                url = f"http://{quote(user, safe='')}:{quote(password, safe='')}@127.0.0.1:{port}"
                rpc = AuthServiceProxy(url, timeout=5)
                info = rpc.getblockchaininfo()
                require(info["chain"] == "signet" and info["signet_challenge"] == self.challenge,
                        "Node chain/challenge does not match persistent signer identity")
                self.rpc = AuthServiceProxy(url, timeout=600)
                require(self.rpc.getdeploymentinfo()["deployments"]["shrincs"]["active"],
                        "SHRINCS consensus must be active")
                return
            except (OSError, ValueError, JSONRPCException) as error:
                last_error = error
                STOP.wait(0.1)
        raise RuntimeError(f"RPC startup timed out: {last_error}; see {self.log.name}")

    def stop(self):
        try:
            if self.process is not None and self.process.poll() is None:
                self.process.send_signal(signal.SIGTERM)
                try:
                    self.process.wait(timeout=120)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=10)
                    raise RuntimeError("bitcoind did not shut down gracefully; chain retained for diagnosis")
                require(self.process.returncode == 0, f"bitcoind exited with {self.process.returncode}")
        finally:
            if self.log is not None:
                self.log.close()
            if self.lock is not None:
                self.lock.close()


def block_subsidy(height):
    halvings = height // 210_000
    return 0 if halvings >= 64 else (50 * 100_000_000) >> halvings


def compact_target(target):
    size = (target.bit_length() + 7) // 8
    compact = target << (8 * (3 - size)) if size <= 3 else target >> (8 * (size - 3))
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return (size << 24) | compact


def expanded_target(bits):
    compact = int(bits, 16)
    size = compact >> 24
    word = compact & 0x007fffff
    return word >> (8 * (3 - size)) if size <= 3 else word << (8 * (size - 3))


def next_bits(node, tip):
    height = tip["height"] + 1
    if height % RETARGET_INTERVAL:
        return tip["bits"]
    # At height 2016 the first endpoint is GENESIS (height 0), not height 1.
    first = node.getblockheader(node.getblockhash(height - RETARGET_INTERVAL))
    elapsed = max(TARGET_TIMESPAN // 4, min(tip["time"] - first["time"], TARGET_TIMESPAN * 4))
    target = min(SIGNET_POW_LIMIT, expanded_target(tip["bits"]) * elapsed // TARGET_TIMESPAN)
    return f"{compact_target(target):08x}"


def candidate_timestamp(tip, bootstrap_start, now=None):
    now = int(time.time()) if now is None else int(now)
    height = tip["height"] + 1
    timestamp = bootstrap_start + (height - 1) * 600 if height <= BOOTSTRAP_BLOCKS else now
    timestamp = max(timestamp, tip["mediantime"] + 1)
    return timestamp if timestamp <= now else None


def make_block(previous_hash, height, timestamp, bits, transactions, challenge):
    # Fees are deliberately left unclaimed; the height-derived subsidy is exact.
    template = {"height": height, "version": 0x20000000, "coinbasevalue": block_subsidy(height),
                "previousblockhash": previous_hash, "curtime": timestamp, "mintime": timestamp,
                "bits": bits, "signet_challenge": challenge,
                "transactions": [{"data": tx.serialize().hex()} for tx in transactions]}
    block, _ = miner.decode_psbt(miner.generate_psbt(template, CScript([OP_TRUE])))
    return block


def signet_solution(signature, public):
    return ser_string(b"") + ser_string_vector([signature, public])


def authorized_weight(block, public):
    """Count the full BASE-weight commitment; never sign while planning weight."""
    coinbase = CTransaction(block.vtx[0])
    placeholder = bytes(ref.SHRINCS_SL_SIGNATURE_SIZE)
    coinbase.vout[-1].scriptPubKey += CScriptOp.encode_op_pushdata(
        miner.SIGNET_HEADER + signet_solution(placeholder, public))
    return block_weight(block) + transaction_weight(coinbase) - transaction_weight(block.vtx[0])


@dataclass(frozen=True)
class AuthorizedBlock:
    block: object


def authorize_block(block, secret, public):
    challenge = CScript([OP_2, hashlib.sha256(public).digest()])
    to_sign, to_spend = miner.signet_txs(block, challenge)
    digest = signature_hash(to_sign, [to_spend.vout[0]], 0)
    signature = ref.shrincs_sign(digest, b"", secret, None, None)
    require(signature is not None and len(signature) == ref.SHRINCS_SL_SIGNATURE_SIZE
            and signature[0] == ref.FXMSS_HEIGHT, "Block signer must use one stateless signature")
    block.vtx[0].vout[-1].scriptPubKey += CScriptOp.encode_op_pushdata(
        miner.SIGNET_HEADER + signet_solution(signature, public))
    block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    return AuthorizedBlock(block)


def require_tip(node, previous_hash):
    check_running()
    node._set_conn(None)
    if node.getbestblockhash() != previous_hash:
        raise CandidateAbandoned()


def submit_block(node, authorized, args, bits):
    require(isinstance(authorized, AuthorizedBlock), "Only a genuinely signed candidate may be submitted")
    block = authorized.block
    previous_hash = f"{block.hashPrevBlock:064x}"
    require_tip(node, previous_hash)
    require(f"{block.nBits:08x}" == bits, "Difficulty changed before grinding")
    with subprocess.Popen([str(args.bitcoin_util), "grind", CBlockHeader.serialize(block).hex()],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True) as grinder:
        deadline = time.monotonic() + args.grind_timeout
        try:
            while True:
                require_tip(node, previous_hash)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    progress("Grinding deadline reached; renewing the candidate without changing difficulty")
                    raise CandidateAbandoned()
                try:
                    stdout, stderr = grinder.communicate(timeout=min(0.5, remaining))
                    break
                except subprocess.TimeoutExpired:
                    pass
        finally:
            if grinder.poll() is None:
                grinder.terminate()
                try:
                    grinder.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    grinder.kill()
                    grinder.communicate()
        require(grinder.returncode == 0, f"Proof-of-work grinding failed: {stderr}")
    header = from_hex(CBlockHeader(), stdout.strip())
    block.nNonce = header.nNonce
    block.rehash()
    require(CBlockHeader.serialize(block) == header.serialize(), "Grinder modified fields other than nonce")
    raw = block.serialize()
    require_tip(node, previous_hash)
    result = node.submitblock(raw.hex())
    if result is not None:
        require_tip(node, previous_hash)
        raise RuntimeError(f"Block rejected: {result}")
    if node.getbestblockhash() != block.hash:
        raise CandidateAbandoned()
    actual = node.getblock(block.hash, 2)
    weight = block_weight(block)
    require(actual["weight"] == weight and actual["size"] == len(raw), "RPC serialization metrics mismatch")
    require(actual["nTx"] == len(block.vtx), "RPC transaction count mismatch")
    require(actual["time"] == block.nTime and actual["bits"] == bits, "RPC header metrics mismatch")
    require(actual["merkleroot"] == f"{block.hashMerkleRoot:064x}", "RPC merkle root mismatch")
    signatures = {"stateful": 0, "stateless": 0}
    path_weight = {"stateful": 0, "stateless": 0}
    for tx, decoded in zip(block.vtx, actual["tx"]):
        tx.rehash()
        require(decoded["txid"] == tx.hash and decoded["weight"] == transaction_weight(tx), "RPC transaction mismatch")
        for vin in decoded["vin"]:
            witness = vin.get("txinwitness", [])
            if len(witness) == 2:
                require(len(bytes.fromhex(witness[1])) == 48, "Unexpected SHRINCS public key")
                path = "stateless" if bytes.fromhex(witness[0])[0] == ref.FXMSS_HEIGHT else "stateful"
                signatures[path] += 1
                path_weight[path] += decoded["weight"]
    return {"height": actual["height"], "hash": block.hash, "timestamp": block.nTime,
            "bits": bits, "weight": weight, "size": len(raw), "transactions": len(block.vtx),
            "block_authorization": {"stateless_signatures": 1},
            "signature_counts": signatures, "path_transaction_weight": path_weight}


def mature_coinbase(node, tip):
    # Query the active chain and UTXO set, not process-local or persisted guesses.
    # On a normal run the first candidate is unspent; reorgs/other miners may
    # require scanning older coinbases, with constant memory usage.
    for height in range(tip["height"] - BOOTSTRAP_BLOCKS + 1, 0, -1):
        check_running()
        blockhash = node.getblockhash(height)
        coinbase_id = node.getblock(blockhash, 1)["tx"][0]
        output = node.gettxout(coinbase_id, 0, False)
        if output is not None and output["coinbase"] and output["scriptPubKey"]["hex"] == "51":
            return from_hex(CTransaction(), node.getrawtransaction(coinbase_id, False, blockhash))
    return None


def fill_block(args, node, previous_hash, height, timestamp, bits, coinbase, challenge, signer_public):
    progress(f"Height {height}: generating a fresh depth-{TREE_DEPTH} SHRINCS key")
    enable_tree_cache()
    ref.fxmss_node.cache_clear()
    ref.xmss_node.cache_clear()
    secret, public = ref.shrincs_keygen(secrets.token_bytes(48), bytes([ref.FXMSS_SHAPE_BALANCED, TREE_DEPTH]))
    require_tip(node, previous_hash)
    # This durable reservation is replaced only for a NEW random key. Neither
    # interrupted workloads nor old partial blocks ever recover a signing key.
    durable_json(args.datadir / "shrincs-leaves.json", {
        "height": height, "previous_block": previous_hash, "public_key": public.hex(),
        "tree_depth": TREE_DEPTH, "reserved_start": 0, "reserved_end_exclusive": LEAF_CAPACITY,
        "resumable": False,
    })
    program = CScript([OP_2, hashlib.sha256(public).digest()])
    coinbase.rehash()
    funding = CTransaction()
    funding.vin = [CTxIn(COutPoint(coinbase.sha256, 0), nSequence=0xfffffffe)]
    # Keep the workload valid after halvings, including a zero subsidy. Fees
    # can become zero; amount-zero outputs remain consensus-valid spend chains.
    fee = min(FEE, coinbase.vout[0].nValue // (2 * (LEAF_CAPACITY + 1)))
    amount = (coinbase.vout[0].nValue - fee) // 2
    funding.vout = [CTxOut(amount, program), CTxOut(amount, program)]
    funding.rehash()
    transactions = [funding]
    base_weight = authorized_weight(make_block(previous_hash, height, timestamp, bits, transactions, challenge), signer_public)
    path_weights = {"stateful": 0, "stateless": 0}
    path_counts = {"stateful": 0, "stateless": 0}
    previous = {"stateful": (funding, 0), "stateless": (funding, 1)}
    sizes = {}
    context = multiprocessing.get_context("fork" if "fork" in multiprocessing.get_all_start_methods() else "spawn")
    last_tip_check = time.monotonic()

    def get_signature(result):
        nonlocal last_tip_check
        while True:
            check_running()
            if time.monotonic() - last_tip_check >= 2:
                require_tip(node, previous_hash)
                last_tip_check = time.monotonic()
            try:
                return result.get(timeout=0.2)
            except multiprocessing.TimeoutError:
                pass

    # Pool's context manager terminates and joins workers on cancellation,
    # rather than waiting for every queued stateless signature to finish.
    with context.Pool(args.workers, initializer=worker_init, initargs=(secret,)) as pool:
        probes = []
        for path in path_counts:
            tx, digest = next_spend(*previous[path], fee)
            counter = 0 if path == "stateful" else None
            probes.append((path, tx, pool.apply_async(sign_message, (digest, counter))))
        for path, tx, result in probes:
            attach_signature(tx, get_signature(result), public)
            sizes[path] = transaction_weight(tx)
            path_weights[path] += sizes[path]
            path_counts[path] += 1
            previous[path] = (tx, 0)
            transactions.append(tx)
        pending = []
        while True:
            check_running()
            count_delta = 4 * (len(ser_compact_size(len(transactions) + 2)) - len(ser_compact_size(2)))
            used = base_weight + sum(path_weights.values())
            fitting = [path for path in path_counts if used + sizes[path] + count_delta <= MAX_WEIGHT]
            if not fitting:
                break
            path = min(fitting, key=lambda candidate: path_weights[candidate])
            tx, digest = next_spend(*previous[path], fee)
            counter = path_counts[path] if path == "stateful" else None
            require(counter is None or counter < LEAF_CAPACITY - 1, "No leaf left for the final fit probe")
            pending.append((path, tx, pool.apply_async(sign_message, (digest, counter))))
            path_counts[path] += 1
            path_weights[path] += sizes[path]
            previous[path] = (tx, 0)
            transactions.append(tx)
        progress(f"Height {height}: signing {path_counts['stateful']} stateful and {path_counts['stateless']} stateless transactions with {args.workers} workers")
        smallest = min(sizes, key=sizes.get)
        excluded, digest = next_spend(*previous[smallest], fee)
        counter = path_counts[smallest] if smallest == "stateful" else None
        excluded_result = pool.apply_async(sign_message, (digest, counter))
        for complete, (path, tx, result) in enumerate(pending, 3):
            attach_signature(tx, get_signature(result), public)
            require(transaction_weight(tx) == sizes[path], "Signature size changed during packing")
            if complete % 50 == 0 or complete == sum(path_counts.values()):
                progress(f"Height {height}: signed {complete}/{sum(path_counts.values())}")
        attach_signature(excluded, get_signature(excluded_result), public)
        pool.close()
        pool.join()
    require_tip(node, previous_hash)
    block = make_block(previous_hash, height, timestamp, bits, transactions, challenge)
    weight = authorized_weight(block, signer_public)
    extra_count_weight = 4 * (len(ser_compact_size(len(block.vtx) + 1)) - len(ser_compact_size(len(block.vtx))))
    excluded_weight = transaction_weight(excluded) + extra_count_weight
    require(weight <= MAX_WEIGHT < weight + excluded_weight, "Block is not maximally packed")
    require(all(path_counts.values()), "Full blocks must exercise both signing paths")
    require(abs(path_weights["stateful"] - path_weights["stateless"]) <= 2 * max(sizes.values()),
            "Signing paths are not balanced by weight")
    return block, {"public_key": public.hex(), "unused_weight": MAX_WEIGHT - weight,
                   "next_smallest_signed_transaction_weight": excluded_weight,
                   "stateful_leaves_used": path_counts["stateful"] + int(smallest == "stateful"),
                   "stateful_leaf_capacity": LEAF_CAPACITY,
                   "expected_signature_counts": path_counts}


def wait_for_deadline(deadline):
    return STOP.wait(max(0.0, deadline - time.monotonic()))


def generate(args):
    daemon = LocalSignet(args)
    full_blocks = 0
    report = {"network": "signet", "requested_full_blocks": args.blocks,
              "block_interval": args.block_interval, "workers": args.workers,
              "accepted_full_blocks_this_run": 0, "complete": False,
              "p2p": {"port": args.port, "listen": args.listen, "bind": args.bind, "addnode": args.addnode}}
    try:
        daemon.start()
        node = daemon.rpc
        report.update({"challenge": daemon.challenge, "public_key": daemon.public.hex(),
                       "participant_config": "shrincs-participant.conf", "signer_config": "shrincs-signer.conf"})
        progress(f"SHRINCS signet challenge: {daemon.challenge}")
        progress(f"Share {args.datadir / 'shrincs-participant.conf'}; keep the signer key and RPC cookie private")
        while not STOP.is_set() and (args.blocks is None or full_blocks < args.blocks):
            started = time.monotonic()
            previous_hash = None
            try:
                node._set_conn(None)
                previous_hash = node.getbestblockhash()
                tip = node.getblockheader(previous_hash)
                height = tip["height"] + 1
                timestamp = candidate_timestamp(tip, daemon.run["bootstrap_start"])
                if timestamp is None:
                    # Only consensus-required waiting: never manufacture future
                    # headers when a fast run catches its median-time-past.
                    STOP.wait(0.2)
                    continue
                bits = next_bits(node, tip)
                packing = None
                coinbase = mature_coinbase(node, tip) if height > BOOTSTRAP_BLOCKS else None
                require_tip(node, previous_hash)
                if coinbase is None:
                    block = make_block(previous_hash, height, timestamp, bits, [], daemon.challenge)
                else:
                    block, packing = fill_block(args, node, previous_hash, height, timestamp, bits,
                                                coinbase, daemon.challenge, daemon.public)
                require_tip(node, previous_hash)
                # Work can be slow; bind authorization to the final current
                # header, without ever resigning a stateful transaction.
                final_time = candidate_timestamp(tip, daemon.run["bootstrap_start"])
                if final_time is None:
                    raise CandidateAbandoned()
                block.nTime = final_time
                expected_weight = authorized_weight(block, daemon.public)
                signed = authorize_block(block, daemon.secret, daemon.public)
                require(block_weight(block) == expected_weight <= MAX_WEIGHT, "Authorization weight mismatch")
                metrics = submit_block(node, signed, args, bits)
                require(metrics["height"] == height, "RPC height mismatch")
                if packing is not None:
                    require(metrics["signature_counts"] == packing.pop("expected_signature_counts"), "RPC signature counts mismatch")
                    metrics.update(packing)
                    full_blocks += 1
                    progress(f"Height {height}: accepted {block.hash}, weight {metrics['weight']}/{MAX_WEIGHT}, {metrics['signature_counts']}")
                elif height % 10 == 0:
                    progress(f"Funding/bootstrap: height {height}, bits={bits}")
                append_metrics(args.datadir / "shrincs-blocks.jsonl", metrics)
                report.update({"tip": block.hash, "height": height, "last_block": metrics,
                               "accepted_full_blocks_this_run": full_blocks})
                durable_json(args.datadir / "shrincs-report.json", report)
                if args.blocks is not None and full_blocks >= args.blocks:
                    break
                if height > BOOTSTRAP_BLOCKS:
                    wait_for_deadline(started + args.block_interval)
            except CandidateAbandoned:
                if not STOP.is_set():
                    progress("Candidate became stale; discarding its disposable workload key")
            except JSONRPCException:
                # A reorg can invalidate a height/block lookup in the middle
                # of funding discovery. Only changed-tip failures are stale.
                node._set_conn(None)
                if previous_hash is None or node.getbestblockhash() == previous_hash:
                    raise
                progress("Chain changed during RPC lookup; rebuilding from the active tip")
        report["complete"] = args.blocks is not None and full_blocks >= args.blocks
        report["stopped"] = STOP.is_set()
        node._set_conn(None)
        tip_hash = node.getbestblockhash()
        report.update({"tip": tip_hash, "height": node.getblockheader(tip_hash)["height"]})
        durable_json(args.datadir / "shrincs-report.json", report)
    except CandidateAbandoned:
        # Shutdown during startup, before RPC is available.
        require(STOP.is_set(), "Unexpected candidate cancellation during startup")
    finally:
        daemon.stop()
    progress(f"Stopped signet gracefully. Chain and reports retained in {args.datadir}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bitcoind", type=Path, default=ROOT / "build" / "bin" / "bitcoind")
    parser.add_argument("--bitcoin-util", type=Path, default=ROOT / "build" / "bin" / "bitcoin-util")
    parser.add_argument("--datadir", type=Path, required=True, help="New or previously generated SHRINCS datadir; legacy OP_TRUE chains are refused")
    parser.add_argument("--blocks", type=int, help="Positive number of full dual-path blocks this run (default: continuous)")
    parser.add_argument("--block-interval", type=float, default=600, help="Target wall-clock seconds per full block, including construction; 0 means no deliberate waiting")
    parser.add_argument("--workers", type=int, choices=range(1, 5), default=4, help="Reference signing processes (1..4)")
    parser.add_argument("--port", type=int, default=38333, help="Public P2P port (default: 38333)")
    parser.add_argument("--bind", action="append", default=[], help="P2P bind address, repeatable (default: all interfaces)")
    parser.add_argument("--addnode", action="append", default=[], help="Explicit P2P peer, repeatable; no automatic seed peers")
    parser.add_argument("--listen", type=int, choices=(0, 1), default=1, help="Listen for public peers; use 0 for isolated checks")
    parser.add_argument("--startup-timeout", type=int, default=60)
    parser.add_argument("--grind-timeout", type=int, default=120)
    args = parser.parse_args()
    if args.blocks is not None and args.blocks <= 0:
        parser.error("--blocks must be positive; omit it for continuous generation")
    if not math.isfinite(args.block_interval) or args.block_interval < 0:
        parser.error("--block-interval must be finite and nonnegative")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be 1..65535")
    if args.startup_timeout <= 0 or args.grind_timeout <= 0:
        parser.error("Timeouts must be positive")
    if any(not value or any(character in value for character in "\r\n#\x00") for value in args.bind + args.addnode):
        parser.error("P2P addresses must be nonempty single-line configuration values")
    if args.listen == 0 and (args.bind or args.addnode):
        parser.error("--listen=0 isolation cannot be combined with --bind or --addnode")
    args.datadir = args.datadir.absolute()
    for name in ("bitcoind", "bitcoin_util"):
        binary = getattr(args, name).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f"Executable not found: {binary}")
        setattr(args, name, binary)
    STOP.clear()
    previous_handlers = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        previous_handlers[signum] = signal.signal(signum, lambda _signum, _frame: STOP.set())
    try:
        generate(args)
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)


if __name__ == "__main__":
    main()
