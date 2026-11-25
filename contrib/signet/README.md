Contents
========
This directory contains tools related to Signet, both for running a Signet yourself and for using one.

shrincs.py
==========

Run a custom signet requiring one SHRINCS signature to authorize each block,
with nearly weight-limit blocks of real stateful and stateless transaction
spends. **Every participant must build this branch**, including its signet
verification change. Older nodes treat the v2 challenge as unknown and do not
enforce its signature. This remains experimental cryptographic software, not a
production network or wallet.

From the repository root, rebuild before starting a new network:

```sh
cmake -S . -B build -DENABLE_WALLET=OFF -DBUILD_GUI=OFF -DBUILD_UTIL=ON
cmake --build build --parallel 2
python3 contrib/signet/shrincs.py \
  --datadir /absolute/path/shrincs-public \
  --block-interval 600 --port 38333
```

The default is continuous generation until SIGINT or SIGTERM. Run the same
command and datadir to resume. `--blocks N` instead stops after N additional
full blocks in this invocation. Old `OP_TRUE` datadirs cannot be migrated:
changing the challenge defines a different network.

`--block-interval SECONDS` accepts finite nonnegative values. It targets the
wall-clock duration of each full-block generation cycle, including construction,
signing and grinding. Zero means no deliberate waiting. If work already exceeds
the target, the next cycle starts immediately. The initial 100 maturity blocks
are backdated and generated without interval delays, but are also signed.
After bootstrap, timestamps follow wall time and median-time-past requirements.
Normal signet retargets and subsidy halvings apply; difficulty is **not frozen**.
Fast generation can therefore increase difficulty at later retargets.

The challenge is `OP_2 PUSH32 SHA256(public_key)`. Its BIP325 virtual witness is
exactly `[signature, public_key]`. The persistent block-authority key uses only
stateless signatures, avoiding finite leaf capacity or rollback-sensitive
state for continuous block signing. Its private seed is saved atomically with
mode `0600` in `shrincs-signer-key.json`. Back it up securely. Loss prevents
further block authorization; disclosure lets another party authorize blocks.

P2P listens by default on `--port` (38333). Use repeatable `--bind ADDRESS` to
restrict interfaces and `--addnode HOST:PORT` for explicit peers. Open/forward
only the chosen P2P port for participants. No automatic seed peers are used.
RPC remains cookie-authenticated on localhost at a dynamically chosen port;
never expose RPC or share the datadir/cookie/private key. `--listen=0` disables
listening and outbound peer connections for isolated checks.

Share only `shrincs-participant.conf` and a reachable signer/peer address.
On another machine, with a separate datadir and this branch's rebuilt daemon:

```sh
mkdir -p /absolute/path/participant
build/bin/bitcoind -datadir=/absolute/path/participant \
  -conf=/absolute/path/shared/shrincs-participant.conf \
  -addnode=SIGNER_HOST:38333
```

The exported participant config contains the challenge and transaction
activation settings, not the private key or RPC credentials. It does not
advertise a hostname automatically. The signer config is regenerated at each
start. Do not start a second daemon on its datadir while the generator runs.

Each full block uses a separate disposable transaction key and two spend chains,
balancing stateful/stateless transaction weight approximately equally. Stateful
leaves are durably reserved before signing and never reused. These workload
secrets are not saved: generated transaction funds are not recoverable wallet
funds. The block-authority signature is accounted for at full coinbase base
weight, not witness-discounted weight. Packing signs an additional smallest-path
transaction to prove it cannot fit; no junk padding is used.

`--workers` accepts 1..4 signing processes (default four). Reference signing is
CPU-intensive and non-constant-time. Only message-independent trees are cached,
not signatures. `--bitcoind`, `--bitcoin-util`, `--startup-timeout`, and
`--grind-timeout` customize binaries and deadlines. Expired grinding attempts
are discarded without relaxing proof of work. Stale candidates are discarded
with their disposable workload keys.

Retained artifacts include:

* `signet/`: blocks and chainstate.
* `shrincs-signer-key.json`: **private** persistent block signer seed.
* `shrincs-participant.conf`: shareable network configuration.
* `shrincs-signer.conf`: local daemon settings.
* `shrincs-run.json`: stable public identity and bootstrap metadata.
* `shrincs-report.json`: bounded latest-run/tip snapshot.
* `shrincs-blocks.jsonl`: append-only accepted-block metrics.
* `shrincs-leaves.json`: latest reserved disposable stateful-key range.
* `daemon-console.log`: daemon diagnostics.

SIGINT/SIGTERM interrupts delays and cancels pending workload signing, then
stops the owned daemon gracefully. Full-chain verification is not repeated on
every continuous iteration. To inspect a stopped chain, start its daemon using
`-datadir=... -conf=/absolute/path/shrincs-signer.conf`; use the matching config
with `bitcoin-cli` to run `verifychain 4 0`.

getcoins.py
===========

A script to call a faucet to get Signet coins.

Syntax: `getcoins.py [-h|--help] [-c|--cmd=<bitcoin-cli path>] [-f|--faucet=<faucet URL>] [-a|--addr=<signet bech32 address>] [-p|--password=<faucet password>] [--] [<bitcoin-cli args>]`

* `--cmd` lets you customize the bitcoin-cli path. By default it will look for it in the PATH
* `--faucet` lets you specify which faucet to use; the faucet is assumed to be compatible with https://github.com/kallewoof/bitcoin-faucet
* `--addr` lets you specify a Signet address; by default, the address must be a bech32 address. This and `--cmd` above complement each other (i.e. you do not need `bitcoin-cli` if you use `--addr`)
* `--password` lets you specify a faucet password; this is handy if you are in a classroom and set up your own faucet for your students; (above faucet does not limit by IP when password is enabled)

If using the default network, invoking the script with no arguments should be sufficient under normal
circumstances, but if multiple people are behind the same IP address, the faucet will by default only
accept one claim per day. See `--password` above.

miner
=====

You will first need to pick a difficulty target. Since signet chains are primarily protected by a signature rather than proof of work, there is no need to spend as much energy as possible mining, however you may wish to choose to spend more time than the absolute minimum. The calibrate subcommand can be used to pick a target appropriate for your hardware, eg:

    MINER="./contrib/signet/miner"
    GRIND="./build/bin/bitcoin-util grind"
    $MINER calibrate --grind-cmd="$GRIND"
    nbits=1e00f403 for 25s average mining time

It defaults to estimating an nbits value resulting in 25s average time to find a block, but the --seconds parameter can be used to pick a different target, or the --nbits parameter can be used to estimate how long it will take for a given difficulty.

To mine the first block in your custom chain, you can run:

    CLI="./build/bin/bitcoin-cli -conf=mysignet.conf"
    ADDR=$($CLI -signet getnewaddress)
    NBITS=1e00f403
    $MINER --cli="$CLI" generate --grind-cmd="$GRIND" --address="$ADDR" --nbits=$NBITS

This will mine a single block with a backdated timestamp designed to allow 100 blocks to be mined as quickly as possible, so that it is possible to do transactions.

Adding the --ongoing parameter will then cause the signet miner to create blocks indefinitely. It will pick the time between blocks so that difficulty is adjusted to match the provided --nbits value.

    $MINER --cli="$CLI" generate --grind-cmd="$GRIND" --address="$ADDR" --nbits=$NBITS --ongoing

Other options
-------------

The --debug and --quiet options are available to control how noisy the signet miner's output is. Note that the --debug, --quiet and --cli parameters must all appear before the subcommand (generate, calibrate, etc) if used.

Instead of specifying --ongoing, you can specify --max-blocks=N to mine N blocks and stop.

The --set-block-time option is available to manually move timestamps forward or backward (subject to the rules that blocktime must be greater than mediantime, and dates can't be more than two hours in the future). It can only be used when mining a single block (ie, not when using --ongoing or --max-blocks greater than 1).

Instead of using a single address, a ranged descriptor may be provided via the --descriptor parameter, with the reward for the block at height H being sent to the H'th address generated from the descriptor.

Instead of calculating a specific nbits value, --min-nbits can be specified instead, in which case the minimum signet difficulty will be targeted. Signet's minimum difficulty corresponds to --nbits=1e0377ae.

By default, the signet miner mines blocks at fixed intervals with minimal variation. If you want blocks to appear more randomly, as they do in mainnet, specify the --poisson option.

Using the --multiminer parameter allows mining to be distributed amongst multiple miners. For example, if you have 3 miners and want to share blocks between them, specify --multiminer=1/3 on one, --multiminer=2/3 on another, and --multiminer=3/3 on the last one. If you want one to do 10% of blocks and two others to do 45% each, --multiminer=1-10/100 on the first, and --multiminer=11-55 and --multiminer=56-100 on the others. Note that which miner mines which block is determined by the previous block hash, so occasional runs of one miner doing many blocks in a row is to be expected.

When --multiminer is used, if a miner is down and does not mine a block within five minutes of when it is due, the other miners will automatically act as redundant backups ensuring the chain does not halt. The --backup-delay parameter can be used to change how long a given miner waits, allowing one to be the primary backup (after five minutes) and another to be the secondary backup (after six minutes, eg).

The --standby-delay parameter can be used to make a backup miner that only mines if a block doesn't arrive on time. This can be combined with --multiminer if desired. Setting --standby-delay also prevents the first block from being mined immediately.

Advanced usage
--------------

The process generate follows internally is to get a block template, convert that into a PSBT, sign the PSBT, move the signature from the signed PSBT into the block template's coinbase, grind proof of work for the block, and then submit the block to the network.

These steps can instead be done explicitly:

    $CLI -signet getblocktemplate '{"rules": ["signet","segwit"]}' |
      $MINER --cli="$CLI" genpsbt --address="$ADDR" |
      $CLI -signet -stdin walletprocesspsbt |
      jq -r .psbt |
      $MINER --cli="$CLI" solvepsbt --grind-cmd="$GRIND" |
      $CLI -signet -stdin submitblock

This is intended to allow you to replace part of the pipeline for further experimentation (eg, to sign the block with a hardware wallet).

