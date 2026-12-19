# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Run the differential suite in reproducible shards and checkpoint successful results."""

import argparse
import concurrent.futures
import fcntl
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SETS = tuple(f"SLH-DSA-{family}-{size}{speed}"
             for size in (128, 192, 256) for speed in "sf" for family in ("SHA2", "SHAKE"))


def run_shard(output, name, seed, runs, skip):
    """Save the complete test log; return the input digest only after a successful exit."""
    log = output / f"{name}-{seed}.log"
    # Each shard runs its adapters one at a time. The campaign runs many shards at once instead.
    cmd = ["node", "suite.mjs", "--no-vectors", "--no-fixed", "--jobs", "1", "--set", name, "--runs", str(runs), f"--seed={seed}"]
    for backend in skip:
        cmd += ["--skip", backend]
    with log.open("w") as stream:
        result = subprocess.run(cmd, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(f"Shard failed. See {log}. Replay with {' '.join(cmd)}")
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"set"')]
    if len(rows) != 1 or (rows[0]["set"], rows[0]["seed"], rows[0]["passed"]) != (name, seed, runs):
        raise ValueError(f"Incomplete shard result in {log}")
    return rows[0]


def main():
    """Resume the selected campaign and append one verified result per finished shard."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, required=True, help="first signed 32-bit shard seed")
    parser.add_argument("--shards", type=int, default=10, help="shards per parameter set")
    parser.add_argument("--runs", type=int, default=100, help="cases per shard")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 1, help="shards to run at once")
    parser.add_argument("--set", action="append", default=[], dest="sets", metavar="NAME",
                        help="a parameter set name or a part of one, such as 128f or SHAKE; may repeat")
    parser.add_argument("--skip", action="append", default=[], metavar="BACKEND", help="leave a backend out; may repeat")
    args = parser.parse_args()
    if min(args.runs, args.shards, args.jobs) < 1:
        parser.error("--runs, --jobs and --shards must be positive")
    if not -(2**31) <= args.seed <= 2**31 - args.shards:
        parser.error("shard seeds must fit in signed 32-bit integers")
    patterns = [pattern.lower() for pattern in args.sets] or [""]
    selected = [name for name in SETS if any(pattern in name.lower() for pattern in patterns)]
    if not selected:
        parser.error("--set matches no parameter set")
    output = ROOT / "runs" / f"{args.seed}-{args.shards}x{args.runs}"
    output.mkdir(parents=True, exist_ok=True)
    jobs = [(name, args.seed + i) for i in range(args.shards) for name in selected]
    with (output / "completed.jsonl").open("a+") as ledger:
        fcntl.flock(ledger, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger.seek(0)
        rows = [json.loads(line) for line in ledger]
        done = {(r["set"], r["seed"]) for r in rows}
        if len(done) != len(rows) or any(r["passed"] != args.runs or r["set"] not in SETS for r in rows):
            raise ValueError(f"Unexpected checkpoint data in {ledger.name}")
        todo = [job for job in jobs if job not in done]
        print(f"Campaign {output}: {len(jobs) - len(todo)} of {len(jobs)} shards complete", flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futures = [pool.submit(run_shard, output, name, seed, args.runs, args.skip) for name, seed in todo]
            try:
                for future in concurrent.futures.as_completed(futures):
                    row = future.result()
                    print(json.dumps(row), file=ledger, flush=True)
                    print(f"{row['set']} seed {row['seed']}: {row['passed']} passed", flush=True)
            finally:
                for future in futures:
                    future.cancel()


if __name__ == "__main__":
    main()
