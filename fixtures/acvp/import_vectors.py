# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""Regenerate the offline SLH-DSA fixtures from the pinned NIST ACVP sample sets."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.request import urlopen

REVISION = "c719d09ba78c58c8a2083f0967c23fafb2e088bc"
BASE = f"https://raw.githubusercontent.com/usnistgov/ACVP-Server/{REVISION}/gen-val/json-files"
HERE = Path(__file__).parent


def groups(source, dataset, filename):
    """Load NIST groups indexed by their upstream identifiers, from a local copy or the pinned revision."""
    if source:
        text = (Path(source) / dataset / f"{filename}.json").read_bytes()
    else:
        with urlopen(f"{BASE}/{dataset}/{filename}.json") as response:
            text = response.read()
    return {g["tgId"]: g for g in json.loads(text)["testGroups"]}


def paired(source, dataset, answers_file):
    """Pair each prompt with its published answer by group and case ID."""
    results = groups(source, dataset, answers_file)
    for gid, group in groups(source, dataset, "prompt").items():
        answers = {t["tcId"]: t for t in results[gid]["tests"]}
        yield group, [(t, answers.pop(t["tcId"])) for t in group["tests"]]
        if answers:
            raise ValueError(f"{dataset} tgId {gid} has answers without prompts")


def framing(group, test):
    """Translate NIST's interface and pre-hash selectors into the adapter protocol's request fields."""
    if group["signatureInterface"] == "internal":
        return "internal", {"message": test["message"].lower(), "interface": "internal"}
    fields = {"message": test["message"].lower(), "context": test["context"].lower()}
    if group["preHash"] == "pure":
        return "pure", fields
    return "prehash", {**fields, "ph": test["hashAlg"]}


def keygen(source):
    """Seeds for slh_keygen_internal with the expected encoded keys."""
    for group, tests in paired(source, "SLH-DSA-keyGen-FIPS205", "expectedResults"):
        yield {"set": group["parameterSet"], "tgId": group["tgId"], "tests": [
            {"tcId": t["tcId"], "seed": (t["skSeed"] + t["skPrf"] + t["pkSeed"]).lower(),
             "pk": a["pk"].lower(), "sk": a["sk"].lower()} for t, a in tests]}


def siggen(source):
    """Signing requests on an encoded secret key. The expected signature is stored as its SHA-256 digest."""
    for group, tests in paired(source, "SLH-DSA-sigGen-FIPS205", "expectedResults"):
        cases = []
        for t, a in tests:
            mode, fields = framing(group, t)
            request = {"op": "sign", "sk": t["sk"].lower(), **fields}
            if not group["deterministic"]:
                request["rnd"] = t["additionalRandomness"].lower()
            signature = bytes.fromhex(a["signature"])
            cases.append({"tcId": t["tcId"], "request": request, "sigLength": len(signature),
                          "sigSHA256": hashlib.sha256(signature).hexdigest()})
        yield {"set": group["parameterSet"], "tgId": group["tgId"], "mode": mode,
               "deterministic": group["deterministic"], "tests": cases}


def sigver(source):
    """Verification requests with NIST's verdict and its stated reason."""
    # Only the internal projection names the defect that each rejected case carries.
    for group, tests in paired(source, "SLH-DSA-sigVer-FIPS205", "internalProjection"):
        cases = []
        for t, a in tests:
            mode, fields = framing(group, t)
            request = {"op": "verify", "pk": t["pk"].lower(), "sig": t["signature"].lower(), **fields}
            cases.append({"tcId": t["tcId"], "request": request, "expected": a["testPassed"],
                          "reason": a["reason"]})
        yield {"set": group["parameterSet"], "tgId": group["tgId"], "mode": mode, "tests": cases}


def dump(fixtures):
    """Write one test case per line so a revision bump is a readable diff."""
    def compact(value):
        return json.dumps(value, separators=(",", ":"))
    groups = []
    for group in fixtures:
        header = compact({key: value for key, value in group.items() if key != "tests"})
        cases = ",\n".join(compact(test) for test in group["tests"])
        groups.append(f'{header[:-1]},"tests":[\n{cases}\n]}}')
    return ("[\n" + ",\n".join(groups) + "\n]\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", help="directory holding a local copy of the three NIST json-files folders")
    args = parser.parse_args()
    (HERE / "keygen.json").write_bytes(dump(keygen(args.source)))
    (HERE / "siggen.json").write_bytes(dump(siggen(args.source)))
    # Whole signatures make this file about 30 MB.
    (HERE / "sigver.json").write_bytes(dump(sigver(args.source)))
