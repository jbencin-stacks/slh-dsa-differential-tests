# Copyright (C) 2026 Stacks Open Internet Foundation
# SPDX-License-Identifier: GPL-3.0-or-later

"""One-shot Python SLH-DSA adapter for the differential suite."""

import hashlib
import json
import sys

import slhdsa
import slhdsa.lowlevel.parameters
import slhdsa.lowlevel.slhdsa
import slhdsa.slhdsa


class Coins:
    """Test-only randomness source that hands out the queued octet strings once, in order."""

    def __init__(self):
        self.queue = []

    def __call__(self, length):
        if not self.queue:
            raise RuntimeError("the library drew randomness that the request did not supply")
        chunk = self.queue.pop(0)
        if len(chunk) != length:
            raise ValueError(f"the library drew {length} bytes where the request supplies {len(chunk)}")
        return chunk


# The library draws key seeds and addrnd from secrets.token_bytes and takes neither as an argument.
library_rng = slhdsa.lowlevel.slhdsa.token_bytes
coins = slhdsa.lowlevel.slhdsa.token_bytes = Coins()
# The library asks for n bytes at a time, so a request cannot give it randomness of another length.
FIXED_LENGTH = {"unsupported": "randomness of another length"}


def own_randomness(call):
    """Run one library call with the library's own random source in place of the queued octets."""
    slhdsa.lowlevel.slhdsa.token_bytes = library_rng
    try:
        return call()
    finally:
        slhdsa.lowlevel.slhdsa.token_bytes = coins

# Pre-hash functions in the library's own OID table, with the XOF output lengths of FIPS 205 section 10.2.2.
PRE_HASHES = {
    "SHA2-256": (hashlib.sha256, lambda data: hashlib.sha256(data).digest()),
    "SHA2-512": (hashlib.sha512, lambda data: hashlib.sha512(data).digest()),
    "SHAKE-128": (hashlib.shake_128, lambda data: hashlib.shake_128(data).digest(32)),
    "SHAKE-256": (hashlib.shake_256, lambda data: hashlib.shake_256(data).digest(64)),
}


def default_pre_hash(par):
    """The pre-hash that sign_hash and verify_hash select when the caller names none."""
    if par.n == 16:
        return "SHAKE-128" if isinstance(par, slhdsa.lowlevel.parameters.ShakeParameter) else "SHA2-256"
    return "SHAKE-256" if isinstance(par, slhdsa.lowlevel.parameters.ShakeParameter) else "SHA2-512"


def pre_hash(par, name):
    """Map a NIST pre-hash name to the library's prehash argument. Raises KeyError for functions it lacks."""
    function, digest = PRE_HASHES[name]
    if name == default_pre_hash(par):
        return None
    oid = slhdsa.slhdsa.HASH_ALGORITHM_OID_PREFIX + bytes([slhdsa.slhdsa.HASH_ALGORITHMS_OID_BY_FUNCTION[function]])
    return lambda data: oid + digest(data)


def keygen(par, encoded):
    """Derive the key pair. The library's key generation draws SK.seed, SK.prf and PK.seed, in that order."""
    seed = bytes.fromhex(encoded)
    if len(seed) != 3 * par.n:
        raise ValueError("seed must be 3n bytes")
    coins.queue = [seed[i * par.n:(i + 1) * par.n] for i in range(3)]
    sk, _ = slhdsa.lowlevel.slhdsa.keygen(par)
    return slhdsa.SecretKey(sk, par)


def secret_key(par, request):
    """Derive the key pair from SK.seed || SK.prf || PK.seed, or import an encoded secret key."""
    if ("seed" in request) == ("sk" in request):
        raise ValueError("expected exactly one of seed and sk")
    if "seed" in request:
        return keygen(par, request["seed"])
    try:
        return slhdsa.SecretKey.from_digest(bytes.fromhex(request["sk"]), par)
    except slhdsa.SLHDSAKeyException as error:
        if str(error) in ("Wrong digest length", "Invalid secret key"):
            return None
        raise


def run(par, request):
    """Use the public SecretKey and PublicKey API with raw binary messages and contexts."""
    if request["op"] == "keygen":
        if "seed" not in request:
            sk = own_randomness(lambda: slhdsa.KeyPair.gen(par)).sec
        elif len(request["seed"]) != 6 * par.n:
            return FIXED_LENGTH
        else:
            sk = keygen(par, request["seed"])
        return {"pk": sk.pubkey.digest().hex(), "sk": sk.digest().hex()}
    message = bytes.fromhex(request["message"])
    context = bytes.fromhex(request.get("context", ""))
    internal = request.get("interface") == "internal"
    if internal and context:
        raise ValueError("the internal interface takes no context")
    hashed = "ph" in request
    if hashed:
        try:
            prehash = pre_hash(par, request["ph"])
        except KeyError:
            return {"unsupported": "pre-hash function"}
    if request["op"] == "sign":
        sk = secret_key(par, request)
        if sk is None:
            return None
        own = "rng" in request
        if own and (request["rng"] != "library" or "rnd" in request):
            raise ValueError('expected rng "library" without rnd')
        randomize = own or "rnd" in request
        if "rnd" in request:
            if len(request["rnd"]) != 2 * par.n:
                return FIXED_LENGTH
            coins.queue = [bytes.fromhex(request["rnd"])]

        def sign():
            if internal:
                return sk.sign(message, randomize)
            if hashed:
                return sk.sign_hash(message, randomize, context, prehash)
            return sk.sign_pure(message, randomize, context)

        try:
            sig = own_randomness(sign) if own else sign()
        except ValueError as error:
            if len(context) > 255 and str(error) == "Context too long":
                coins.queue = []
                return None
            raise
        if coins.queue:
            raise RuntimeError("hedged signing did not draw the supplied randomness")
        return {"pk": sk.pubkey.digest().hex(), "sk": sk.digest().hex(), "sig": sig.hex()}
    if request["op"] == "verify":
        sig = bytes.fromhex(request["sig"])
        try:
            pk = slhdsa.PublicKey.from_digest(bytes.fromhex(request["pk"]), par)
            if internal:
                return pk.verify(message, sig)
            if hashed:
                return pk.verify_hash(message, sig, context, prehash)
            return pk.verify_pure(message, sig, context)
        except ValueError as error:
            if len(context) > 255 and str(error) == "Context too long":
                return False
            raise
        except slhdsa.SLHDSAKeyException as error:
            if str(error) == "Wrong digest length":
                return False
            raise
    raise ValueError(f"Unknown operation {request['op']}")


if __name__ == "__main__":
    # "SLH-DSA-SHA2-128s" names the library parameter object sha2_128s.
    par = getattr(slhdsa.lowlevel.parameters, sys.argv[1].removeprefix("SLH-DSA-").lower().replace("-", "_"))
    json.dump([run(par, r) for r in json.load(sys.stdin)], sys.stdout)
