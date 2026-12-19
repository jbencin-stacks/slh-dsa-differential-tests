# slh-dsa-differential-tests

Compare six implementations of the **twelve SLH-DSA parameter sets**, two of them Rust crates, using NIST's published test vectors, hand-picked edge cases, and generated inputs. Every implementation signs and verifies every case, and signatures must be byte-identical across all of them. [FIPS 205](https://doi.org/10.6028/NIST.FIPS.205)

The suite checks that signing and verification are correct and interoperable. It does not replace an audit: it says nothing about side channels, memory safety, or key handling.

## Results

**No deviations found.** In the default run on all twelve parameter sets, every implementation reproduced NIST's keys and signatures byte for byte, gave NIST's verdict on every verification vector, and agreed with the others on every fixed and generated case. A campaign of **6,800 more generated cases** across the twelve sets also found none. The self-test detects all ten planted defects.

The run did surface differences in behavior that FIPS 205 leaves to the implementation. None of them changes a signature or a verdict on well-formed input.

| Behavior | Implementations |
| ---- | ---- |
| **Secret key with a wrong `PK.root`.** The last `n` bytes of an encoded secret key repeat the public root. | `fips205` and Python `slh-dsa` recompute the root on import and refuse the key. RustCrypto `slh-dsa`, noble, CIRCL, and OpenSSL sign with it, and their signatures are byte-identical to each other but verify under no public key. |
| **Wrong-length public key or signature in verification.** | noble throws a `RangeError`. The other five return `false`. The adapter maps the exception to a rejection. |
| **Weak pre-hash in HashSLH-DSA.** | noble refuses a pre-hash function whose collision strength is below the parameter set's, such as SHA-256 with a 192-bit set. `fips205`, CIRCL, and Python `slh-dsa` accept any function they implement. |
| **Wrong-length signing randomness.** Not a suite case: found in the source and confirmed with a separate program. | RustCrypto `SigningKey::try_sign_with_context` panics when `opt_rand` is not `n` bytes, although it returns a `Result`. The adapter checks the length first. |

## Cross-library coverage

| Signature kind | Coverage per case |
| ---- | ---- |
| Pure SLH-DSA, deterministic | **6 signers × 6 verifiers**, from the same key seed, message, and context |
| Pure SLH-DSA, hedged | **6 signers × 6 verifiers**, with `n` more bytes of shared signing randomness |
| Internal interface (`slh_sign_internal`) | **5 signers × 5 verifiers**. CIRCL does not export it |
| HashSLH-DSA (pre-hash) | **6 signers × 6 verifiers** for each of the 12 pre-hash functions. See the note below |

The counts are libraries. RustCrypto `slh-dsa` runs as two backends, one per API surface, so a run reports 7 backends.

For example, OpenSSL verifies RustCrypto `slh-dsa` signatures, and RustCrypto verifies OpenSSL signatures. The suite first requires byte-identical signatures from all signers. Every verifier then checks one copy of the agreed bytes.

**HashSLH-DSA through the internal interface.** RustCrypto and OpenSSL have no HashSLH-DSA interface, Python `slh-dsa` implements four of the twelve pre-hash functions, and noble refuses weak ones. For those requests the suite builds `M' = 0x01 || len(ctx) || ctx || OID || PH(M)` itself and the library signs or verifies it through its internal interface. `fips205` and CIRCL always use their own HashSLH-DSA code, so they check the suite's framing in every case. The run summary counts these requests per implementation.

## Implementations tested

All six derive keys from seeds, sign deterministically, sign with caller-supplied randomness, and verify.

| Language | Implementation | Internal interface | HashSLH-DSA |
| ---- | ---- | ---- | ---- |
| Rust | RustCrypto `slh-dsa` 0.2.0 | Yes | No |
| Rust | RustCrypto `slh-dsa` 0.2.0 through the `signature` traits | Yes | No |
| Rust | `fips205` 0.5.0 | Yes, with the `acvp-internal` feature | 12 pre-hash functions |
| JavaScript | `@noble/post-quantum` 0.8.0 | Yes | 12, limited by its strength policy |
| Go | Cloudflare CIRCL 1.6.5 | No | 12 pre-hash functions |
| Python | `slh-dsa` 0.2.5 | Yes | SHA2-256, SHA2-512, SHAKE-128, SHAKE-256 |
| C | OpenSSL libcrypto 3.5+ (EVP) | Yes | No |

The parameter sets are `SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`.

**Two RustCrypto backends.** `rustcrypto` calls the methods that take a context and optional randomness. `rustcrypto-traits` generates keys with `SigningKey::new` and a scripted random source, and signs and verifies empty-context cases through `MultipartSigner`, `RandomizedMultipartSigner`, and `MultipartVerifier` with the message split into three parts. A caller that uses the `signature` traits reaches different code than one that uses the inherent methods, and both must produce the same bytes.

**Not included.** Bouncy Castle needs a JDK, which the development machine lacks. Rust crates that wrap PQClean or the SPHINCS+ reference code implement the round-3 submission, whose signatures differ from FIPS 205.

## Run locally

On Linux or macOS, install the following prerequisites.

- **Toolchains.** Node 20.19+ with npm, the [pinned Rust toolchain](rust-toolchain.toml), Go 1.25+, and Python 3.9+ with venv and pip.
- **Native dependencies.** A C11 compiler, pkg-config, and development packages for OpenSSL 3.5+ and json-c. Check with `pkg-config --modversion libcrypto json-c`.

```sh
npm ci
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
npm run build
npm test
```

The default run checks every NIST vector, the fixed cases, and **4 generated cases per parameter set**. SLH-DSA signing is slow, and the `s` sets cost 10 to 20 times as much as the `f` sets. On a 16-thread desktop CPU the full run takes about 24 minutes, and `npm test -- --set f` takes about 2 minutes. A single SHAKE signature of an `s` set takes seconds in every implementation tested.

Select parameter sets with `--set`, which takes a full name or a part of one and may repeat. This example runs 200 repeatable cases for the two 128f sets.

```sh
npm test -- --set 128f --runs 200 --seed 205
```

| Option | Meaning |
| ---- | ---- |
| `--set NAME` | A parameter set, or a part of a name that selects several: `SLH-DSA-SHA2-128s`, `128f`, `SHAKE`, `f`. |
| `--runs N` | Generated cases per parameter set. The default is 4, and 0 runs none. |
| `--seed N` | Signed 32-bit seed for the generated cases. The default is random and is printed. |
| `--jobs N` | Adapter processes to run at once. The default is the number of CPU threads. |
| `--no-vectors` | Skip the NIST vectors, for runs that only add generated cases. |
| `--no-fixed` | Skip the limits and the fixed cases. |
| `--skip BACKEND` | Leave out `rustcrypto`, `rustcrypto-traits`, `fips205`, `noble`, `circl`, `slhdsa-py`, or `openssl`. May repeat. |
| `--candidate PATH` | Add an implementation. See [Add an implementation](#add-an-implementation). |

To run without a backend you cannot build, skip it by name. The result lines report the reduced backend count. This example runs without OpenSSL.

```sh
npm run build:rust && npm run build:go
npm test -- --skip openssl
```

## What gets checked

A **deviation** is any answer that differs from a published value, from a logically fixed verdict, or from another implementation. The suite prints each one as it finds it, keeps going, lists them all at the end, and exits with status 1. When implementations disagree on a signature, the report names the first differing byte and the signature component that holds it, such as `SIG_FORS tree 3 authentication path`.

- **Keys and signatures.** Compare encoded public keys, secret keys, and signatures byte for byte, and check their FIPS 205 lengths.
- **Both key paths.** Deterministic signing derives the key from `SK.seed || SK.prf || PK.seed`. The other signatures import the encoded secret key, so both routes into each library are compared.
- **Hedged signing.** All six accept the `n` bytes of randomness from the case. Supplying `PK.seed` as the randomness must reproduce the deterministic signature, and any other value must not.
- **Invalid inputs.** Every verifier must reject a changed message, context, or key, and a changed bit in each of the three signature components `R`, `SIG_FORS`, and `SIG_HT`. It must also reject keys and signatures that are truncated or extended by one byte or by `n` bytes, and an empty signature.
- **Domain separation.** A pure signature must not verify as HashSLH-DSA, and a HashSLH-DSA or internal-interface signature must not verify as pure. Moving a byte from the message into the context must not verify. A pure signature must verify through the internal interface when given `M' = 0x00 || len(ctx) || ctx || M`.
- **Limits.** Signing and verification accept a 255-byte context and must reject a 256-byte one. Signing must refuse a secret key that is empty, one byte short, or one byte long.

### NIST vectors

Each parameter set runs **104 offline cases** against NIST's published answers, 1,248 in total.

| Operation | Cases per set | Expected result | Libraries |
| ---- | ---- | ---- | ---- |
| Key generation | 10 | Exact public and secret key bytes | 6 |
| Pure signing | 14 | Exact signature bytes: 7 deterministic, 7 with NIST's randomness | 6 |
| Internal-interface signing | 14 | Exact signature bytes: 7 deterministic, 7 with NIST's randomness | 5 |
| HashSLH-DSA signing | 24 | Exact signature bytes: each of the 12 pre-hash functions, deterministic and with NIST's randomness | 6 |
| Verification of the signing vectors | 52 | Accept each published signature | 6, or 5 for the internal interface |
| Pure verification | 14 | 2 accept, 12 reject | 6 |
| Internal-interface verification | 14 | 2 accept, 12 reject | 5 |
| HashSLH-DSA verification | 14 | 2 accept, 12 reject | 6 |

The rejected verification cases are NIST's: a modified message, a modified `R`, `SIG_FORS`, or `SIG_HT`, and a signature that is one byte too short or too long. Messages are up to 8,192 bytes and contexts up to 255 bytes.

<details>
<summary>Vector source and regeneration</summary>

- [NIST fixtures](fixtures/acvp) hold every case of the three SLH-DSA sample sets at the pinned ACVP revision. Failures report the implementation, parameter set, operation, group ID, case ID, and NIST's reason. [Key generation source](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-keyGen-FIPS205) · [Signing source](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigGen-FIPS205) · [Verification source](https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-sigVer-FIPS205)
- **Signing answers are stored as digests.** `siggen.json` keeps the SHA-256 digest and length of each expected signature in place of its 8 to 50 kB. A backend that reproduces the digest has reproduced NIST's bytes, and those bytes then go to every verifier.
- **Verification inputs are large.** `sigver.json` holds whole signatures, about 30 MB of JSON, one case per line.
- **Wycheproof** publishes no SLH-DSA vectors as of December 2026.

Regenerate the fixtures with the importer. It downloads about 140 MB.

```sh
python3 fixtures/acvp/import_vectors.py
```

</details>

### Fixed cases

Each parameter set runs up to nine fixed cases, with the same checks as a generated case.

- **Boundary inputs.** An all-zero seed with an empty message and context, an all-`0xff` seed with a 255-byte context, and a patterned seed with a 70,000-byte message, which does not fit a 16-bit length.
- **Extreme indices.** The position of a signature in the hypertree and its FORS leaves come from the message digest, so random inputs reach the first or last leaf of a tree only by chance. The suite computes `PRF_msg` and `H_msg` itself and searches for messages that sign at the first and the last leaf of the bottom XMSS tree, of the layer-1 XMSS tree, and of a FORS tree. Each signature must begin with the `R` that the suite computed. [Source](targets.mjs)

### Generated cases

Each case draws a key seed, message, context, signing randomness, and a bit position from a seeded [fast-check](https://fast-check.dev) generator. [Source](inputs.mjs)

- **Three signatures.** Deterministic pure, hedged pure, and one of HashSLH-DSA with a random pre-hash function or the internal interface, deterministic or hedged.
- **Up to 26 verification probes** per implementation: the valid signatures and the invalid inputs and domain-separation checks listed above.
- **Hash boundaries.** Half of the messages are sized so that `M'` ends within one byte of a block or padding boundary of `PRF_msg` or `H_msg`: SHA-256 or SHA-512 blocks for the SHA2 sets, and the SHAKE256 rate for the SHAKE sets. The rest are up to 4,096 bytes.
- **Contexts and seeds.** Contexts are empty, random up to 255 bytes, or exactly 1, 2, 254, or 255 bytes. One seed in five is structured: three equal parts, all zero, or all `0xff`.

## Larger campaigns

**Resumable campaign.** Run shards of generated cases for each parameter set, several shards at a time. Repeat the command with the same checkout and adapters to resume from the checkpoints in `runs/`. Use a new seed after changing implementations.

```sh
npm run campaign -- --seed 205000000 --shards 10 --runs 100 --jobs 16
```

`--set` and `--skip` work as they do for `npm test`. A campaign runs only generated cases.

**Audit the inputs.** Regenerate each shard, verify its recorded SHA-256 digest, and count distinct signing inputs.

```sh
npm run audit -- runs/205000000-10x100/completed.jsonl
```

**Campaign on record.** Three campaigns ran on 2026-12-19 with all seven backends, sized by signing cost. Every shard passed, and the audit matched all 120 input digests. Each case compares three signatures across the implementations, 20,400 in total.

| Parameter sets | Command arguments | Cases per set | Wall time, 16 threads |
| ---- | ---- | ---- | ---- |
| The six `f` sets | `--seed 205000000 --shards 10 --runs 100 --set f` | 1,000 | 68 minutes |
| `128s`, SHA2 and SHAKE | `--seed 205100000 --shards 10 --runs 20 --set 128s` | 200 | 36 minutes |
| `192s` and `256s`, SHA2 and SHAKE | `--seed 205200000 --shards 10 --runs 10 --set 192s --set 256s` | 100 | 61 minutes |

The `runs/` directory is not committed. The seeds reproduce the inputs.

## Replay a failure

Each failing case prints a command that replays it alone on every implementation.

```sh
npm test -- --no-vectors --set SLH-DSA-SHA2-128f --case '{"seed":"…","message":"…",…}'
```

To minimize a failing input, add `--shrink`. fast-check then runs one case at a time, shrinks the first failure, and prints a `--seed` and `--path` that reproduce it with the pinned generator. Shrinking an `s` set takes a long time.

```sh
npm test -- --no-vectors --shrink --set 128f --runs 100 --seed 205
```

## Self-test

A harness that never fails proves little. The self-test adds a [deliberately wrong backend](scripts/faulty_adapter.mjs) and requires the suite to report each of ten planted defects, and to blame only that backend. The defects include a flipped signature bit on one message length in five, ignored signing randomness, a verifier that accepts trailing bytes, and a 256-byte context that is accepted.

```sh
npm run selftest
```

## Add an implementation

Pass an adapter executable to test it alongside the built-in implementations.

```sh
npm test -- --candidate /path/to/adapter
```

<details>
<summary>Adapter protocol</summary>

The executable receives one argument, the parameter set name, such as `SLH-DSA-SHA2-128s`. Read a JSON array from stdin and write one answer per request, in order, as a JSON array on stdout. Encode bytes as lowercase hex.

| `op` | Input fields | Answer |
| ---- | ---- | ---- |
| `keygen` | `seed` | `{pk, sk}` |
| `sign` | `seed` or `sk`, `message`, `context`, optional `rnd`, `ph`, `interface` | `{pk, sk, sig}`. Return `null` for a context over 255 bytes or a secret key that the library refuses. |
| `verify` | `pk`, `sig`, `message`, `context`, optional `ph`, `interface` | JSON boolean for acceptance or rejection. |

- **`seed`** is `SK.seed || SK.prf || PK.seed`, `3n` bytes. **`sk`** is the encoded secret key, `4n` bytes.
- **`rnd`** is `n` bytes of signing randomness (`addrnd`). Without it, signing is deterministic.
- **`ph`** names a pre-hash function and selects HashSLH-DSA: `SHA2-224`, `SHA2-256`, `SHA2-384`, `SHA2-512`, `SHA2-512/224`, `SHA2-512/256`, `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE-128`, or `SHAKE-256`.
- **`interface: "internal"`** selects `slh_sign_internal` and `slh_verify_internal`. `message` is then `M'`, and there is no `context`.
- **Unsupported requests.** Answer `{"unsupported": "reason"}` for a `ph` or `interface` that the library lacks. The suite leaves that answer out of the comparison and counts it in the summary. Pure SLH-DSA requests must be answered.

On an unexpected error, write diagnostics to stderr and exit nonzero. The suite then reruns each request of that batch alone and reports the ones that fail.

</details>
