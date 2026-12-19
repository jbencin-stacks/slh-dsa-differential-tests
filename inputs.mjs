// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Parameter sets and seeded input generation shared by the test runner and the campaign audit.
import assert from 'node:assert/strict';
import fc from 'fast-check';

// FIPS 205 Table 2. hp is h', the height of one XMSS tree. Lengths are in octets.
const rows = {
  '128s': { n: 16, h: 63, d: 7, hp: 9, a: 12, k: 14, sig: 7856 },
  '128f': { n: 16, h: 66, d: 22, hp: 3, a: 6, k: 33, sig: 17088 },
  '192s': { n: 24, h: 63, d: 7, hp: 9, a: 14, k: 17, sig: 16224 },
  '192f': { n: 24, h: 66, d: 22, hp: 3, a: 8, k: 33, sig: 35664 },
  '256s': { n: 32, h: 64, d: 8, hp: 8, a: 14, k: 22, sig: 29792 },
  '256f': { n: 32, h: 68, d: 17, hp: 4, a: 9, k: 35, sig: 49856 },
};

/** The twelve parameter sets by their FIPS 205 names, such as SLH-DSA-SHA2-128s. */
export const sets = {};
for (const [row, params] of Object.entries(rows)) {
  for (const family of ['SHA2', 'SHAKE']) {
    const { n, h, d, a, k, sig } = params;
    // WOTS+ signs 2n message digits and 3 checksum digits with lg w = 4.
    const wots = 2 * n + 3;
    assert.equal((1 + k * (a + 1) + h + d * wots) * n, sig, `signature length of ${family}-${row}`);
    sets[`SLH-DSA-${family}-${row}`] = { ...params, family, wots, seed: 3 * n, pk: 2 * n, sk: 4 * n };
  }
}

/** Pre-hash functions of HashSLH-DSA in NIST ACVP spelling, with the names node:crypto gives them. */
export const preHashes = {
  'SHA2-224': 'sha224', 'SHA2-256': 'sha256', 'SHA2-384': 'sha384', 'SHA2-512': 'sha512',
  'SHA2-512/224': 'sha512-224', 'SHA2-512/256': 'sha512-256',
  'SHA3-224': 'sha3-224', 'SHA3-256': 'sha3-256', 'SHA3-384': 'sha3-384', 'SHA3-512': 'sha3-512',
  'SHAKE-128': 'shake128', 'SHAKE-256': 'shake256',
};

/** Encode raw bytes for the adapter protocol. */
export const hex = bytes => Buffer.from(bytes).toString('hex');

/** Byte ranges of the signature components R, SIG_FORS and SIG_HT (FIPS 205 Figure 17). */
export function signatureLayout(set) {
  const { n, a, k, sig } = sets[set];
  const fors = k * (a + 1) * n;
  return { r: [0, n], fors: [n, n + fors], ht: [n + fors, sig] };
}

/** Name the signature component that holds a byte offset, to localize a differing or altered byte. */
export function signatureRegion(set, offset) {
  const { n, a, hp, wots, sig } = sets[set];
  const { fors, ht } = signatureLayout(set);
  if (offset < 0 || offset >= sig) return 'outside the signature';
  if (offset < n) return 'R';
  if (offset < fors[1]) {
    const tree = Math.floor((offset - fors[0]) / ((a + 1) * n));
    const within = (offset - fors[0]) % ((a + 1) * n);
    return `SIG_FORS tree ${tree} ${within < n ? 'secret value' : 'authentication path'}`;
  }
  const layer = Math.floor((offset - ht[0]) / ((wots + hp) * n));
  const within = (offset - ht[0]) % ((wots + hp) * n);
  return `SIG_HT layer ${layer} ${within < wots * n ? 'WOTS+ signature' : 'authentication path'}`;
}

/**
 * Lengths of M' that put the end of a hash input on a block or padding boundary.
 * M' follows a fixed prefix in both hashes that read it: PRF_msg and H_msg (FIPS 205 section 11).
 */
export function hashBoundaries(set) {
  const { n, family } = sets[set];
  // Prefix lengths before M'. SHAKE256(SK.prf || opt_rand || M') and SHAKE256(R || PK.seed || PK.root || M').
  let block = 136, prefixes = [2 * n, 3 * n], tails = [-1, 0, 1];
  if (family === 'SHA2') {
    // SHA-256 for n = 16 and SHA-512 otherwise. HMAC puts one key block and opt_rand before M'.
    block = n === 16 ? 64 : 128;
    prefixes = [block + n, 3 * n];
    // Merkle-Damgard padding adds 0x80 and a length of block / 8 octets.
    const padding = 1 + block / 8;
    tails = [-padding - 1, -padding, -padding + 1, -1, 0, 1];
  }
  const lengths = new Set();
  for (const prefix of prefixes) {
    for (let blocks = 1; blocks <= 4; blocks++) {
      for (const tail of tails) {
        const length = blocks * block + tail - prefix;
        // M' has at least the two framing octets of the external interface.
        if (length >= 2) lengths.add(length);
      }
    }
  }
  return [...lengths].sort((x, y) => x - y);
}

/** Cut or cyclically extend bytes to an exact length. */
function resize(bytes, length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = bytes.length ? bytes[i % bytes.length] : 0;
  return out;
}

/** Property inputs for one FIPS 205 parameter set. All octet strings are hex. */
export function caseInputs(set) {
  const { n } = sets[set];
  const exactly = length => fc.uint8Array({ minLength: length, maxLength: length });
  const filled = length => fc.constantFrom(0x00, 0xff).map(byte => new Uint8Array(length).fill(byte));
  // SK.seed || SK.prf || PK.seed. The structured seeds make the three parts equal or constant.
  const seed = fc.oneof(
    { weight: 8, arbitrary: exactly(3 * n) },
    { weight: 1, arbitrary: exactly(n).map(part => resize(part, 3 * n)) },
    { weight: 1, arbitrary: filled(3 * n) },
  );
  const rnd = fc.oneof({ weight: 9, arbitrary: exactly(n) }, { weight: 1, arbitrary: filled(n) });
  const context = fc.oneof(
    { weight: 3, arbitrary: fc.constant(new Uint8Array()) },
    { weight: 3, arbitrary: fc.uint8Array({ maxLength: 255 }) },
    { weight: 2, arbitrary: fc.constantFrom(1, 2, 254, 255).chain(exactly) },
  );
  return fc.record({
    seed, rnd, context,
    body: fc.uint8Array({ maxLength: 4096 }),
    // Half of the messages are sized so that M' ends on a hash block or padding boundary.
    boundary: fc.option(fc.constantFrom(...hashBoundaries(set)), { nil: null }),
    bit: fc.nat(),
    // Each case adds one signature outside pure SLH-DSA: HashSLH-DSA or the internal interface.
    variant: fc.constantFrom('prehash', 'internal'),
    ph: fc.constantFrom(...Object.keys(preHashes)),
    variantHedged: fc.boolean(),
  }).map(({ seed, rnd, context, body, boundary, ...rest }) => {
    const length = boundary === null ? -1 : boundary - 2 - context.length;
    const message = length < 0 ? body : resize(body, length);
    return { seed: hex(seed), rnd: hex(rnd), message: hex(message), context: hex(context), ...rest };
  });
}

/** Regenerate the exact fast-check input stream for one campaign shard. */
export function generatedCases(set, runs, seed) {
  const cases = [];
  fc.assert(fc.property(caseInputs(set), input => { cases.push(input); }), { numRuns: runs, seed });
  assert.equal(cases.length, runs);
  return cases;
}
