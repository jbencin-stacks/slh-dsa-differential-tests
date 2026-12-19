// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// One-shot JSON adapter for @noble/post-quantum SLH-DSA. It runs as a child process like the
// native adapters so that the suite can run many batches in parallel.
import { readFileSync } from 'node:fs';
import { sha224, sha256, sha384, sha512, sha512_224, sha512_256 } from '@noble/hashes/sha2.js';
import { sha3_224, sha3_256, sha3_384, sha3_512, shake128_32, shake256_64 } from '@noble/hashes/sha3.js';
import * as slhDsa from '@noble/post-quantum/slh-dsa.js';

// NIST pre-hash names. The SHAKE entries carry the 256-bit and 512-bit outputs of FIPS 205 section 10.2.2.
const hashes = {
  'SHA2-224': sha224, 'SHA2-256': sha256, 'SHA2-384': sha384, 'SHA2-512': sha512,
  'SHA2-512/224': sha512_224, 'SHA2-512/256': sha512_256,
  'SHA3-224': sha3_224, 'SHA3-256': sha3_256, 'SHA3-384': sha3_384, 'SHA3-512': sha3_512,
  'SHAKE-128': shake128_32, 'SHAKE-256': shake256_64,
};
const unhex = encoded => Uint8Array.from(Buffer.from(encoded, 'hex'));
const hex = bytes => Buffer.from(bytes).toString('hex');
/** noble reports misuse by throwing. Only these messages stand for an ordinary rejection. */
const rejected = (error, ...prefixes) => error instanceof RangeError && prefixes.some(prefix => error.message.startsWith(prefix));

function run(scheme, r) {
  if (r.op === 'keygen') {
    try {
      // keygen takes SK.seed || SK.prf || PK.seed. Without a seed it draws one itself.
      const { publicKey, secretKey } = r.seed === undefined ? scheme.keygen() : scheme.keygen(unhex(r.seed));
      return { pk: hex(publicKey), sk: hex(secretKey) };
    } catch (error) {
      if (r.seed !== undefined && r.seed.length !== 2 * scheme.lengths.seed && rejected(error, '"seed" expected')) return null;
      throw error;
    }
  }
  const message = unhex(r.message);
  const context = unhex(r.context ?? '');
  let signer = scheme;
  const opts = { context };
  if (r.interface === 'internal') {
    if (context.length) throw Error('the internal interface takes no context');
    signer = scheme.internal;
    delete opts.context;
  } else if (r.ph !== undefined) {
    if (!Object.hasOwn(hashes, r.ph)) return { unsupported: 'pre-hash function' };
    try {
      signer = scheme.prehash(hashes[r.ph]);
    } catch (error) {
      // noble refuses a pre-hash whose collision strength is below the parameter set's.
      if (error.message.startsWith('Pre-hash security strength too low')) return { unsupported: 'pre-hash strength policy' };
      throw error;
    }
  }
  if (r.op === 'sign') {
    if ((r.seed === undefined) === (r.sk === undefined)) throw Error('expected exactly one of seed and sk');
    try {
      // noble has no import step: an encoded secret key is used as is.
      const secretKey = r.seed !== undefined ? scheme.keygen(unhex(r.seed)).secretKey : unhex(r.sk);
      const publicKey = scheme.getPublicKey(secretKey);
      if (r.rng !== undefined && (r.rng !== 'library' || r.rnd !== undefined)) throw Error('expected rng "library" without rnd');
      // noble draws addrnd itself unless the caller supplies it, or turns it off with false.
      if (r.rng === undefined) opts.extraEntropy = r.rnd !== undefined ? unhex(r.rnd) : false;
      const signature = signer.sign(message, secretKey, opts);
      return { pk: hex(publicKey), sk: hex(secretKey), sig: hex(signature) };
    } catch (error) {
      if (r.rnd !== undefined && r.rnd.length !== 2 * scheme.lengths.signRand && rejected(error, 'expected Uint8Array of length')) return null;
      if (context.length > 255 && rejected(error, 'context should be 255 bytes or less')) return null;
      if (r.sk !== undefined && rejected(error, '"secretKey" expected')) return null;
      throw error;
    }
  }
  if (r.op !== 'verify') throw Error(`unknown operation ${r.op}`);
  try {
    return signer.verify(unhex(r.sig), message, unhex(r.pk), opts);
  } catch (error) {
    // noble throws on a wrong-length key or signature where the other libraries return false.
    if (rejected(error, 'context should be 255 bytes or less', '"publicKey" expected', '"signature" expected')) return false;
    throw error;
  }
}

const scheme = slhDsa[process.argv[2].toLowerCase().replaceAll('-', '_')];
if (!scheme?.sign) throw Error(`unknown parameter set ${process.argv[2]}`);
const requests = JSON.parse(readFileSync(0, 'utf8'));
process.stdout.write(JSON.stringify(requests.map(r => run(scheme, r))));
