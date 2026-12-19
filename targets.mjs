// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Messages chosen so that signing lands on the extreme tree and FORS indices.
//
// A signature's position in the hypertree and its FORS leaves come from H_msg(R, PK, M'), so random
// inputs reach the first or last leaf of a tree only by chance. This module computes PRF_msg and
// H_msg (FIPS 205 section 11) for a known key and searches a counter for messages that hit them, at
// every layer of the hypertree.
import { createHash, createHmac } from 'node:crypto';
import { sets } from './inputs.mjs';

const shake256 = (length, ...parts) => {
  const hash = createHash('shake256', { outputLength: length });
  for (const part of parts) hash.update(part);
  return hash.digest();
};
/** MGF1 of RFC 8017 appendix B.2.1. */
function mgf1(name, seed, length) {
  const blocks = [];
  for (let counter = 0, filled = 0; filled < length; counter++) {
    const index = Buffer.alloc(4);
    index.writeUInt32BE(counter);
    blocks.push(createHash(name).update(seed).update(index).digest());
    filled += blocks.at(-1).length;
  }
  return Buffer.concat(blocks).subarray(0, length);
}

/**
 * The randomizer and message digest of slh_sign_internal (FIPS 205 Algorithm 19, steps 3 to 10):
 * R, the FORS leaf indices from md, idx_tree and idx_leaf. All inputs are byte buffers.
 */
export function messageDigest(set, { skPrf, optRand, pkSeed, pkRoot }, mPrime) {
  const { n, h, d, hp, a, k, family } = sets[set];
  const mdLength = Math.ceil((k * a) / 8), treeLength = Math.ceil((h - hp) / 8), leafLength = Math.ceil(hp / 8);
  const m = mdLength + treeLength + leafLength;
  let r, digest;
  if (family === 'SHAKE') {
    r = shake256(n, skPrf, optRand, mPrime);
    digest = shake256(m, r, pkSeed, pkRoot, mPrime);
  } else {
    // Security category 1 uses SHA-256 throughout. Categories 3 and 5 use SHA-512 for these two functions.
    const name = n === 16 ? 'sha256' : 'sha512';
    r = createHmac(name, skPrf).update(optRand).update(mPrime).digest().subarray(0, n);
    const inner = createHash(name).update(r).update(pkSeed).update(pkRoot).update(mPrime).digest();
    digest = mgf1(name, Buffer.concat([r, pkSeed, inner]), m);
  }
  const integer = bytes => BigInt(`0x${bytes.toString('hex')}`);
  // base_2b(md, a, k): k big-endian groups of a bits.
  const bits = integer(digest.subarray(0, mdLength));
  const fors = Array.from({ length: k }, (_, i) => Number((bits >> BigInt(8 * mdLength - a * (i + 1))) & ((1n << BigInt(a)) - 1n)));
  const idxTree = integer(digest.subarray(mdLength, mdLength + treeLength)) & ((1n << BigInt(h - hp)) - 1n);
  const idxLeaf = Number(integer(digest.subarray(mdLength + treeLength)) & ((1n << BigInt(hp)) - 1n));
  return { r: r.toString('hex'), fors, idxTree, idxLeaf, d };
}

/**
 * Case inputs for one encoded secret key, each reaching at least one extreme index in deterministic
 * pure signing. `r` is the randomizer R that every backend's signature must begin with.
 */
export function targetedCases(set, sk) {
  const { n, d, hp, a, k } = sets[set];
  const key = Buffer.from(sk, 'hex');
  const [skPrf, pkSeed, pkRoot] = [1, 2, 3].map(i => key.subarray(i * n, (i + 1) * n));
  const lastLeaf = 2 ** hp - 1, lastFors = 2 ** a - 1;
  // ht_sign (FIPS 205 Algorithm 12) signs at idx_leaf in layer 0, and at each higher layer at the
  // next h' bits of idx_tree, from the low end.
  const leaf = ({ idxTree, idxLeaf }, layer) => (layer === 0 ? idxLeaf
    : Number((idxTree >> BigInt(hp * (layer - 1))) & BigInt(lastLeaf)));
  const goals = {
    'first leaf of the first FORS tree': digest => digest.fors[0] === 0,
    'last leaf of the last FORS tree': digest => digest.fors[k - 1] === lastFors,
  };
  for (let layer = 0; layer < d; layer++) {
    const tree = layer === 0 ? 'bottom' : layer === d - 1 ? 'top' : `layer-${layer}`;
    goals[`first leaf of the ${tree} XMSS tree`] = digest => leaf(digest, layer) === 0;
    goals[`last leaf of the ${tree} XMSS tree`] = digest => leaf(digest, layer) === lastLeaf;
  }
  const found = [];
  for (let counter = 0; Object.keys(goals).length; counter++) {
    const message = Buffer.alloc(8);
    message.writeBigUInt64BE(BigInt(counter));
    // Pure SLH-DSA with an empty context: M' = 0x00 || 0x00 || M. Deterministic signing sets opt_rand to PK.seed.
    const digest = messageDigest(set, { skPrf, optRand: pkSeed, pkSeed, pkRoot }, Buffer.concat([Buffer.alloc(2), message]));
    const reached = Object.keys(goals).filter(goal => goals[goal](digest));
    if (!reached.length) continue;
    for (const goal of reached) delete goals[goal];
    // Only the deterministic signature is aimed, so the case asks for no other.
    found.push({
      goals: reached, seed: key.subarray(0, 3 * n).toString('hex'), message: message.toString('hex'), context: '',
      r: digest.r, bit: counter, ph: 'SHA2-256',
    });
  }
  return found;
}
