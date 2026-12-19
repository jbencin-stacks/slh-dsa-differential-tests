#!/usr/bin/env node
// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// A deliberately wrong backend for the suite's self-test. It forwards each batch to the noble
// adapter and plants the defect named by the FAULT environment variable.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { sets } from '../inputs.mjs';

const fault = process.env.FAULT ?? 'none';
const set = process.argv[2];
const { sig: sigLength, sk: skLength } = sets[set];
const flipLastBit = encoded => encoded.slice(0, -1) + (parseInt(encoded.at(-1), 16) ^ 1).toString(16);

/** Defects that change what the library is asked. */
const requestFaults = {
  // Hedged signing that silently falls back to deterministic signing.
  'sign-ignores-rnd': ({ rnd, ...r }) => (r.op === 'sign' ? r : { ...r, rnd }),
  // A request for randomness from the library's own source is signed deterministically.
  'sign-ignores-own-rng': ({ rng, ...r }) => r,
  // A context one byte too long is cut to the limit where FIPS 205 requires a rejection.
  'accepts-long-context': r => ((r.context ?? '').length > 510 ? { ...r, context: r.context.slice(0, 510) } : r),
  // Bytes after a well-formed signature are ignored.
  'verify-ignores-trailing-bytes': r => (r.op === 'verify' ? { ...r, sig: r.sig.slice(0, 2 * sigLength) } : r),
  // Bytes after a well-formed secret key are ignored.
  'sign-ignores-trailing-key-bytes': r => (r.sk ? { ...r, sk: r.sk.slice(0, 2 * skLength) } : r),
};
/** Defects that change what the library answered. */
const answerFaults = {
  'sign-flips-bit': (r, a) => (a?.sig ? { ...a, sig: flipLastBit(a.sig) } : a),
  // Only one message length in five triggers the defect, as a length-dependent hashing bug would.
  'sign-flips-bit-rarely': (r, a) => (a?.sig && (r.message.length / 2) % 5 === 2 ? { ...a, sig: flipLastBit(a.sig) } : a),
  'wrong-public-key': (r, a) => (a?.pk ? { ...a, pk: flipLastBit(a.pk) } : a),
  'verify-accepts-all': (r, a) => (r.op === 'verify' && a === false ? true : a),
  'verify-rejects-all': (r, a) => (r.op === 'verify' && a === true ? false : a),
};
if (fault !== 'none' && fault !== 'crash-on-empty-message' && !requestFaults[fault] && !answerFaults[fault]) {
  throw Error(`unknown FAULT ${fault}`);
}

const requests = JSON.parse(readFileSync(0, 'utf8'));
if (fault === 'crash-on-empty-message' && requests.some(r => r.op === 'sign' && r.message === '')) {
  console.error('planted failure: empty message');
  process.exit(3);
}
const child = spawnSync(process.execPath, [fileURLToPath(new URL('../noble_adapter.mjs', import.meta.url)), set], {
  input: JSON.stringify(requests.map(requestFaults[fault] ?? (r => r))), maxBuffer: 2 ** 30, encoding: 'utf8',
});
if (child.status !== 0) {
  process.stderr.write(child.stderr);
  process.exit(1);
}
const answers = JSON.parse(child.stdout).map((a, i) => (answerFaults[fault] ?? ((r, x) => x))(requests[i], a));
process.stdout.write(JSON.stringify(answers));
