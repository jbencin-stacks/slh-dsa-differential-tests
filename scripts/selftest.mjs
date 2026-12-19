// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Check that the suite detects planted defects: run it against a deliberately wrong candidate
// backend and require a deviation that blames the candidate, for each kind of defect.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
// Each defect with the phrases that its reports must contain, one for each check that has to catch it.
const faults = {
  'sign-flips-bit': 'backends disagree',
  'sign-flips-bit-rarely': 'backends disagree',
  'sign-ignores-rnd': ['hedged signing from the secret key sig: backends disagree',
    'signing randomness one byte short: candidate answer: expected a refusal'],
  'sign-ignores-own-rng': 'candidate hedged signing from its own randomness: expected an R other than the deterministic one',
  'wrong-public-key': 'key pair pk: expected',
  'verify-accepts-all': ['candidate changed R: expected false, got true',
    'candidate signature with a changed bit in element 0, R: expected false, got true',
    'authentication path: expected false, got true',
    'candidate signature and public key of SLH-DSA-',
    'candidate HashSLH-DSA signature with a changed context: expected false, got true',
    'candidate HashSLH-DSA signature under another pre-hash function',
    'candidate internal-interface signature with a changed PK.root: expected false, got true'],
  'verify-rejects-all': 'candidate deterministic signature: expected true, got false',
  'verify-ignores-trailing-bytes': 'candidate signature with an added byte: expected false, got true',
  'accepts-long-context': 'candidate answer: expected a refusal (null)',
  'sign-ignores-trailing-key-bytes': 'signing with a secret key one byte long: candidate answer: expected a refusal (null)',
  'crash-on-empty-message': 'an adapter failure',
};
const set = process.argv[2] ?? 'SLH-DSA-SHA2-128f';

function suite(fault) {
  const child = spawnSync(process.execPath, ['suite.mjs', '--set', set, '--runs', '12', '--seed', '205',
    '--candidate', 'scripts/faulty_adapter.mjs'], { cwd: root, encoding: 'utf8', env: { ...process.env, FAULT: fault }, maxBuffer: 2 ** 28 });
  const reports = child.stderr.split('\n').filter(line => line.startsWith('DEVIATION'));
  return { status: child.status, reports, output: child.stdout + child.stderr };
}

const control = suite('none');
assert.equal(control.status, 0, `the control run without a defect must pass\n${control.output}`);
console.log(`control: passed without a planted defect`);
for (const [fault, expected] of Object.entries(faults)) {
  const { status, reports, output } = suite(fault);
  assert.equal(status, 1, `${fault}: the suite must exit 1\n${output}`);
  const phrases = [expected].flat();
  for (const phrase of phrases) {
    assert.ok(reports.some(line => line.includes(phrase)), `${fault}: no report contains "${phrase}"\n${reports.slice(0, 20).join('\n')}`);
  }
  const [phrase] = phrases;
  // Every report must point at the candidate, never at a sound backend.
  const misplaced = reports.filter(line => !line.includes('candidate'));
  assert.deepEqual(misplaced, [], `${fault}: reports that do not name the candidate`);
  console.log(`${fault}: detected in ${reports.length} reports, for example\n  ${reports.find(line => line.includes(phrase)).slice(0, 260)}`);
}
console.log(`\nAll ${Object.keys(faults).length} planted defects were detected on ${set}.`);
