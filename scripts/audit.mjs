// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Regenerate each completed shard, verify its input digest and count distinct signing inputs.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { generatedCases, sets } from '../inputs.mjs';

const ledger = process.argv[2];
if (!ledger) {
  console.error('Usage: npm run audit -- <path/to/completed.jsonl>');
  process.exit(1);
}
const rows = readFileSync(ledger, 'utf8').trim().split('\n').map(line => JSON.parse(line));
const stats = {};
const fingerprint = value => createHash('sha256').update(value).digest('hex');
let matchedBatchHashes = 0, cases = 0;
for (const set of Object.keys(sets)) {
  const shards = new Set(), triples = new Set(), seeds = new Set(), messages = new Set(), contexts = new Set();
  const variants = {};
  for (const row of rows.filter(row => row.set === set)) {
    assert.ok(!shards.has(row.seed), `Duplicate shard ${set}/${row.seed}`);
    shards.add(row.seed);
    const hash = createHash('sha256');
    for (const input of generatedCases(set, row.passed, row.seed)) {
      hash.update(JSON.stringify(input) + '\n');
      triples.add(fingerprint(JSON.stringify([input.seed, input.message, input.context])));
      seeds.add(input.seed);
      messages.add(fingerprint(input.message));
      contexts.add(fingerprint(input.context));
      const variant = input.variant === 'internal' ? 'internal' : input.ph;
      variants[variant] = (variants[variant] ?? 0) + 1;
      cases++;
    }
    assert.equal(hash.digest('hex'), row.inputSHA256, `${set} seed ${row.seed}`);
    matchedBatchHashes++;
  }
  if (!shards.size) continue;
  stats[set] = { shards: shards.size, uniqueKeySeeds: seeds.size, uniqueMessages: messages.size, uniqueContexts: contexts.size,
    uniqueDeterministicSigningInputs: triples.size, extraSignatureKinds: variants };
}
assert.equal(matchedBatchHashes, rows.length);
console.log(JSON.stringify({ matchedBatchHashes, cases, stats }, null, 2));
