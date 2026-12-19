// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Differential properties for SLH-DSA (FIPS 205): every backend signs and verifies every case, and
// any answer that differs from a published value or from another backend is reported as a deviation.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import fc from 'fast-check';
import { caseInputs, generatedCases, preHashes, sets, signatureLayout, signatureRegion } from './inputs.mjs';
import { targetedCases } from './targets.mjs';

const root = fileURLToPath(new URL('.', import.meta.url));
const { values } = parseArgs({ allowNegative: true, options: {
  set: { type: 'string', multiple: true },
  runs: { type: 'string', default: '4' }, seed: { type: 'string' },
  case: { type: 'string' }, path: { type: 'string' }, shrink: { type: 'boolean' },
  candidate: { type: 'string' }, skip: { type: 'string', multiple: true },
  jobs: { type: 'string' }, vectors: { type: 'boolean', default: true }, fixed: { type: 'boolean', default: true },
} });

// ---------------------------------------------------------------------------------------------
// Backends

const jobs = values.jobs === undefined ? availableParallelism() : Number(values.jobs);
assert.ok(Number.isSafeInteger(jobs) && jobs > 0, '--jobs must be a positive integer');
let active = 0;
const waiting = [];
// Signing cost grows from the "f" sets to the "s" sets, and from SHA2 to SHAKE.
const priority = set => (set.endsWith('s') ? 2 : 0) + (set.includes('SHAKE') ? 1 : 0);
/**
 * Run at most `jobs` adapter processes at a time. A finished process hands its slot to the waiter
 * with the cheapest parameter set, so that the fast sets report first while the slow ones queue.
 */
async function limited(set, task) {
  if (active < jobs) active++;
  else await new Promise(resolve => waiting.push({ rank: priority(set), resolve }));
  try {
    return await task();
  } finally {
    const next = waiting.reduce((best, waiter) => (best === undefined || waiter.rank < best.rank ? waiter : best), undefined);
    if (next) {
      waiting.splice(waiting.indexOf(next), 1);
      next.resolve();
    } else active--;
  }
}

/** Run one JSON batch in a child process. A nonzero exit or malformed output rejects. */
function external(command, ...args) {
  return (set, body) => limited(set, () => new Promise((resolve, reject) => {
    const child = spawn(command, [...args, set], { cwd: root, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [], err = [];
    child.stdout.on('data', chunk => out.push(chunk));
    child.stderr.on('data', chunk => err.push(chunk));
    child.on('error', reject);
    // A child that exits before reading its input reports that through its exit status.
    child.stdin.on('error', () => {});
    child.on('close', (code, signal) => {
      if (code === 0) return resolve(Buffer.concat(out).toString());
      const stderr = Buffer.concat(err).toString().trim().slice(-1500);
      reject(Error(`${[command, ...args, set].join(' ')} exited ${code ?? signal}${stderr && `: ${stderr}`}`));
    });
    child.stdin.end(body);
  }));
}

const rust = './rust/target/release/slh-dsa-test-adapter';
const backends = {
  // RustCrypto slh-dsa twice: its methods that take a context, and its signature-crate traits with multipart messages.
  rustcrypto: external(rust, 'rustcrypto'), 'rustcrypto-traits': external(rust, 'rustcrypto-traits'),
  fips205: external(rust, 'fips205'),
  noble: external(process.execPath, 'noble_adapter.mjs'),
  circl: external('./go/circl-adapter'),
  'slhdsa-py': external('./.venv/bin/python', 'python_adapter.py'),
  openssl: external('./c/openssl-adapter'),
};
if (values.candidate) backends.candidate = external(values.candidate);
// An explicit opt-out for a backend that cannot be built locally.
const skipped = values.skip ?? [];
for (const name of skipped) {
  assert.ok(Object.hasOwn(backends, name), `--skip expects one of ${Object.keys(backends).join(', ')}`);
  delete backends[name];
}
const names = Object.keys(backends);
assert.ok(names.length >= 2, 'a differential run needs at least two backends');
if (skipped.length) console.warn(`Skipping ${skipped.join(', ')}: results cover ${names.length} backends`);

/** An adapter answers `{ unsupported }` when its library has no interface for a request. */
const abstained = answer => answer !== null && typeof answer === 'object' && Object.hasOwn(answer, 'unsupported');
/** The suite substitutes `{ crash }` for the answer of a request that made an adapter exit nonzero. */
const crashed = answer => answer !== null && typeof answer === 'object' && Object.hasOwn(answer, 'crash');
/** An answer that carries each of the named octet strings: the encoded keys and, after signing, the signature. */
const hasFields = (answer, fields) => answer !== null && typeof answer === 'object' &&
  fields.every(field => typeof answer[field] === 'string');

/** Split a batch into contiguous chunks of similar cost, one per process. Signing dominates the cost. */
function split(requests) {
  const cost = request => ({ sign: 200, keygen: 25 }[request.op] ?? 1);
  const total = requests.reduce((sum, request) => sum + cost(request), 0);
  const count = Math.max(1, Math.min(jobs, requests.length, Math.round(total / 200)));
  const chunks = [[]];
  let spent = 0;
  for (const request of requests) {
    if (spent >= (total * chunks.length) / count && chunks.length < count) chunks.push([]);
    chunks.at(-1).push(request);
    spent += cost(request);
  }
  return chunks;
}

/** Answer one chunk. After a failed batch, each request runs alone so that the failure names its input. */
async function answerChunk(name, set, chunk, body) {
  try {
    const answers = JSON.parse(await backends[name](set, body));
    assert.ok(Array.isArray(answers) && answers.length === chunk.length, `${name} answered ${answers?.length} of ${chunk.length} requests`);
    return answers;
  } catch (error) {
    if (chunk.length === 1) return [{ crash: error.message }];
    const parts = await Promise.all(chunk.map(request => answerChunk(name, set, [request], JSON.stringify([request]))));
    return parts.flat();
  }
}

// NIST CSOR hash OIDs: 2.16.840.1.101.3.4.2.x in DER, with x in the order of FIPS 205 section 10.2.2.
const preHashOids = Object.fromEntries(['SHA2-256', 'SHA2-384', 'SHA2-512', 'SHA2-224', 'SHA2-512/224', 'SHA2-512/256',
  'SHA3-224', 'SHA3-256', 'SHA3-384', 'SHA3-512', 'SHAKE-128', 'SHAKE-256']
  .map((name, index) => [name, `06096086480165030402${(index + 1).toString(16).padStart(2, '0')}`]));
const lengthOctet = encoded => (encoded.length / 2).toString(16).padStart(2, '0');
/** M' of pure SLH-DSA: 0x00 || len(ctx) || ctx || M (FIPS 205 Algorithm 22). */
const pureFraming = (message, context) => `00${lengthOctet(context)}${context}${message}`;
/** M' of HashSLH-DSA: 0x01 || len(ctx) || ctx || OID || PH(M) (FIPS 205 Algorithm 23). */
function preHashFraming(message, context, ph) {
  // FIPS 205 fixes the XOF outputs at 256 bits for SHAKE128 and 512 bits for SHAKE256.
  const outputLength = { 'SHAKE-128': 32, 'SHAKE-256': 64 }[ph];
  const digest = createHash(preHashes[ph], outputLength && { outputLength }).update(Buffer.from(message, 'hex')).digest('hex');
  return `01${lengthOctet(context)}${context}${preHashOids[ph]}${digest}`;
}

const abstentions = {}, reframed = {};
const tally = (table, name, key) => { (table[name] ??= {})[key] = (table[name][key] ?? 0) + 1; };

/**
 * Send one batch to every backend and return the answers by backend name, in request order.
 * A backend without HashSLH-DSA, or without the requested pre-hash, still takes part in those cases:
 * the suite frames M' itself and the backend signs or verifies it through its internal interface.
 */
async function ask(set, requests) {
  const chunks = split(requests);
  const bodies = chunks.map(chunk => JSON.stringify(chunk));
  const answer = async (name, list) => {
    const parts = list === requests ? chunks : split(list);
    const texts = list === requests ? bodies : parts.map(chunk => JSON.stringify(chunk));
    return (await Promise.all(parts.map((chunk, i) => answerChunk(name, set, chunk, texts[i])))).flat();
  };
  const entries = await Promise.all(names.map(async name => {
    const answers = await answer(name, requests);
    const retry = requests.flatMap((request, i) => (request.ph !== undefined && abstained(answers[i]) &&
      Object.hasOwn(preHashes, request.ph) && request.context.length <= 510 ? [i] : []));
    if (retry.length) {
      const framed = retry.map(i => {
        const { ph, context, message, ...rest } = requests[i];
        return { ...rest, interface: 'internal', message: preHashFraming(message, context, ph) };
      });
      const second = await answer(name, framed);
      retry.forEach((i, j) => {
        if (abstained(second[j])) return;
        tally(reframed, name, answers[i].unsupported);
        answers[i] = second[j];
      });
    }
    return [name, answers];
  }));
  return Object.fromEntries(entries);
}

// ---------------------------------------------------------------------------------------------
// Reporting

const deviations = [];
const notes = new Map();
/** Record and print one deviation. The run continues so that one report lists them all. */
function deviation(set, where, detail) {
  deviations.push({ set, where, detail });
  console.error(`DEVIATION ${set} ${where}: ${detail}`);
}
/** Record a difference in behavior that FIPS 205 leaves to the implementation. */
function note(set, text) {
  if (!notes.has(text)) notes.set(text, []);
  notes.get(text).push(set);
}

const sha256 = encoded => createHash('sha256').update(Buffer.from(encoded, 'hex')).digest('hex');
/** Print an answer briefly. Long octet strings appear as their length and a digest prefix. */
function describe(answer) {
  if (answer === undefined) return 'no answer';
  if (answer === null) return 'a refusal (null)';
  if (crashed(answer)) return `an adapter failure (${answer.crash})`;
  if (typeof answer === 'object') return `{ ${Object.entries(answer).map(([key, value]) => `${key}: ${describe(value)}`).join(', ')} }`;
  if (typeof answer !== 'string') return JSON.stringify(answer);
  if (answer.length <= 64) return `"${answer}"`;
  return `${answer.length / 2} bytes with SHA-256 ${sha256(answer).slice(0, 16)}`;
}
/** Locate the first differing byte of two octet strings, by signature component when a set is given. */
function difference(a, b, set) {
  if (typeof a !== 'string' || typeof b !== 'string') return '';
  let offset = 0;
  while (offset < a.length && offset < b.length && a.slice(offset, offset + 2) === b.slice(offset, offset + 2)) offset += 2;
  const region = set && a.length / 2 === sets[set].sig ? ` in ${signatureRegion(set, offset / 2)}` : '';
  return ` (first differing byte at offset ${offset / 2}${region})`;
}

/** Answers of every backend to request `index`, as [name, answer] pairs. */
const column = (answers, index) => Object.entries(answers).map(([name, list]) => [name, list[index]]);

/**
 * Drop the backends that abstain. `optional` allows that for requests outside pure SLH-DSA,
 * which not every library implements. An adapter failure is a deviation.
 */
function participants(fail, label, entries, optional) {
  return entries.filter(([name, answer]) => {
    if (crashed(answer)) fail(`${name} ${label}: ${describe(answer)}`);
    else if (!abstained(answer)) return true;
    else if (optional) tally(abstentions, name, answer.unsupported);
    else fail(`${name} ${label}: no interface (${answer.unsupported})`);
    return false;
  });
}

/** Require a published or logically fixed answer from every participating backend. */
function expect(fail, label, entries, expected, optional = false) {
  for (const [name, answer] of participants(fail, label, entries, optional)) {
    if (answer !== expected) fail(`${name} ${label}: expected ${describe(expected)}, got ${describe(answer)}`);
  }
}

/** Require identical answers from all participating backends. Returns the most common answer. */
function agree(fail, label, entries, { optional = false, set } = {}) {
  const groups = new Map();
  for (const [name, answer] of participants(fail, label, entries, optional)) {
    const key = JSON.stringify(answer);
    if (!groups.has(key)) groups.set(key, { answer, names: [] });
    groups.get(key).names.push(name);
  }
  const ranked = [...groups.values()].sort((x, y) => y.names.length - x.names.length);
  if (ranked.length > 1) {
    const [majority, ...others] = ranked;
    fail(`${label}: backends disagree. ${majority.names.join(', ')} gave ${describe(majority.answer)}; ` +
      others.map(({ names, answer }) => `${names.join(', ')} gave ${describe(answer)}${difference(majority.answer, answer, set)}`).join('; '));
  }
  return ranked[0]?.answer;
}

/**
 * Check the answers to one key generation or signing request: every participant must return the
 * encoded keys and, when signing, the signature, all byte-identical and of the FIPS 205 lengths.
 * Returns the agreed answer, or undefined when no backend produced one.
 */
function agreeSigned(fail, label, entries, { optional = false, set, expected = {}, fields = ['pk', 'sk', 'sig'] } = {}) {
  const signers = participants(fail, label, entries, optional).filter(([name, answer]) => {
    if (hasFields(answer, fields)) return true;
    fail(`${name} ${label}: expected ${fields.join(', ')}, got ${describe(answer)}`);
    return false;
  });
  if (!signers.length) return undefined;
  const agreed = {};
  for (const field of fields) {
    const fieldEntries = signers.map(([name, answer]) => [name, answer[field]]);
    if (expected[field] !== undefined) expect(fail, `${label} ${field}`, fieldEntries, expected[field]);
    agreed[field] = agree(fail, `${label} ${field}`, fieldEntries, { set });
    if (agreed[field].length !== 2 * sets[set][field]) fail(`${label} ${field}: expected ${sets[set][field]} bytes, got ${agreed[field].length / 2}`);
  }
  return agreed;
}

/** Flip exactly one bit, preserving encoded length. `bit` wraps around the octet string. */
function flip(encoded, bit) {
  const bytes = Buffer.from(encoded, 'hex');
  bytes[Math.floor(bit / 8) % bytes.length] ^= 1 << (bit % 8);
  return bytes.toString('hex');
}
/** Flip one bit inside the byte range [start, end) of an octet string. */
const flipWithin = (encoded, [start, end], bit) => flip(encoded, 8 * start + (bit % (8 * (end - start))));

// ---------------------------------------------------------------------------------------------
// NIST ACVP vectors

const fixture = name => new URL(`fixtures/acvp/${name}`, import.meta.url);
const acvp = values.vectors && {
  keygen: JSON.parse(readFileSync(fixture('keygen.json'))),
  siggen: JSON.parse(readFileSync(fixture('siggen.json'))),
  sigver: JSON.parse(readFileSync(fixture('sigver.json'))),
};
// Cases per parameter set in the pinned ACVP revision.
const acvpCounts = {
  keygen: 10,
  signing: { pure: 14, internal: 14, prehash: 24 },
  verification: { pure: 14, internal: 14, prehash: 14 },
};
const modeNames = { pure: 'pure', internal: 'internal-interface', prehash: 'pre-hash' };
const tests = (groups, set) => groups.filter(group => group.set === set)
  .flatMap(({ tests, ...group }) => tests.map(test => ({ ...group, ...test })));
const countModes = list => Object.fromEntries(Object.keys(modeNames).map(mode => [mode, list.filter(test => test.mode === mode).length]));

/** Compare each backend directly with NIST's keys, signature bytes and verification verdicts. */
async function acvpAnswers(set) {
  const { n } = sets[set];
  const failAt = id => detail => deviation(set, `ACVP ${id}`, detail);

  const keys = tests(acvp.keygen, set);
  const generated = await ask(set, keys.map(({ seed }) => ({ op: 'keygen', seed })));
  keys.forEach(({ tgId, tcId, pk, sk }, i) => {
    agreeSigned(failAt(`keyGen tgId ${tgId} tcId ${tcId}`), 'key pair', column(generated, i), { set, expected: { pk, sk }, fields: ['pk', 'sk'] });
  });

  // Signature generation from an encoded secret key, checked against the digest of NIST's signature.
  const signing = tests(acvp.siggen, set);
  const signed = await ask(set, signing.map(test => test.request));
  const published = [];
  signing.forEach(({ tgId, tcId, mode, deterministic, request, sigLength, sigSHA256 }, i) => {
    const id = `sigGen tgId ${tgId} tcId ${tcId} (${modeNames[mode]}, ${deterministic ? 'deterministic' : 'hedged'}${request.ph ? `, ${request.ph}` : ''})`;
    const fail = failAt(id);
    const optional = mode !== 'pure';
    const expected = { pk: request.sk.slice(4 * n), sk: request.sk };
    const agreed = agreeSigned(fail, 'answer', column(signed, i), { optional, set, expected });
    assert.equal(sigLength, sets[set].sig, `${id} published signature length`);
    const digests = column(signed, i).filter(([, answer]) => hasFields(answer, ['sig'])).map(([name, answer]) => [name, sha256(answer.sig)]);
    expect(fail, 'signature SHA-256', digests, sigSHA256);
    // A reproduced signature is NIST's signature, so every backend can now verify the published bytes.
    if (agreed && sha256(agreed.sig) === sigSHA256) {
      const { sk, rnd, ...fields } = request;
      published.push({ id, optional, request: { ...fields, op: 'verify', pk: expected.pk, sig: agreed.sig } });
    }
  });
  const accepted = await ask(set, published.map(({ request }) => request));
  published.forEach(({ id, optional }, i) => {
    expect(failAt(id), 'verification of the published signature', column(accepted, i), true, optional);
  });

  // Signature verification, including NIST's altered and wrong-length signatures.
  const verifying = tests(acvp.sigver, set);
  const verdicts = await ask(set, verifying.map(test => test.request));
  verifying.forEach(({ tgId, tcId, mode, request, expected, reason }, i) => {
    const id = `sigVer tgId ${tgId} tcId ${tcId} (${modeNames[mode]}${request.ph ? `, ${request.ph}` : ''}: ${reason})`;
    expect(failAt(id), 'verdict', column(verdicts, i), expected, mode !== 'pure');
  });

  assert.equal(keys.length, acvpCounts.keygen, 'pinned ACVP key generation case count');
  assert.deepEqual(countModes(signing), acvpCounts.signing, 'pinned ACVP signing case counts');
  assert.deepEqual(countModes(verifying), acvpCounts.verification, 'pinned ACVP verification case counts');
  return `${keys.length} key generation, ${signing.length} signing and ${verifying.length} verification cases`;
}

// ---------------------------------------------------------------------------------------------
// Limits of the interface: context length and malformed secret keys

/**
 * Probe the longest context, the first rejected one, and secret keys that are not well formed.
 * Returns the valid secret key that the probes used.
 */
async function limits(set) {
  const { n } = sets[set];
  const failAt = id => detail => deviation(set, `limit: ${id}`, detail);
  const message = '616263';
  // Any valid key will do. This one comes from NIST when the vectors are loaded.
  const seed = acvp ? tests(acvp.keygen, set)[0].seed : 'a7'.repeat(3 * n);
  const { sk: key } = agreeSigned(failAt('key generation'), 'key pair', column(await ask(set, [{ op: 'keygen', seed }]), 0), { set, fields: ['pk', 'sk'] }) ?? {};
  assert.ok(key, 'no backend derived a key for the limit probes');
  const sign = { op: 'sign', sk: key, message, context: '' };
  const signing = [
    ['signing with a 255-byte context', true, { ...sign, context: 'a5'.repeat(255) }],
    ['signing with a 256-byte context', null, { ...sign, context: 'a5'.repeat(256) }],
    ['pre-hash signing with a 256-byte context', null, { ...sign, context: 'a5'.repeat(256), ph: 'SHA2-512' }],
    ['signing with a secret key one byte short', null, { ...sign, sk: key.slice(0, -2) }],
    ['signing with a secret key one byte long', null, { ...sign, sk: `${key}00` }],
    ['signing with an empty secret key', null, { ...sign, sk: '' }],
    // The last n bytes of the secret key are PK.root. FIPS 205 does not say whether to recompute it on import.
    ['signing with a secret key whose PK.root is altered', undefined, { ...sign, sk: flip(key, 8 * 4 * n - 1) }],
  ];
  const signed = await ask(set, signing.map(([, , request]) => request));
  let longest;
  signing.forEach(([label, expected, request], i) => {
    const entries = column(signed, i);
    if (expected === true) longest = agreeSigned(failAt(label), 'answer', entries, { set });
    else if (expected === null) expect(failAt(label), 'answer', entries, null, request.ph !== undefined);
    else {
      const refusing = entries.filter(([, answer]) => answer === null).map(([name]) => name);
      const signers = entries.filter(([, answer]) => answer !== null);
      agreeSigned(failAt(label), 'answer', signers, { set });
      note(set, `A secret key whose PK.root does not match its seeds is refused by ${refusing.join(', ') || 'no backend'} ` +
        `and used for signing by ${signers.map(([name]) => name).join(', ') || 'no backend'}.`);
    }
  });
  if (!longest) return key;
  const verify = { op: 'verify', pk: longest.pk, sig: longest.sig, message, context: 'a5'.repeat(255) };
  const verifying = [
    ['verification with a 255-byte context', true, verify],
    ['verification with a 256-byte context', false, { ...verify, context: 'a5'.repeat(256) }],
    ['pre-hash verification with a 256-byte context', false, { ...verify, context: 'a5'.repeat(256), ph: 'SHA2-512' }],
  ];
  const verdicts = await ask(set, verifying.map(([, , request]) => request));
  verifying.forEach(([label, expected, request], i) => {
    expect(failAt(label), 'verdict', column(verdicts, i), expected, request.ph !== undefined);
  });
  return key;
}

// ---------------------------------------------------------------------------------------------
// Generated and fixed cases

/** Inputs chosen by hand: constant and patterned seeds, empty and maximal fields, and a long message. */
function fixedCases(set) {
  const { n } = sets[set];
  const counting = length => Buffer.from(Array.from({ length }, (_, i) => i % 251)).toString('hex');
  return [
    // rnd equals PK.seed here, so hedged signing must reproduce the deterministic signature.
    { seed: '00'.repeat(3 * n), rnd: '00'.repeat(n), message: '', context: '', bit: 0, variant: 'internal', ph: 'SHA2-256', variantHedged: false },
    { seed: 'ff'.repeat(3 * n), rnd: '80'.repeat(n), message: '80'.repeat(136), context: 'ff'.repeat(255), bit: 31, variant: 'prehash', ph: 'SHAKE-256', variantHedged: true },
    // 70,000 bytes do not fit a 16-bit length.
    { seed: counting(3 * n), rnd: counting(3 * n).slice(4 * n), message: counting(70000), context: '00', bit: 12345, variant: 'prehash', ph: 'SHA2-512', variantHedged: false },
  ];
}

/** Verification probes for one case: [label, expected verdict, request, outside pure SLH-DSA]. */
function probes(set, input, { pk, sig }, hedged, variant) {
  const { n } = sets[set];
  const { message, context, bit, ph } = input;
  const layout = signatureLayout(set);
  const verify = { op: 'verify', pk, sig, message, context };
  const internal = input.variant === 'internal';
  const variantFields = internal ? { message, interface: 'internal' } : { message, context, ph };
  const list = [
    ['deterministic signature', true, verify],
    ['pure signature through the internal interface', true, { op: 'verify', pk, sig, message: pureFraming(message, context), interface: 'internal' }, true],
    ['extended message', false, { ...verify, message: `${message}00` }],
    ['changed context', false, { ...verify, context: context ? flip(context, bit) : '00' }],
    ['changed PK.seed', false, { ...verify, pk: flipWithin(pk, [0, n], bit) }],
    ['changed PK.root', false, { ...verify, pk: flipWithin(pk, [n, 2 * n], bit) }],
    ['changed R', false, { ...verify, sig: flipWithin(sig, layout.r, bit) }],
    ['changed SIG_FORS', false, { ...verify, sig: flipWithin(sig, layout.fors, bit) }],
    ['changed SIG_HT', false, { ...verify, sig: flipWithin(sig, layout.ht, bit) }],
    ['changed final signature bit', false, { ...verify, sig: flip(sig, sig.length * 4 - 1) }],
    ['key without its first byte', false, { ...verify, pk: pk.slice(2) }],
    ['key with an added byte', false, { ...verify, pk: `${pk}00` }],
    ['signature without its first byte', false, { ...verify, sig: sig.slice(2) }],
    ['signature without its last byte', false, { ...verify, sig: sig.slice(0, -2) }],
    ['signature without its last n bytes', false, { ...verify, sig: sig.slice(0, -2 * n) }],
    ['signature with an added byte', false, { ...verify, sig: `${sig}00` }],
    ['signature with n added bytes', false, { ...verify, sig: sig + '00'.repeat(n) }],
    ['empty signature', false, { ...verify, sig: '' }],
    ['pure signature as HashSLH-DSA', false, { ...verify, ph }, true],
  ];
  if (message) {
    list.push(['changed message', false, { ...verify, message: flip(message, bit) }],
      ['message without its last byte', false, { ...verify, message: message.slice(0, -2) }]);
    // The same octets split differently between context and message must not verify.
    if (context.length < 510) list.push(['first message byte moved into the context', false, { ...verify, context: context + message.slice(0, 2), message: message.slice(2) }]);
  }
  if (context) list.push(['dropped context', false, { ...verify, context: '' }]);
  if (hedged) list.push(['hedged signature', true, { ...verify, sig: hedged.sig }]);
  if (variant) {
    list.push([`${internal ? 'internal-interface' : `HashSLH-DSA ${ph}`} signature`, true, { op: 'verify', pk, sig: variant.sig, ...variantFields }, true],
      [`${internal ? 'internal-interface' : 'HashSLH-DSA'} signature as pure`, false, { ...verify, sig: variant.sig }]);
  }
  return list;
}

/**
 * Check a batch of cases in three rounds, each sent to all backends at once: key generation with
 * deterministic signing, the other signatures from the imported secret key, then verification.
 * Returns the failures of each case.
 */
async function checkCases(set, cases) {
  const { n } = sets[set];
  const failures = cases.map(() => []);
  const failAt = i => detail => failures[i].push(detail);

  const derived = await ask(set, cases.map(({ seed, message, context }) => ({ op: 'sign', seed, message, context })));
  const keys = cases.map((input, i) => {
    const agreed = agreeSigned(failAt(i), 'deterministic signing', column(derived, i), { set });
    // A targeted case carries the randomizer that the suite computed while searching for its message.
    if (agreed && input.r !== undefined && !agreed.sig.startsWith(input.r)) {
      failAt(i)(`deterministic signing: R is ${describe(agreed.sig.slice(0, 2 * n))} where the suite computed ${describe(input.r)}`);
    }
    return agreed;
  });

  // A case without an agreed key pair has already failed and takes no further part.
  const live = cases.map((_, i) => i).filter(i => keys[i]);
  // A case may leave out rnd or variant. Each one present adds a signature from the imported secret key.
  const extra = live.flatMap(i => {
    const { message, context, rnd, variant, ph, variantHedged } = cases[i];
    const sign = { op: 'sign', sk: keys[i].sk, message };
    const list = [];
    if (rnd !== undefined) list.push({ i, kind: 'hedged', request: { ...sign, context, rnd } });
    if (variant !== undefined) {
      list.push({ i, kind: 'variant', request: { ...sign, ...(variant === 'internal' ? { interface: 'internal' } : { context, ph }), ...(variantHedged && { rnd }) } });
    }
    return list;
  });
  const second = await ask(set, extra.map(({ request }) => request));
  const hedged = [], variants = [];
  extra.forEach(({ i, kind }, j) => {
    const { seed, rnd, variant, ph, variantHedged } = cases[i];
    const expected = { pk: keys[i].pk, sk: keys[i].sk };
    if (kind === 'variant') {
      const label = `${variantHedged ? 'hedged' : 'deterministic'} ${variant === 'internal' ? 'internal-interface' : `HashSLH-DSA ${ph}`} signing`;
      variants[i] = agreeSigned(failAt(i), label, column(second, j), { optional: true, set, expected });
      return;
    }
    hedged[i] = agreeSigned(failAt(i), 'hedged signing from the secret key', column(second, j), { set, expected });
    // opt_rand is PK.seed in deterministic signing, so only that value of rnd may reproduce its signature.
    const same = hedged[i]?.sig === keys[i].sig;
    if (hedged[i] && same !== (rnd === seed.slice(4 * n))) {
      failAt(i)(`hedged signing ${same ? 'reproduced' : 'did not reproduce'} the deterministic signature, with rnd ${same ? 'different from' : 'equal to'} PK.seed`);
    }
  });

  const lists = live.map(i => probes(set, cases[i], keys[i], hedged[i], variants[i]));
  const verdicts = await ask(set, lists.flatMap(list => list.map(([, , request]) => request)));
  let offset = 0;
  live.forEach((i, j) => {
    for (const [label, expected, , optional] of lists[j]) expect(failAt(i), label, column(verdicts, offset++), expected, optional);
  });
  return failures;
}

/** Cases per round. The verification round repeats each signature about 25 times. */
const batchSize = set => Math.max(4, Math.min(64, Math.floor(16e6 / (25 * sets[set].sig))));

const replayArgs = (values.candidate ? ` --candidate '${values.candidate.replaceAll("'", `'"'"'`)}'` : '') +
  skipped.map(name => ` --skip ${name}`).join('');
const replay = (set, input) => `npm test -- --no-vectors --set ${set}${replayArgs} --case '${JSON.stringify(input)}'`;

/** Check cases in batches and report each failing case with a command that replays it. */
async function checkAll(set, cases, kind, progress = false) {
  let failed = 0, last = Date.now();
  const size = batchSize(set);
  for (let offset = 0; offset < cases.length; offset += size) {
    const batch = cases.slice(offset, offset + size);
    (await checkCases(set, batch)).forEach((failures, i) => {
      if (!failures.length) return;
      failed++;
      for (const detail of failures) deviation(set, `${kind} case ${offset + i}`, detail);
      console.error(`Replay ${set} ${kind} case ${offset + i}: ${replay(set, batch[i])}`);
    });
    if (progress && Date.now() - last > 60e3 && offset + size < cases.length) {
      last = Date.now();
      console.error(`${set}: ${offset + batch.length} of ${cases.length} generated cases checked`);
    }
  }
  return failed;
}

// ---------------------------------------------------------------------------------------------
// Main

const runs = Number(values.runs);
assert.ok(Number.isSafeInteger(runs) && runs >= 0, '--runs must be a non-negative integer');
const randomSeed = values.seed === undefined ? randomBytes(4).readInt32LE() : Number(values.seed);
assert.ok((randomSeed | 0) === randomSeed, '--seed must be a signed 32-bit integer');
// --set takes a full name, or a part of one that selects several sets, such as 128f or SHAKE.
const wanted = (values.set ?? ['']).map(pattern => pattern.toLowerCase());
const selected = Object.keys(sets).filter(set => wanted.some(pattern => {
  const exact = Object.keys(sets).find(name => name.toLowerCase() === pattern);
  return exact ? exact === set : set.toLowerCase().includes(pattern);
}));
assert.ok(selected.length, `--set matches no parameter set. Expected a name or part of one of ${Object.keys(sets).join(', ')}`);
if (values.case !== undefined || values.path !== undefined) assert.equal(selected.length, 1, '--case and --path require one --set');
if (values.path !== undefined) assert.ok(values.seed, '--path requires --seed');

// A missing or broken adapter would otherwise turn every request into a reported failure.
await Promise.all(names.map(async name => {
  try {
    assert.equal(await backends[name](selected[0], '[]').then(text => JSON.stringify(JSON.parse(text))), '[]');
  } catch (error) {
    console.error(`Backend ${name} is not usable. Build it with "npm run build", or leave it out with --skip ${name}.\n${error.message}`);
    process.exit(2);
  }
}));

const started = Date.now();
const elapsed = () => `${((Date.now() - started) / 1000).toFixed(0)}s`;
console.log(`SLH-DSA differential run: ${selected.length} parameter sets, ${names.length} backends (${names.join(', ')}), seed ${randomSeed}, ${runs} generated cases per set, ${jobs} jobs`);

/** Run every check for one parameter set. Sets run concurrently and share the process limit. */
async function runSet(set) {
  const before = deviations.length;
  if (values.case !== undefined) {
    const failed = await checkAll(set, [JSON.parse(values.case)], 'replayed');
    console.log(`${set}: replay ${failed ? 'FAILED' : 'passed'} across ${names.length} backends`);
    return;
  }
  if (values.shrink || values.path !== undefined) {
    // One case per property run lets fast-check shrink a failing input. This is slow for the "s" sets.
    const result = await fc.check(fc.asyncProperty(caseInputs(set), async input => {
      const [failures] = await checkCases(set, [input]);
      if (failures.length) throw Error(failures.join('\n'));
    }), { numRuns: runs, seed: randomSeed, path: values.path });
    if (result.failed) {
      deviation(set, `generated case, after ${result.numShrinks} shrinks`, String(result.errorInstance?.message ?? result.errorInstance));
      console.error(`Replay: ${replay(set, result.counterexample[0])}`);
      console.error(`fast-check: npm test -- --no-vectors --shrink --set ${set}${replayArgs} --runs ${runs} --seed=${result.seed} --path '${result.counterexamplePath}'`);
    } else {
      console.log(`${set}: ${result.numRuns} generated cases passed across ${names.length} backends (seed ${result.seed})`);
    }
    return;
  }
  if (acvp) {
    const counts = await acvpAnswers(set);
    console.log(`${set} ACVP: ${counts} ${deviations.length === before ? 'passed' : 'checked, WITH DEVIATIONS,'} across ${names.length} backends (${elapsed()})`);
  }
  let fixed = [], targeted = [], fixedFailed = 0;
  if (values.fixed) {
    targeted = targetedCases(set, await limits(set));
    fixed = [...fixedCases(set), ...targeted];
    fixedFailed = await checkAll(set, fixed, 'fixed');
  }
  let generatedFailed = 0;
  if (runs) {
    const cases = generatedCases(set, runs, randomSeed);
    generatedFailed = await checkAll(set, cases, 'generated', true);
    if (!generatedFailed) {
      // The campaign ledger records this line. The digest lets an audit regenerate the same inputs.
      const hash = createHash('sha256');
      for (const input of cases) hash.update(`${JSON.stringify(input)}\n`);
      console.log(JSON.stringify({ set, seed: randomSeed, passed: runs, backends: names, inputSHA256: hash.digest('hex') }));
    }
  }
  const clean = deviations.length === before;
  const checked = [
    values.fixed && `limits, ${fixed.length - fixedFailed} of ${fixed.length} fixed cases (${targeted.length} aimed at extreme tree and FORS indices)`,
    `${runs - generatedFailed} of ${runs} generated cases`,
  ].filter(Boolean).join(' and ');
  console.log(`${set}: ${checked} ${clean ? 'passed' : 'passed, WITH DEVIATIONS,'} across ${names.length} backends (seed ${randomSeed}, ${elapsed()})`);
}

await Promise.all(selected.map(runSet));

const table = counts => Object.entries(counts).map(([name, reasons]) =>
  `  ${name}: ${Object.entries(reasons).map(([reason, count]) => `${count} × ${reason}`).join(', ')}`).join('\n');
if (Object.keys(reframed).length) {
  console.log(`\nHashSLH-DSA requests that a backend has no interface for, answered through its internal interface with M' framed by the suite:\n${table(reframed)}`);
}
if (Object.keys(abstentions).length) {
  console.log(`\nRequests outside pure SLH-DSA that a backend has no interface for, left out of the comparison:\n${table(abstentions)}`);
}
if (notes.size) {
  console.log('\nDifferences in behavior that FIPS 205 leaves open:');
  for (const [text, where] of notes) console.log(`  ${text} (${where.length === Object.keys(sets).length ? 'all parameter sets' : where.join(', ')})`);
}
if (deviations.length) {
  console.error(`\n${deviations.length} DEVIATIONS:`);
  for (const { set, where, detail } of deviations) console.error(`  ${set} ${where}: ${detail}`);
  process.exitCode = 1;
} else {
  console.log(`\nNo deviations: every backend gave the published or agreed answer to every request (${elapsed()}).`);
}
