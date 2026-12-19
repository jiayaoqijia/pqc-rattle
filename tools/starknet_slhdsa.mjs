#!/usr/bin/env node
/**
 * Makes vectors/slhdsa_starknet.txt with the SLH-DSA code of starknet.js, for
 * its account types `blake2s` and `blake2s-tagged`.
 *
 * usage: node starknet_slhdsa.mjs <starknet.js checkout> > slhdsa_starknet.txt
 *
 * The checkout is https://github.com/starknet-io/starknet.js (commit 03a27fb),
 * with @noble/hashes and @noble/curves 2.4.0 in its node_modules. Node has to
 * be new enough to run TypeScript (23.6).
 *
 * The keys, and the signatures that are in starknet.js's own test data, come
 * from there. Its code makes the others, and gives every verdict.
 */
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

// The sources leave out the .ts of the files that they import.
registerHooks({
  resolve(name, context, next) {
    return next(/^\.\.?\//.test(name) && !/\.\w+$/.test(name) ? `${name}.ts` : name, context);
  },
});

const root = resolve(process.argv[2]);
const load = (path) => import(pathToFileURL(join(root, 'src', path)).href);
const data = (name) => JSON.parse(readFileSync(join(root, '__mocks__/slhDsa', name), 'utf8'));
const { gen, PARAMS, slh_dsa_blake2s_128s } = await load('thirdParty/noble-post-quantum/slh-dsa.ts');
const { taggedBlake2sContext } = await load('slh-dsa/taggedBlake2s.ts');
const tagged = gen(PARAMS['128s'], { isCompressed: false, getContext: taggedBlake2sContext });

const bytes = (hex) => Uint8Array.from(Buffer.from(hex.replace(/^0x/, ''), 'hex'));
// A transaction hash is signed as 32 big-endian bytes.
const hash = (felt) => bytes(felt.slice(2).padStart(64, '0'));
// The test data has 16 bytes of a signature in each felt, the last one first.
const unpack = (felts) =>
  Uint8Array.from(felts.flatMap((x) => [...bytes(x.slice(2).padStart(32, '0'))].reverse()));
const pattern = (length, a, b) => Uint8Array.from({ length }, (_, i) => a * i + b);

let count = 0;

function record(fields) {
  const lines = Object.entries({ tc: count, ...fields }).map(([name, value]) => {
    const text = value instanceof Uint8Array ? Buffer.from(value).toString('hex') : value;
    return `${name} = ${text}\n`;
  });
  console.log(lines.join(''));
  count += 1;
  return count - 1;
}

function check(ok, what) {
  if (!ok) throw new Error(`starknet.js disagrees: ${what}`);
}

const same = (a, b) => Buffer.compare(a, b) === 0;

function verdict(slh, sig, msg, pk, ctx) {
  try {
    return slh.verify(sig, msg, pk, { context: ctx });
  } catch (error) {
    // It throws if the key or the context has a wrong length.
    if (error instanceof RangeError || error instanceof TypeError) return false;
    throw error;
  }
}

function keygen(slh, set, sk, pk) {
  const made = slh.keygen(sk.slice(0, 48));
  check(same(made.secretKey, sk) && same(made.publicKey, pk), `${set} key`);
  const seeds = { skseed: sk.slice(0, 16), skprf: sk.slice(16, 32), pkseed: sk.slice(32, 48) };
  record({ set, op: 'keygen', ...seeds, sk, pk });
}

/** One good signature. `known` is the one in the test data, if there is one. */
function sign(slh, set, sk, msg, ctx, rnd, known) {
  const pk = sk.slice(32);
  const sig = slh.sign(msg, sk, { context: ctx, extraEntropy: rnd ?? false });
  if (known) check(same(sig, known), `${set} signature`);
  check(verdict(slh, sig, msg, pk, ctx), `${set} verification`);
  const number = record({ set, op: 'sign', iface: 'pure', ctx, msg, sk, ...(rnd && { rnd }), sig });
  record({ set, op: 'verify', iface: 'pure', ctx, msg, pk, pass: 1, ...unchanged(number, sig) });
  return [number, sig];
}

const unchanged = (like, sig) => ({ like, len: sig.length, at: 0, put: '' });

/** Damaged copies of a good signature, and wrong inputs next to it. */
function damage(slh, set, [like, sig], msg, pk, ctx, other) {
  const refuse = (fields, s, m, p, c) => {
    check(!verdict(slh, s, m, p, c), `${set} accepts damaged input`);
    record({ set, op: 'verify', iface: 'pure', ctx: c, msg: m, pk: p, pass: 0, ...fields });
  };
  // R; a secret and a path of FORS; then a chain and the path in each layer.
  const places = [0, 15, 16, 32, 16 + 14 * 13 * 16 - 1];
  for (let layer = 0; layer < 7; layer += 1) {
    const at = 16 + 14 * 13 * 16 + layer * 44 * 16;
    places.push(at + 16 * layer, at + 35 * 16 + 20 * layer, at + 44 * 16 - 1);
  }
  places.forEach((at, i) => {
    const bad = sig.slice();
    bad[at] ^= 1 << (i % 8);
    refuse({ like, len: sig.length, at, put: bad.slice(at, at + 1) }, bad, msg, pk, ctx);
  });
  [0, 16, 32, sig.length - 16, sig.length - 1, sig.length + 1, sig.length + 16].forEach((len) => {
    const bad = new Uint8Array(len);
    bad.set(sig.slice(0, len));
    refuse({ like, len, at: 0, put: '' }, bad, msg, pk, ctx);
  });
  const as = unchanged(like, sig);
  const flip = (v, at) => v.map((x, i) => (i === at ? x ^ 1 : x));
  refuse(as, sig, flip(msg, 31), pk, ctx);
  refuse(as, sig, msg.slice(1), pk, ctx);
  refuse(as, sig, msg, flip(pk, 0), ctx);
  refuse(as, sig, msg, flip(pk, 31), ctx);
  refuse(as, sig, msg, other, ctx);
  refuse(as, sig, msg, pk.slice(0, 31), ctx);
  refuse(as, sig, msg, pk, Uint8Array.from([...ctx, 0]));
  refuse(as, sig, msg, pk, pattern(256, 0, 0));
}

console.log('# Made by tools/starknet_slhdsa.mjs with starknet.js, commit 03a27fb.\n');

{
  const set = 'SLH-DSA-BLAKE2s-128s';
  const slh = slh_dsa_blake2s_128s;
  const d = data('blake2sTestData.json');
  const [skA, skB, pkA, pkB] = [d.secretKeyA, d.secretKeyB, d.publicKeyA, d.publicKeyB].map(bytes);
  const none = new Uint8Array(0);
  keygen(slh, set, skA, pkA);
  keygen(slh, set, skB, pkB);
  // Signed with randomness that is not in the test data.
  const [msg, sig] = [hash(d.msgHash), unpack(d.signatureA)];
  check(verdict(slh, sig, msg, pkA, none), `${set} signature of the test data`);
  const number = record({ set, op: 'verify', iface: 'pure', ctx: none, msg, pk: pkA, pass: 1, sig });
  damage(slh, set, [number, sig], msg, pkA, none, pkB);
  sign(slh, set, skB, msg, none, pattern(16, 37, 5));
  sign(slh, set, skA, pattern(100, 11, 3), pattern(255, 7, 1));
}
{
  const set = 'SLH-BLAKE2s-128s';
  const slh = tagged;
  const d = data('blake2sTaggedTestData.json');
  const [skA, skB, pkA, pkB] = [d.secretKeyA, d.secretKeyB, d.publicKeyA, d.publicKeyB].map(bytes);
  const ctx = new TextEncoder().encode('STARKNET/ACCOUNT-SIGNATURE/v0');
  keygen(slh, set, skA, pkA);
  keygen(slh, set, skB, pkB);
  const msg = hash(d.msgHash);
  const good = sign(slh, set, skA, msg, ctx, undefined, unpack(d.signatureA));
  damage(slh, set, good, msg, pkA, ctx, pkB);
  sign(slh, set, skB, hash(d.acceptHashAToB), ctx, undefined, unpack(d.acceptanceB));
  sign(slh, set, skB, pattern(100, 13, 9), new Uint8Array(0), pattern(16, 41, 2));
}
