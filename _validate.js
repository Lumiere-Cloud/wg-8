// Validation of JS WG-8 port against Python test_vectors.json
const fs = require('fs');
const IRRED_POLY_LOW = 0x1B;
const OMEGA = 0x02;

function mul(a, b) {
  let r = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) r ^= a;
    const carry = a & 0x80;
    a = (a << 1) & 0xFF;
    if (carry) a ^= IRRED_POLY_LOW;
    b >>= 1;
  }
  return r;
}
function pow(a, e) {
  if (a === 0) return e > 0 ? 0 : 1;
  let r = 1, base = a;
  while (e > 0) {
    if (e & 1) r = mul(r, base);
    base = mul(base, base);
    e >>= 1;
  }
  return r;
}
function trace(a) {
  let res = a, val = a;
  for (let i = 0; i < 7; i++) { val = mul(val, val); res ^= val; }
  return res & 1;
}
const wgp8 = x => pow(x, 19);
const wgt8 = x => trace(wgp8(x));

function hexToBytes(h) {
  const s = h.replace(/[^0-9a-f]/gi, '');
  const a = [];
  for (let i = 0; i < s.length; i += 2) a.push(parseInt(s.substr(i, 2), 16));
  return a;
}
function load(keyHex, ivHex) {
  const key = hexToBytes(keyHex), iv = hexToBytes(ivHex);
  const reg = new Array(20).fill(0);
  for (let i = 0; i < 10; i++) {
    reg[2 * i] = ((key[i] & 0x0F) << 4) | (iv[i] & 0x0F);
    reg[2 * i + 1] = (key[i] & 0xF0) | ((iv[i] >> 4) & 0x0F);
  }
  return reg;
}
function initStep(reg) {
  const L = mul(OMEGA, reg[0]) ^ reg[1] ^ reg[2] ^ reg[3] ^ reg[4] ^ reg[7] ^ reg[8] ^ reg[9];
  const fb = L ^ wgp8(reg[19]);
  for (let i = 0; i < 19; i++) reg[i] = reg[i + 1];
  reg[19] = fb;
}
function runStep(reg) {
  const L = mul(OMEGA, reg[0]) ^ reg[1] ^ reg[2] ^ reg[3] ^ reg[4] ^ reg[7] ^ reg[8] ^ reg[9];
  for (let i = 0; i < 19; i++) reg[i] = reg[i + 1];
  reg[19] = L;
  return wgt8(reg[19]);
}
function keystream(keyHex, ivHex, numBits) {
  const reg = load(keyHex, ivHex);
  for (let i = 0; i < 40; i++) initStep(reg);
  const nBytes = (numBits + 7) >> 3;
  const out = new Array(nBytes).fill(0);
  for (let i = 0; i < numBits; i++) {
    const bit = runStep(reg);
    out[i >> 3] |= bit << (7 - (i & 7));
  }
  return out.map(b => b.toString(16).padStart(2, '0')).join('');
}

const vectors = JSON.parse(fs.readFileSync('test_vectors.json', 'utf8'));
let pass = 0, fail = 0;
for (const v of vectors) {
  const got = keystream(v.key, v.iv, v.length * 8);
  if (got === v.keystream) { pass++; }
  else { fail++; console.log('FAIL', v.key, v.iv, 'expected', v.keystream, 'got', got); }
}
console.log(`\nPASS ${pass} / ${vectors.length}, FAIL ${fail}`);
// also verify WGP-8 is a permutation
const seen = new Set();
for (let x = 0; x < 256; x++) seen.add(wgp8(x));
console.log('WGP-8 distinct outputs:', seen.size, '(should be 256)');
