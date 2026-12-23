// What the page of a hosted Construct checks itself (HOSTED.md, "What the
// page verifies"): it recomputes, in the browser, the hashes of the records
// the Construct serves for what is on screen, and compares them with the
// commits it reads itself from the Exchange's public commit endpoint. The
// Construct is the verifier of record (signatures, streams, the omission
// check); this file holds the browser's own check of the hashes and nothing
// else. It verifies no signature.
//
// Written here, without a library: canonical JSON (RFC 8785, spec §5.3),
// with the refusals of input outside I-JSON (RFC 7493); the canonical
// timestamp form (§5.3); the "sha256:" hashes and proof_hash (§5.5), with the
// formula the sketch's spec_version selects. SHA-256 is WebCrypto's.
//
// Records are hashed as received: a text is parsed into a tree that keeps
// every member as written (parseJSON), and a member of that tree is hashed
// from the tree, never from a value JSON.parse made of it.

// ── Canonical JSON ──────────────────────────────────────────────────────────

// CanonicalError is the refusal of a text that has no canonical form:
// reason is "syntax", "duplicate_member", "lone_surrogate", "integer_range",
// or "number_range".
export class CanonicalError extends Error {
  constructor(reason, message) {
    super(message);
    this.name = 'CanonicalError';
    this.reason = reason;
  }
}

const MAX_SAFE = 9007199254740991n;

// A tree: {t: 'o', m: [[name, node], …]}, {t: 'a', v: [node, …]},
// {t: 's', v: string}, {t: 'n', v: number}, {t: 'b', v: boolean}, {t: 'z'}.

function loneSurrogate(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (d >= 0xdc00 && d <= 0xdfff) { i++; continue; }
      return true;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

// parseJSON reads a JSON text into a tree, and refuses (CanonicalError) a
// text that is not JSON, an object with two members of the same name, a
// string or name with a surrogate that is not part of a pair, an integer
// literal beyond 2^53 − 1, and a number beyond the range of a double.
export function parseJSON(text) {
  const s = String(text);
  let i = 0;
  const fail = (reason, what) => { throw new CanonicalError(reason, what + ' at ' + i); };
  const ws = () => { while (i < s.length && (s[i] === ' ' || s[i] === '\t' || s[i] === '\n' || s[i] === '\r')) i++; };
  function str() {
    i++; // the opening quote
    let out = '';
    for (;;) {
      if (i >= s.length) fail('syntax', 'an unterminated string');
      const c = s[i];
      const code = s.charCodeAt(i);
      if (c === '"') { i++; break; }
      if (code < 0x20) fail('syntax', 'a control character in a string');
      if (c !== '\\') { out += c; i++; continue; }
      const e = s[i + 1];
      i += 2;
      switch (e) {
        case '"': out += '"'; break;
        case '\\': out += '\\'; break;
        case '/': out += '/'; break;
        case 'b': out += '\b'; break;
        case 'f': out += '\f'; break;
        case 'n': out += '\n'; break;
        case 'r': out += '\r'; break;
        case 't': out += '\t'; break;
        case 'u': {
          const hex = s.slice(i, i + 4);
          if (!/^[0-9a-fA-F]{4}$/.test(hex)) fail('syntax', 'a bad \\u escape');
          out += String.fromCharCode(parseInt(hex, 16));
          i += 4;
          break;
        }
        default: fail('syntax', 'a bad escape');
      }
    }
    if (loneSurrogate(out)) fail('lone_surrogate', 'a lone surrogate');
    return out;
  }
  function num() {
    const m = /^-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(s.slice(i));
    if (!m) fail('syntax', 'a bad number');
    const literal = m[0];
    i += literal.length;
    if (!m[1] && !m[2]) {
      const big = BigInt(literal);
      if (big > MAX_SAFE || big < -MAX_SAFE) fail('integer_range', 'an integer beyond 2^53 - 1');
    }
    const v = Number(literal);
    if (!Number.isFinite(v)) fail('number_range', 'a number beyond the range of a double');
    return { t: 'n', v: Object.is(v, -0) ? 0 : v };
  }
  function value() {
    ws();
    const c = s[i];
    if (c === '{') {
      i++;
      const members = [];
      const seen = new Set();
      ws();
      if (s[i] === '}') { i++; return { t: 'o', m: members }; }
      for (;;) {
        ws();
        if (s[i] !== '"') fail('syntax', 'a member name expected');
        const name = str();
        if (seen.has(name)) fail('duplicate_member', 'a duplicate member name');
        seen.add(name);
        ws();
        if (s[i] !== ':') fail('syntax', '":" expected');
        i++;
        members.push([name, value()]);
        ws();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === '}') { i++; return { t: 'o', m: members }; }
        fail('syntax', '"," or "}" expected');
      }
    }
    if (c === '[') {
      i++;
      const items = [];
      ws();
      if (s[i] === ']') { i++; return { t: 'a', v: items }; }
      for (;;) {
        items.push(value());
        ws();
        if (s[i] === ',') { i++; continue; }
        if (s[i] === ']') { i++; return { t: 'a', v: items }; }
        fail('syntax', '"," or "]" expected');
      }
    }
    if (c === '"') return { t: 's', v: str() };
    if (c === '-' || (c >= '0' && c <= '9')) return num();
    for (const [word, node] of [['true', { t: 'b', v: true }], ['false', { t: 'b', v: false }], ['null', { t: 'z' }]]) {
      if (s.startsWith(word, i)) { i += word.length; return node; }
    }
    return fail('syntax', 'a value expected');
  }
  const out = value();
  ws();
  if (i !== s.length) fail('syntax', 'text after the value');
  return out;
}

// canonical is the RFC 8785 serialization of a tree: members sorted by the
// UTF-16 code units of their names, no insignificant whitespace, strings
// with only the escapes JSON requires, numbers in the ECMAScript form.
export function canonical(node) {
  switch (node.t) {
    case 'o': {
      const members = node.m.slice().sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
      return '{' + members.map(([k, v]) => JSON.stringify(k) + ':' + canonical(v)).join(',') + '}';
    }
    case 'a': return '[' + node.v.map(canonical).join(',') + ']';
    case 's': return JSON.stringify(node.v);
    case 'n': return String(node.v);
    case 'b': return node.v ? 'true' : 'false';
    default: return 'null';
  }
}

// canonicalText is the canonical form of a JSON text.
export function canonicalText(text) { return canonical(parseJSON(text)); }

// member returns the member of an object node, or undefined.
export function member(node, name) {
  if (!node || node.t !== 'o') return undefined;
  const found = node.m.find(([k]) => k === name);
  return found ? found[1] : undefined;
}

// at follows a path of member names.
export function at(node, ...path) {
  let n = node;
  for (const name of path) n = member(n, name);
  return n;
}

// stringOf is a string node's value, or undefined.
export function stringOf(node) { return node && node.t === 's' ? node.v : undefined; }

// plain is the JavaScript value of a tree (for reading, never for hashing).
export function plain(node) {
  if (!node) return undefined;
  switch (node.t) {
    case 'o': return Object.fromEntries(node.m.map(([k, v]) => [k, plain(v)]));
    case 'a': return node.v.map(plain);
    case 'z': return null;
    default: return node.v;
  }
}

// ── Hashes ──────────────────────────────────────────────────────────────────

const HEX = Array.from({ length: 256 }, (_, n) => n.toString(16).padStart(2, '0'));

export async function sha256Hex(text) {
  const subtle = globalThis.crypto && globalThis.crypto.subtle;
  if (!subtle) throw new Error('this browser cannot compute SHA-256');
  const digest = new Uint8Array(await subtle.digest('SHA-256', new TextEncoder().encode(text)));
  let out = '';
  for (const b of digest) out += HEX[b];
  return out;
}

// hashOf is "sha256:" and the digest of a node's canonical JSON (§5.3).
export async function hashOf(node) { return 'sha256:' + await sha256Hex(canonical(node)); }

export const isHash = (s) => typeof s === 'string' && /^sha256:[0-9a-f]{64}$/.test(s);
export const isProofHash = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);

// canonicalTimestamp rewrites an RFC 3339 timestamp with a zone in the
// canonical form of §5.3: UTC, "Z", at most microseconds (finer truncated),
// trailing fractional zeros stripped. It throws on anything else.
export function canonicalTimestamp(text) {
  const m = /^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?([Zz]|[+-]\d{2}:\d{2})$/.exec(String(text));
  if (!m) throw new Error('not an RFC 3339 timestamp with a zone');
  const [y, mo, d, hh, mi, ss] = m.slice(1, 7).map(Number);
  let offset = 0;
  if (m[8] !== 'Z' && m[8] !== 'z') {
    const oh = Number(m[8].slice(1, 3));
    const om = Number(m[8].slice(4, 6));
    if (oh > 23 || om > 59) throw new Error('a zone out of range');
    offset = (oh * 60 + om) * (m[8][0] === '-' ? -1 : 1);
  }
  if (mo < 1 || mo > 12 || d < 1 || hh > 23 || mi > 59 || ss > 59) throw new Error('a field out of range');
  const day = new Date(0);
  day.setUTCFullYear(y, mo - 1, d);
  if (day.getUTCDate() !== d) throw new Error('a day out of range');
  const micro = m[7] ? Number((m[7].slice(0, 6) + '000000').slice(0, 6)) : 0;
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(hh, mi - offset, ss, 0);
  const iso = t.toISOString();
  const base = iso.startsWith('+') || iso.startsWith('-') ? null : iso.slice(0, 19);
  if (!base) throw new Error('a year out of range');
  const frac = micro ? '.' + String(micro).padStart(6, '0').replace(/0+$/, '') : '';
  return base + frac + 'Z';
}

// formulaOf is the proof_hash formula a spec_version selects (§5.5):
// "v0.3", "v0.2.1", or null.
export function formulaOf(specVersion) {
  if (typeof specVersion !== 'string') return null;
  if (specVersion.startsWith('0.3.')) return 'v0.3';
  if (specVersion.startsWith('0.2.')) return 'v0.2.1';
  return null;
}

// proofHashMessage and proofHash compute proof_hash (§5.5) from a Proof
// Sketch (a tree), with the one formula its spec_version selects.
export function proofHashMessage(sketch) {
  const meta = member(sketch, 'atp_metadata');
  const crypto = member(sketch, 'cryptography');
  const formula = formulaOf(stringOf(member(meta, 'spec_version')));
  if (!formula) throw new Error('spec_version selects no proof_hash formula');
  const parts = [
    stringOf(member(meta, 'system_uri')), stringOf(member(meta, 'task_id')),
    stringOf(member(crypto, 'invocation_hash')), stringOf(member(crypto, 'outcome_hash')), stringOf(member(crypto, 'dependencies_hash')),
  ];
  if (parts.some((p) => !p)) throw new Error('the sketch lacks a term of proof_hash');
  const timestamp = stringOf(member(sketch, 'timestamp'));
  if (!timestamp) throw new Error('the sketch carries no timestamp');
  parts.push(canonicalTimestamp(timestamp));
  const classification = member(crypto, 'classification_hash');
  if (formula === 'v0.3') {
    if (!isHash(stringOf(classification))) throw new Error('a v0.3 sketch carries classification_hash');
    parts.push(classification.v);
  } else if (classification !== undefined) {
    throw new Error('a v0.2.1 sketch carries no classification_hash');
  }
  return parts.join('|');
}

export async function proofHash(sketch) { return sha256Hex(proofHashMessage(sketch)); }

// ── A record against its commit ─────────────────────────────────────────────

// checkSketch checks a Proof Sketch as the Exchange serves it against
// itself: dependencies_hash and, for v0.3, classification_hash recomputed
// from what it carries, and its proof_hash. It returns the proof_hash.
export async function checkSketch(sketch) {
  const meta = member(sketch, 'atp_metadata');
  const crypto = member(sketch, 'cryptography');
  if (!meta || meta.t !== 'o' || !crypto || crypto.t !== 'o') throw new Mismatch('the commit is not a Proof Sketch');
  let deps = member(sketch, 'dependencies');
  if (!deps || deps.t === 'z') deps = { t: 'a', v: [] };
  if (await hashOf(deps) !== stringOf(member(crypto, 'dependencies_hash'))) throw new Mismatch('the committed dependencies do not hash to their committed hash');
  const formula = formulaOf(stringOf(member(meta, 'spec_version')));
  if (formula === 'v0.3') {
    const classification = member(meta, 'classification');
    if (!classification || classification.t !== 'o') throw new Mismatch('the commit carries no classification');
    if (await hashOf(classification) !== stringOf(member(crypto, 'classification_hash'))) throw new Mismatch('the committed classification does not hash to its committed hash');
  }
  try {
    return await proofHash(sketch);
  } catch (e) {
    throw new Mismatch('the commit\'s proof hash cannot be computed: ' + e.message);
  }
}

// Mismatch is a record that does not match its commit.
export class Mismatch extends Error {
  constructor(message) { super(message); this.name = 'Mismatch'; }
}

// Pending is a commit that cannot be read yet (not committed, or the
// Exchange could not be reached).
export class Pending extends Error {
  constructor(message) { super(message); this.name = 'Pending'; }
}

const WHAT = { turn: 'the turn\'s record', use: 'the record of a tool', session: 'the session\'s record' };

// checkRecord checks one record the Construct served (a tree: {role,
// system_id, task_id, invocation?, outcome?}) against its commit as the
// Exchange serves it (a tree: {proof_sketch, proof_hash?, …}). It returns
// the proof_hash it recomputed, or throws Mismatch.
export async function checkRecord(record, commit) {
  const what = WHAT[stringOf(member(record, 'role'))] || 'a record';
  const systemId = stringOf(member(record, 'system_id'));
  const taskId = stringOf(member(record, 'task_id'));
  const sketch = member(commit, 'proof_sketch');
  if (!sketch || sketch.t !== 'o') throw new Mismatch('the platform serves no commit for ' + what);
  const meta = member(sketch, 'atp_metadata');
  const uri = stringOf(member(meta, 'system_uri')) || '';
  if (stringOf(member(meta, 'task_id')) !== taskId || !uri.endsWith('/systems/' + systemId)) {
    throw new Mismatch('the platform\'s commit is of another Task than ' + what);
  }
  const computed = await checkSketch(sketch);
  const served = member(commit, 'proof_hash');
  if (served !== undefined && served.t !== 'z' && stringOf(served) !== computed) {
    throw new Mismatch('the platform\'s commit of ' + what + ' does not hash to the proof hash it states');
  }
  const crypto = member(sketch, 'cryptography');
  for (const part of ['invocation', 'outcome']) {
    const node = member(record, part);
    if (node === undefined) continue;
    if (node.t !== 'o' || await hashOf(node) !== stringOf(member(crypto, part + '_hash'))) {
      throw new Mismatch('the ' + part + ' of ' + what + ' does not match what the platform committed');
    }
  }
  return computed;
}

// checkTurn checks the records of one turn (the tree the Construct served:
// {records: […]}) against the commits that commitOf (system_id, task_id)
// reads from the Exchange (a tree, or a thrown Pending), and the answer
// shown against the agent Task's recorded outcome. It returns {status:
// "verified" | "mismatch" | "pending", detail}.
export async function checkTurn(item, served, commitOf) {
  const records = member(served, 'records');
  if (!records || records.t !== 'a' || !records.v.length) return { status: 'pending', detail: 'the Construct serves no record of this turn yet' };
  const turn = records.v.find((r) => stringOf(member(r, 'role')) === 'turn');
  if (!turn) return { status: 'pending', detail: 'the Construct serves no record of the agent\'s Task for this turn' };
  try {
    const hashes = new Map();
    let session = records.v.find((r) => stringOf(member(r, 'role')) === 'session');
    for (const record of records.v) {
      const systemId = stringOf(member(record, 'system_id'));
      const taskId = stringOf(member(record, 'task_id'));
      if (!systemId || !taskId) throw new Mismatch('a record names no Task');
      let commit;
      try {
        commit = await commitOf(systemId, taskId);
      } catch (e) {
        // A session still open, or held, is not committed yet: the turn
        // is checked without it.
        if (record === session && e instanceof Pending) { session = undefined; continue; }
        throw e;
      }
      hashes.set(record, await checkRecord(record, commit));
    }
    // The answer on screen is the one the agent recorded.
    const response = at(turn, 'outcome', 'result', 'response');
    if (response && response.t === 's' && typeof item.answer === 'string' && item.answer !== response.v) {
      throw new Mismatch('the answer shown is not the one the agent recorded');
    }
    // The session's index, when its record is served, names this turn by
    // the proof hash recomputed here.
    const tasks = session ? at(session, 'outcome', 'result', 'response', 'tasks') : undefined;
    if (tasks && tasks.t === 'a') {
      const id = stringOf(member(turn, 'task_id'));
      const entry = tasks.v.find((e) => stringOf(member(e, 'task_id')) === id);
      if (!entry || stringOf(member(entry, 'proof_hash')) !== hashes.get(turn)) {
        throw new Mismatch('the session\'s record does not name this turn\'s commit');
      }
    }
    return { status: 'verified', detail: '' };
  } catch (e) {
    if (e instanceof Mismatch) return { status: 'mismatch', detail: e.message };
    if (e instanceof Pending) return { status: 'pending', detail: e.message };
    if (e instanceof CanonicalError) return { status: 'mismatch', detail: 'a record has no canonical form (' + e.reason + ')' };
    return { status: 'pending', detail: (e && e.message) || 'the check could not be made' };
  }
}
