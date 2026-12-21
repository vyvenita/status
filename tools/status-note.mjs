// the status note: a second way to reach people when the main site is dark. one plain page and
// one signed file, made here and put on a host that shares nothing with the main stack (another company, another
// account, another domain), ready ahead. the page has no script, no font, no picture and no tracker: it opens on any
// device and any line. a note is only ever written signed, and the page says in plain words who can check it and how.
//   node tools/status-note.mjs keygen --out=<dir>                      a signing key pair (ed25519); the private half stays off every repo
//   node tools/status-note.mjs write  --key=<private.pem> --site="the name people know" --state=ok|partial|down \
//                                      --text="one plain line" [--next="when the next note comes"] [--out=status]
//   node tools/status-note.mjs verify --pub=<public.pem> [--dir=status]  the note is whole and signed by that key
//   node tools/status-note.mjs apart <dir or note.json> <dir or note.json> ...  each site's notes use a key of their own
//       : two sites whose notes share a key can be matched by anyone who compares them; write --apart=<the other
//        site's dir or note.json> refuses to sign with that site's key
//   node tools/status-note.mjs --selftest                                a throwaway key: a signed note passes; an edited
//        line, an edited page, another key and an unsigned note are each refused
// what it does not do: it does not publish. putting the folder on the outside host is one copy by hand (docs/status-note.md),
// on purpose: on the bad day the main stack's own pipelines are what can't be trusted.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const STATES = { ok: 'everything is working', partial: 'some parts are not working', down: 'the site is not working right now' };
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const body = (n) => JSON.stringify([n.site, n.state, n.text, n.next || '', n.at]);

export function page(n) {
  const when = n.at.replace('T', ' ').slice(0, 16) + ' utc';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow, noarchive">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>status: ${esc(n.site)}</title>
<style>
:root{color-scheme:light dark}
body{font:18px/1.55 system-ui,sans-serif;max-width:34rem;margin:0 auto;padding:2rem 1.25rem}
h1{font-size:1.25rem;margin:0 0 1.5rem}
p{margin:0 0 1rem}
.state{font-size:1.5rem;font-weight:600}
.small{font-size:.875rem;opacity:.8;overflow-wrap:anywhere}
</style>
</head>
<body>
<main>
<h1>status: ${esc(n.site)}</h1>
<p class="state">${esc(STATES[n.state])}</p>
<p>${esc(n.text)}</p>
${n.next ? `<p>${esc(n.next)}</p>\n` : ''}<p class="small">written ${esc(when)}. this page lives on a separate host on purpose, so it still opens when the site does not. it uses no cookies, scripts or trackers.</p>
<p class="small">this note is signed. the file <a href="note.json">note.json</a> beside this page carries the same words and a signature anyone holding the site's public status key can check.</p>
</main>
</body>
</html>
`;
}

export function write({ key, site, state, text, next = '', at = new Date().toISOString() }) {
  if (!STATES[state]) throw new Error(`state must be one of: ${Object.keys(STATES).join(', ')}`);
  if (!String(site || '').trim() || !String(text || '').trim()) throw new Error('a note needs --site and --text');
  if (/[<>]/.test(site + text + next)) throw new Error('plain words only: no < or > in a note');
  if (!key) throw new Error('a note is only written signed: give --key=<private.pem>');
  const n = { site: site.trim(), state, text: text.trim(), next: next.trim(), at };
  const priv = crypto.createPrivateKey(key);
  n.key = crypto.createHash('sha256').update(crypto.createPublicKey(priv).export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
  const html = page(n);
  n.page_sha256 = crypto.createHash('sha256').update(html).digest('hex');
  n.sig = crypto.sign(null, Buffer.from(body(n) + n.page_sha256), priv).toString('base64');
  return { note: n, html };
}
export function verify(note, html, pub) {
  try {
    if (!note || !note.sig) return { ok: false, why: 'the note is not signed' };
    const k = crypto.createPublicKey(pub);
    if (!crypto.verify(null, Buffer.from(body(note) + note.page_sha256), k, Buffer.from(note.sig, 'base64'))) return { ok: false, why: 'the signature does not match this note and key' };
    if (crypto.createHash('sha256').update(html).digest('hex') !== note.page_sha256) return { ok: false, why: 'the page is not the one that was signed' };
    if (page(note) !== html) return { ok: false, why: 'the page says something the signed note does not' };
    return { ok: true, why: `signed ${note.at}, state ${note.state}` };
  } catch (e) { return { ok: false, why: String(e.message || e).split('\n')[0] }; }
}
export const fingerprint = (pem) => crypto.createHash('sha256').update(crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16);
// notes signed with the same key: [[a, b], ...] by name. a note with no key field is read as unknown, never as apart
export function apart(notes) { const seen = new Map(), same = [], unknown = []; for (const [name, n] of notes) { if (!n || !n.key) { unknown.push(name); continue; } if (seen.has(n.key)) same.push([seen.get(n.key), name]); else seen.set(n.key, name); } return { same, unknown }; }
const readNote = (p) => JSON.parse(fs.readFileSync(fs.existsSync(p) && fs.statSync(p).isDirectory() ? path.join(p, 'note.json') : p, 'utf8'));
export function keygen() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { pub: publicKey.export({ type: 'spki', format: 'pem' }), priv: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
}

function selftest() {
  let ok = 0, bad = 0; const say = (c, m) => { c ? ok++ : bad++; console.log(`${c ? 'ok  ' : 'FAIL'} ${m}`); };
  const a = keygen(), b = keygen();
  const { note, html } = write({ key: a.priv, site: 'a sample site', state: 'down', text: 'we know, and we are working on it.', next: 'next note by 5 pm pacific.', at: '2026-01-01T00:00:00.000Z' });
  say(verify(note, html, a.pub).ok, 'a signed note and its page pass with the right key');
  say(!verify({ ...note, text: 'all fine, pay here' }, html, a.pub).ok, 'an edited line in the note is refused');
  say(!verify(note, html.replace('we know', 'send money'), a.pub).ok, 'an edited page is refused');
  say(!verify(note, html, b.pub).ok, 'another key is refused');
  say(!verify({ ...note, sig: '' }, html, a.pub).ok, 'an unsigned note is refused');
  let refused = false; try { write({ site: 's', state: 'ok', text: 't' }); } catch { refused = true; }
  say(refused, 'a note is never written without a key');
  refused = false; try { write({ key: a.priv, site: 's', state: 'ok', text: '<script>x</script>' }); } catch { refused = true; }
  say(refused, 'markup in a note is refused');
  say(!/<script|<img|<link|https?:\/\//.test(html) && html.includes("default-src 'none'"), 'the page has no script, picture, outside address or tracker');
  say(write({ key: a.priv, site: 's', state: 'ok', text: 't', at: '2026-01-01T00:00:00.000Z' }).html === write({ key: a.priv, site: 's', state: 'ok', text: 't', at: '2026-01-01T00:00:00.000Z' }).html, 'the same note makes the same page, byte for byte');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'status-note-'));
  try { fs.writeFileSync(path.join(tmp, 'index.html'), html); fs.writeFileSync(path.join(tmp, 'note.json'), JSON.stringify(note, null, 1));
    say(verify(JSON.parse(fs.readFileSync(path.join(tmp, 'note.json'), 'utf8')), fs.readFileSync(path.join(tmp, 'index.html'), 'utf8'), a.pub).ok, 'the two files read back from disk still pass');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  const c = keygen(), n1 = write({ key: a.priv, site: 'one', state: 'ok', text: 't' }).note, n2 = write({ key: a.priv, site: 'two', state: 'ok', text: 't' }).note, n3 = write({ key: c.priv, site: 'two', state: 'ok', text: 't' }).note;
  say(apart([['one', n1], ['two', n2]]).same.length === 1 && !apart([['one', n1], ['two', n3]]).same.length, 'two sites signing with one key are named; a key each passes');
  say(apart([['one', n1], ['old', { site: 'x' }]]).unknown[0] === 'old', 'a note with no key field is unknown, never counted as apart');
  say(n1.key === fingerprint(a.pub), 'a note names its key by the same short print keygen shows');
  console.log(`status note self test: ${ok} ok, ${bad} failed`); process.exit(bad ? 1 : 0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2); const val = (k) => argv.find((x) => x.startsWith(k + '='))?.slice(k.length + 1);
  const cmd = argv.find((x) => !x.startsWith('--'));
  try {
    if (argv.includes('--selftest')) selftest();
    else if (cmd === 'keygen') {
      const out = path.resolve(val('--out') || '.'); const k = keygen(); fs.mkdirSync(out, { recursive: true });
      for (const f of ['status-key.pem', 'status-key.pub.pem']) if (fs.existsSync(path.join(out, f))) throw new Error(`${f} is already there; nothing written`);
      fs.writeFileSync(path.join(out, 'status-key.pem'), k.priv, { mode: 0o600 }); fs.writeFileSync(path.join(out, 'status-key.pub.pem'), k.pub);
      console.log(`made status-key.pem (keep it in the password manager, never in a repo or a chat) and status-key.pub.pem (fine to share) in ${out}; its print is ${fingerprint(k.pub)}`);
    } else if (cmd === 'write') {
      const kf = val('--key'), other = val('--apart');
      if (kf && other && readNote(path.resolve(other)).key === fingerprint(fs.readFileSync(kf))) throw new Error('that key already signs the other site\'s notes; each site keeps a key of its own (nothing written)');
      const { note, html } = write({ key: kf ? fs.readFileSync(kf) : null, site: val('--site'), state: val('--state'), text: val('--text'), next: val('--next') || '' });
      const out = path.resolve(val('--out') || 'status'); fs.mkdirSync(out, { recursive: true });
      fs.writeFileSync(path.join(out, 'index.html'), html); fs.writeFileSync(path.join(out, 'note.json'), JSON.stringify(note, null, 1) + '\n');
      console.log(`wrote ${out}/index.html and note.json (${note.state}); copy both to the outside host`);
    } else if (cmd === 'verify') {
      const dir = path.resolve(val('--dir') || 'status');
      const r = verify(JSON.parse(fs.readFileSync(path.join(dir, 'note.json'), 'utf8')), fs.readFileSync(path.join(dir, 'index.html'), 'utf8'), fs.readFileSync(val('--pub')));
      console.log(`status note: ${r.ok ? 'ok' : 'REFUSED'}, ${r.why}`); process.exit(r.ok ? 0 : 1);
    } else if (cmd === 'apart') {
      const paths = argv.filter((x) => !x.startsWith('--') && x !== 'apart'); if (paths.length < 2) throw new Error('give two or more notes (a folder or a note.json each)');
      const r = apart(paths.map((p) => [p, readNote(path.resolve(p))]));
      r.same.forEach(([x, y]) => console.log(`FAIL ${x} and ${y} are signed with one key, so anyone comparing them can tell they come from the same holder`));
      r.unknown.forEach((x) => console.log(`FAIL ${x} names no key; write it again with this tool`));
      console.log(r.same.length || r.unknown.length ? 'status note: not apart' : `status note: apart, ${paths.length} notes, ${paths.length} keys`); process.exit(r.same.length || r.unknown.length ? 1 : 0);
    } else { console.log('use: keygen | write | verify | apart, or --selftest'); process.exit(2); }
  } catch (e) { console.error(`status note: ${e.message}`); process.exit(1); }
}
