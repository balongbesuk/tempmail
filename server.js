// TempMail pribadi — terima email saja, inbox web berpassword, auto-hapus 24 jam.
// Zero-dependency Node.js. Env: DOMAIN, WEB_PORT, ACCESS_PASSWORD, SESSION_SECRET, DATA_DIR, WEBHOOK_SECRET
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const DOMAIN = (process.env.DOMAIN || '').toLowerCase();
const WEB_PORT = +(process.env.WEB_PORT || 8790);
const PASSWORD = process.env.ACCESS_PASSWORD || '', SECRET = process.env.SESSION_SECRET || '';
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET || '';
// Fail-closed: placeholder contoh / secret pendek tidak boleh jalan apa adanya.
const PLACEHOLDER = /^(GANTI|contoh|example|changeme|password|secret)/i;
const configErrors = [];
if (!DOMAIN || DOMAIN === 'contoh.com' || !/^[a-z0-9.-]+\.[a-z]{2,}$/.test(DOMAIN)) configErrors.push('DOMAIN wajib diisi domain aslimu');
if (PASSWORD.length < 12 || PLACEHOLDER.test(PASSWORD)) configErrors.push('ACCESS_PASSWORD wajib >=12 karakter dan bukan placeholder');
if (SECRET.length < 32 || PLACEHOLDER.test(SECRET)) configErrors.push('SESSION_SECRET wajib >=32 karakter acak');
if (WEBHOOK_SECRET.length < 32 || PLACEHOLDER.test(WEBHOOK_SECRET)) configErrors.push('WEBHOOK_SECRET wajib >=32 karakter acak');
if (configErrors.length) { console.error('Konfigurasi TempMail belum aman:\n- ' + configErrors.join('\n- ')); process.exit(1); }
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const TTL = 24 * 3600 * 1000, MAX_SIZE = 1024 * 1024, MAX_PER_ADDR = 100;
fs.mkdirSync(DATA, { recursive: true });
const DBF = path.join(DATA, 'mail.json');
let db = { addresses: {}, messages: [] };
try { db = JSON.parse(fs.readFileSync(DBF, 'utf8')); } catch {}
// Simpan atomik: tulis file sementara (600) lalu rename, agar mati di tengah
// tulis tidak merusak mail.json.
const save = () => {
  const tmp = DBF + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db), { mode: 0o600 });
  fs.chmodSync(tmp, 0o600);
  fs.renameSync(tmp, DBF);
};
function cleanup() {
  const now = Date.now();
  // Migrasi sekali jalan: email lama ber-raw di-parse jadi teks lalu raw dibuang.
  for (const m of db.messages) if (m.raw) {
    try { const p = parseRaw(m.raw); m.subject = p.subject; m.from = p.from || m.from; m.text = p.text; m.code = p.code; if (!Array.isArray(m.attachments)) m.attachments = p.attachments; } catch {}
    delete m.raw;
  }
  db.messages = db.messages.filter(m => now - m.at < TTL);
  for (const a of Object.keys(db.addresses)) if (now - db.addresses[a] > TTL) delete db.addresses[a];
  // Hanya satu alamat aktif: sisakan yang terbaru, hapus alamat lama + emailnya.
  const addrs = Object.keys(db.addresses).sort((x, y) => db.addresses[y] - db.addresses[x]);
  if (addrs.length > 1) {
    const keep = addrs[0];
    db.addresses = { [keep]: db.addresses[keep] };
    db.messages = db.messages.filter(m => m.to === keep);
  }
  save();
}
setInterval(cleanup, 3600 * 1000); cleanup();

// ---------- Parsing MIME ----------
function decodeHeader(v) {
  return (v || '').replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (_, cs, enc, txt) => {
    try {
      const buf = enc.toLowerCase() === 'b' ? Buffer.from(txt, 'base64')
        : Buffer.from(txt.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), 'latin1');
      return buf.toString(/iso-8859|latin/i.test(cs) ? 'latin1' : 'utf8');
    } catch { return txt; }
  }).replace(/\s+/g, ' ').trim();
}
function parseHeaders(head) {
  const unfolded = head.replace(/\r?\n[ \t]+/g, ' ');
  const h = {};
  for (const line of unfolded.split(/\r?\n/)) {
    const i = line.indexOf(':');
    if (i > 0) h[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  return h;
}
function decodeBodyBuffer(body, enc) {
  if (/base64/i.test(enc || '')) return Buffer.from(String(body).replace(/[^A-Za-z0-9+/=]/g, ''), 'base64');
  if (/quoted-printable/i.test(enc || '')) {
    const clean = String(body).replace(/=\r?\n/g, '');
    const bytes = [];
    for (let i = 0; i < clean.length; i++) {
      if (clean[i] === '=' && /^[0-9a-f]{2}$/i.test(clean.slice(i + 1, i + 3))) { bytes.push(parseInt(clean.slice(i + 1, i + 3), 16)); i += 2; }
      else bytes.push(clean.charCodeAt(i) & 0xff);
    }
    return Buffer.from(bytes);
  }
  return Buffer.from(String(body), 'latin1');
}
function decodeBody(body, enc, charset) {
  const buf = decodeBodyBuffer(body, enc);
  try { return new TextDecoder(charset || 'utf-8').decode(buf); }
  catch { return buf.toString('utf8'); }
}
// ---------- Lampiran: metadata + batas aman ----------
const DANGEROUS_EXT = new Set(['exe','bat','cmd','com','scr','pif','msi','msp','cpl','hta','js','jse','vbs','vbe','wsf','wsh','ps1','psm1','reg','lnk','url','jar','class','apk','dex','html','htm','shtml','svg','xml','xsl','swf','dll','sys','drv','ocx','inf','scf','gadget','application','xbap','xap','sh','bash','zsh','run','bin','elf','dmg','pkg','deb','rpm','iso','img','vhd','vhdx','docm','xlsm','pptm']);
const MAX_ATTACH_EACH = 512 * 1024, MAX_ATTACH_TOTAL = 768 * 1024, MAX_ATTACH_COUNT = 10;
function attachmentExt(name) {
  const m = String(name || '').toLowerCase().match(/\.([a-z0-9]{1,10})$/);
  return m ? m[1] : '';
}
function isDangerousAttachment(a) {
  const name = String(a.name || '').toLowerCase();
  if (DANGEROUS_EXT.has(attachmentExt(name))) return true;
  if (/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|zip|txt)\.[a-z0-9]{1,10}$/.test(name)) return true;
  return /^(application\/(x-msdownload|x-executable|x-msdos-program|x-sh|x-bat)|text\/(html|javascript)|image\/svg\+xml)/i.test(a.type || '');
}
function paramValue(header, key) {
  const star = new RegExp(key + "\\*\\s*=\\s*(?:[^']*)'[^']*'([^;]+)", 'i').exec(header || '');
  if (star) { try { return decodeURIComponent(star[1].trim().replace(/^"|"$/g, '')); } catch { return star[1].trim(); } }
  const m = new RegExp(key + '\\s*=\\s*(?:"([^"]*)"|([^;]+))', 'i').exec(header || '');
  return m ? (m[1] !== undefined ? m[1] : m[2].trim()) : '';
}
function safeFilename(name, fallback) {
  let n = decodeHeader(String(name || '')).replace(/[\\/]+/g, '_').replace(/[\u0000-\u001f\u007f<>:"|?*]/g, '_').trim();
  n = n.replace(/^\.+/, '').slice(0, 120);
  return n || fallback;
}
function makeAttachment(headers, body, state) {
  const ct = (headers['content-type'] || 'application/octet-stream').split(';')[0].trim().toLowerCase() || 'application/octet-stream';
  const rawName = paramValue(headers['content-disposition'], 'filename') || paramValue(headers['content-type'], 'name');
  const name = safeFilename(rawName, 'lampiran');
  let buf;
  try { buf = decodeBodyBuffer(body, headers['content-transfer-encoding']); } catch { buf = Buffer.alloc(0); }
  const tooLarge = buf.length > MAX_ATTACH_EACH || state.total + buf.length > MAX_ATTACH_TOTAL;
  const att = { name, type: ct, size: buf.length, dangerous: false, tooLarge, dataB64: '' };
  att.dangerous = isDangerousAttachment(att);
  if (!tooLarge && !att.dangerous) { att.dataB64 = buf.toString('base64'); state.total += buf.length; }
  return att;
}
function decodeEntities(t) {
  return String(t || '')
    .replace(/&nbsp;?/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"').replace(/&#0?39;|&apos;/gi, "'").replace(/&zwnj;|&zwj;|&shy;/gi, '')
    .replace(/&#(\d+);/g, (_, n) => { try { return String.fromCodePoint(+n); } catch { return ''; } })
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => { try { return String.fromCodePoint(parseInt(n, 16)); } catch { return ''; } });
}
// Buang sisa CSS yang bocor sebagai teks (blok <style> tak tertutup, text/plain hasil
// strip HTML oleh pengirim, email lama tersimpan mentah): aturan selector{...},
// @media{...} bersarang, dan baris yang murni CSS.
function stripCssJunk(t) {
  let s = String(t || '');
  // Tanpa kurung kurawal tidak ada aturan CSS; lewati regex agar teks raksasa
  // satu baris tidak membuat regex bekerja sangat lama.
  for (let pass = 0; pass < 4 && s.includes('{'); pass++) {
    const before = s;
    s = s.replace(/@(?:media|supports)[^{]*\{(?:[^{}]|\{[^{}]*\})*\}/gi, '\n');
    // Aturan CSS: selector (mengandung . # [ ] : * , atau nama tag) diikuti {deklarasi}
    s = s.replace(/(?:^|\n)[ \t]*(?:\[[^\]\n]*\][^{}\n]*|[.#][\w-]+[^{}\n]*|\*[^{}\n]*|[a-z][\w-]*(?:[.#:][\w-]+|\[[^\]]*\])+[^{}\n]*|[a-z][\w-]*\s*,\s*[^{}\n]*)\{[^{}]*\}/gi, '\n');
    if (s === before) break;
  }
  // Baris sisa yang jelas CSS: deklarasi properti:nilai; beruntun / kurung kurawal yatim
  s = s.split('\n').filter(line => {
    const l = line.trim();
    if (!l) return true;
    if (/^[{}*]+$/.test(l)) return false;
    if (l.length < 5000 && l.includes(':') && l.includes(';') && (l.match(/[a-z-]+\s*:\s*[^;{}]+;/gi) || []).length >= 2 && /[{}]/.test(l)) return false;
    if (/^@media\b/i.test(l)) return false;
    return true;
  }).join('\n');
  return s;
}
function htmlToText(html) {
  let s = String(html || '');
  // Komentar + conditional comment Outlook (sering membungkus <style>)
  s = s.replace(/<!--[\s\S]*?-->/g, '');
  // Blok script/style/head/noscript/svg/title beserta isinya, termasuk tak tertutup di akhir
  // Isi aktif tidak pernah dieksekusi/ditampilkan: script, style, iframe, object,
  // embed, form, svg, template, media, dsb dibuang beserta isinya.
  const BLOCK = 'script|style|head|noscript|svg|title|xml|iframe|object|form|button|select|textarea|video|audio|canvas|template|math|applet|frameset';
  for (let pass = 0; pass < 3; pass++) {
    s = s.replace(new RegExp('<(' + BLOCK + ')\\b[^>]*>[\\s\\S]*?</\\1\\s*>', 'gi'), '\n');
  }
  s = s.replace(new RegExp('<(' + BLOCK + ')\\b[^>]*>[\\s\\S]*$', 'gi'), '');
  s = s.replace(new RegExp('</?(' + BLOCK + '|meta|link|base|input|img|source|track|embed|frame|area|map)\\b[^>]*>', 'gi'), '');
  s = s
    .replace(/<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_, href, txt) => {
      const label = decodeEntities(txt.replace(/<[^>]+>/g, '')).trim();
      const url = decodeEntities(href);
      return /^https?:\/\//i.test(url) ? (label && label !== url ? label + ' (' + url + ')' : url) : label;
    })
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6]|table|section|article|header|footer)>/gi, '\n')
    .replace(/<li[^>]*>/gi, '• ')
    .replace(/<[^>]+>/g, '');
  return stripCssJunk(decodeEntities(s));
}
function cleanText(t) {
  // Tampilan maks 50 ribu karakter; bersihkan secukupnya saja.
  return stripCssJunk(decodeEntities(String(t || '').slice(0, 200000)))
    .replace(/\r/g, '').replace(/[ \t ]+/g, ' ')
    .split('\n').map(l => l.trim()).join('\n')
    .replace(/\n{3,}/g, '\n\n').trim().slice(0, 50000);
}
// Skor "sampah markup/CSS" — plain part dari sebagian pengirim ternyata HTML/CSS mentah.
function junkScore(t) {
  const s = String(t || '');
  if (!s.trim()) return 999;
  let score = 0;
  score += (s.match(/\{[^{}]*:[^{}]*\}/g) || []).length * 3;
  score += (s.match(/&(?:nbsp|amp|lt|gt|quot);/gi) || []).length;
  score += (s.match(/<\/?[a-z][^>]*>/gi) || []).length * 2;
  score += (s.match(/@media\b/gi) || []).length * 5;
  return score / Math.max(1, s.length / 500);
}
function extractParts(headers, body, state, depth) {
  depth = depth || 0;
  if (depth >= 5) return { text: '', attachments: state ? state.attachments : [] };
  state = state || { attachments: [], total: 0 };
  const ct = headers['content-type'] || 'text/plain';
  const charset = (ct.match(/charset="?([^";\s]+)"?/i) || [])[1];
  if (/multipart\//i.test(ct) && depth < 5) {
    const b = (ct.match(/boundary="?([^";]+)"?/i) || [])[1];
    if (b) {
      const parts = body.split('--' + b).slice(1).filter(p => !p.startsWith('--'));
      let plain = '', html = '';
      for (const part of parts) {
        const sep = part.search(/\r?\n\r?\n/);
        if (sep < 0) continue;
        const ph = parseHeaders(part.slice(0, sep).trim());
        const pb = part.slice(sep).replace(/^\r?\n\r?\n/, '').replace(/\r?\n$/, '');
        const pct = ph['content-type'] || 'text/plain';
        if (/multipart\//i.test(pct)) { const nested = extractParts(ph, pb, state, depth + 1); if (nested.text && !plain) plain = nested.text; continue; }
        const disp = ph['content-disposition'] || '';
        const isText = /text\/(plain|html)/i.test(pct) && !/attachment/i.test(disp);
        if (!isText) {
          if (state.attachments.length < MAX_ATTACH_COUNT) state.attachments.push(makeAttachment(ph, pb, state)); else if (!state.overflow) { state.overflow = true; state.attachments.push({ name: 'lampiran tambahan (melebihi 10, dibuang)', type: '-', size: 0, dangerous: false, tooLarge: true, dataB64: '' }); }
          continue;
        }
        const decoded = decodeBody(pb, ph['content-transfer-encoding'], (pct.match(/charset="?([^";\s]+)"?/i) || [])[1]);
        if (/text\/plain/i.test(pct) && !plain) plain = decoded;
        else if (/text\/html/i.test(pct) && !html) html = decoded;
      }
      const plainClean = cleanText(plain), htmlClean = cleanText(htmlToText(html));
      let chosen = plainClean;
      if (!plainClean || (htmlClean && junkScore(plain) > junkScore(htmlClean) + 1)) chosen = htmlClean;
      return { text: chosen, attachments: state.attachments };
    }
  }
  if (/attachment/i.test(headers['content-disposition'] || '') || !/text\/(plain|html)/i.test(ct)) {
    if (state.attachments.length < MAX_ATTACH_COUNT) state.attachments.push(makeAttachment(headers, body, state));
    return { text: '', attachments: state.attachments };
  }
  const decoded = decodeBody(body, headers['content-transfer-encoding'], charset);
  if (/text\/html/i.test(ct) || /<(?:html|body|style|div|table|p)\b/i.test(decoded)) return { text: cleanText(htmlToText(decoded)), attachments: state.attachments };
  return { text: cleanText(decoded), attachments: state.attachments };
}
function parseRaw(raw) {
  const sep = raw.search(/\r?\n\r?\n/);
  const head = sep >= 0 ? raw.slice(0, sep) : raw;
  const body = sep >= 0 ? raw.slice(sep).replace(/^\r?\n\r?\n/, '') : '';
  const h = parseHeaders(head);
  const from = decodeHeader(h.from || '');
  const subject = decodeHeader(h.subject || '') || '(tanpa subjek)';
  const parts = extractParts(h, body);
  const text = parts.text;
  const codeMatch = text.match(/(?:kode|code|otp|verifikasi|verification|pin)[^\d]{0,40}(\d{4,8})\b/i) || subject.match(/\b(\d{6})\b/);
  const auth = String(h['authentication-results'] || '');
  const verified = /(?:dmarc|spf|dkim)=pass/i.test(auth);
  return { from, subject, text, code: codeMatch ? codeMatch[1] : '', attachments: parts.attachments, verified };
}
function store(from, rcpts, raw) {
  const parsed = parseRaw(raw);
  let stored = 0;
  for (const to of rcpts) {
    if (db.messages.filter(m => m.to === to).length >= MAX_PER_ADDR) {
      // Jangan hilang diam-diam: placeholder sekali per jam, ganti pesan terlama.
      const recent = db.messages.some(m => m.to === to && m.system && Date.now() - m.at < 3600000);
      if (!recent) {
        db.messages = db.messages.filter(m => m.to !== to).concat(db.messages.filter(m => m.to === to).slice(0, MAX_PER_ADDR - 1));
        db.messages.unshift({ id: crypto.randomBytes(8).toString('hex'), to, from: 'TempMail', subject: 'Inbox penuh — email baru ditolak', text: 'Inbox sudah mencapai 100 email. Email berikutnya ditolak sampai ada yang dihapus atau kedaluwarsa.', code: '', attachments: [], at: Date.now(), read: false, system: true, verified: true });
      }
      continue;
    }
    db.messages.unshift({
      id: crypto.randomBytes(8).toString('hex'), to,
      from: parsed.from || from, subject: parsed.subject,
      text: parsed.text, code: parsed.code, attachments: parsed.attachments, at: Date.now(), read: false, verified: parsed.verified
    });
    stored++;
  }
  save();
  return stored;
}
function placeholder(to, subject, text) {
  if (db.messages.some(m => m.to === to && m.system && m.subject === subject && Date.now() - m.at < 3600000)) return;
  db.messages.unshift({ id: crypto.randomBytes(8).toString('hex'), to, from: 'TempMail', subject, text, code: '', attachments: [], at: Date.now(), read: false, system: true, verified: true });
  db.messages = db.messages.slice(0, MAX_PER_ADDR);
  save();
}

// ---------- Web inbox ----------
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sign = v => crypto.createHmac('sha256', SECRET).update(v).digest('hex');
const sessions = new Map(); // token acak -> kedaluwarsa; cookie curian tidak abadi
const sessionToken = req => { const c = (req.headers.cookie || '').match(/tm=([a-f0-9]{64})/); return c ? c[1] : ''; };
const authed = req => { const t = sessionToken(req); const exp = sessions.get(t); if (!exp) return false; if (Date.now() > exp) { sessions.delete(t); return false; } return true; };
const csrfToken = req => sign('csrf:' + sessionToken(req));
function csrfOk(req, body) {
  const origin = req.headers.origin;
  if (origin) { try { if (new URL(origin).host !== req.headers.host) return false; } catch { return false; } }
  const given = req.headers['x-csrf'] || new URLSearchParams(body || '').get('csrf') || '';
  return given.length === 64 && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(csrfToken(req)));
}
let loginFails = new Map(); // per-IP
const clientIp = req => String(req.headers['cf-connecting-ip'] || (req.headers['x-forwarded-for'] || '').split(',')[0] || req.socket.remoteAddress || '?').trim();
const validLocal = a => /^[a-f0-9]+$/.test(a || '') ? a : null;
const CSS = `
:root{--bg:#f2f5f3;--card:#fff;--text:#17211c;--muted:#55645b;--border:#d8e1db;--accent:#0f7a57;--accent-hover:#0b6b4d;--accent-text:#0b6b4d;--danger:#b3261e;--soft:#e6f3ec;--warn-bg:#fdecea;--warn-text:#7a1a14;--shadow:0 1px 2px rgba(23,33,28,.06),0 4px 16px rgba(23,33,28,.05);color-scheme:light}
:root[data-theme="dark"]{--bg:#0e130f;--card:#1a211d;--text:#e9f0eb;--muted:#a7b8ad;--border:#2e3a32;--accent:#12805c;--accent-hover:#17966d;--accent-text:#4ade9e;--danger:#ff9d94;--soft:#17352a;--warn-bg:#3a1d1a;--warn-text:#ffb4ab;--shadow:0 1px 2px rgba(0,0,0,.35),0 4px 16px rgba(0,0,0,.25);color-scheme:dark}
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;margin:0;background:var(--bg);color:var(--text);line-height:1.5;-webkit-font-smoothing:antialiased}
main{max-width:680px;margin:0 auto;padding:24px 16px 48px}
h2{margin:0;font-size:24px;line-height:1.25;letter-spacing:-.02em}
h3{margin:0;font-size:18px;line-height:1.3}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:24px;margin:0 0 16px;box-shadow:var(--shadow)}
label{display:block;font-size:14px;font-weight:600;margin:0 0 8px}
input,button{font:inherit;font-size:16px;border-radius:12px}
input{width:100%;min-height:48px;padding:12px 16px;border:1px solid var(--border);background:var(--card);color:var(--text)}
input::placeholder{color:var(--muted)}
button{min-height:48px;padding:12px 20px;background:var(--accent);color:#fff;border:1px solid transparent;font-weight:600;cursor:pointer;transition:background .15s ease,border-color .15s ease}
button:hover:not(:disabled){background:var(--accent-hover)}
button:active:not(:disabled){transform:translateY(1px)}
button:disabled{opacity:.55;cursor:wait}
:focus-visible{outline:3px solid var(--accent-text);outline-offset:2px}
.btn-sec{background:transparent;color:var(--accent-text);border-color:var(--accent)}
.btn-sec:hover:not(:disabled){background:var(--soft)}
.btn-danger{background:transparent;color:var(--danger);border-color:var(--danger);width:auto;min-height:44px;padding:8px 16px}
.btn-danger:hover:not(:disabled){background:var(--warn-bg)}
.row{display:flex;gap:12px;flex-wrap:wrap}.row>*{flex:1 1 160px}.row form{display:flex}.row form button{flex:1}
.addr{display:block;width:100%;text-align:left;background:var(--soft);color:var(--text);border:1px dashed var(--accent);font-size:18px;font-weight:700;letter-spacing:.01em;word-break:break-all;padding:16px;margin:16px 0;border-radius:12px}
.addr:hover:not(:disabled){background:var(--soft);border-style:solid}
.addr small{display:block;font-size:13px;font-weight:500;color:var(--muted);margin-top:4px}
small,.muted{color:var(--muted)}p{margin:12px 0 0}
a{color:var(--accent-text);overflow-wrap:anywhere}
.msg{border:1px solid var(--border);border-radius:12px;padding:16px;margin:16px 0 0}
.msg .body{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.65;font-size:16px}
.code{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;background:var(--soft);border-radius:12px;padding:16px;margin:16px 0 0}
.code b{font-size:28px;letter-spacing:4px;line-height:1.2}.code button{width:auto}
.empty{text-align:center;padding:40px 16px;color:var(--muted)}
.empty b{display:block;color:var(--text);font-size:16px;margin-bottom:4px}
.head{display:flex;justify-content:space-between;align-items:center;gap:16px}
.head button{width:auto}
.spin{display:inline-block;animation:sp 1s linear infinite}
.search{margin:16px 0 8px}
.row-msg{display:flex;gap:12px;align-items:flex-start;width:100%;text-align:left;background:transparent;color:var(--text);border:0;border-bottom:1px solid var(--border);border-radius:12px;padding:16px 8px;cursor:pointer;font-weight:400;min-height:72px;transition:background .15s ease}
.row-msg:hover{background:var(--soft)}
.row-msg:last-child{border-bottom:0}
.avatar{flex:0 0 44px;width:44px;height:44px;border-radius:50%;background:var(--soft);color:var(--accent-text);display:flex;align-items:center;justify-content:center;font-weight:700;font-size:18px}
.row-main{flex:1;min-width:0}
.row-top{display:flex;justify-content:space-between;gap:8px;align-items:baseline}
.sender{font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.row-msg.unread .sender,.row-msg.unread .row-subj{font-weight:800}
.row-time{font-size:12px;color:var(--muted);white-space:nowrap}
.row-subj{white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
.row-prev{color:var(--muted);font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:2px}
.dot{flex:0 0 10px;width:10px;height:10px;border-radius:50%;background:var(--accent);margin-top:17px}
.dot.off{background:transparent}
.chip{display:inline-block;background:var(--soft);color:var(--accent-text);border-radius:999px;padding:2px 8px;font-size:12px;font-weight:700;margin-left:6px;vertical-align:1px}
.trash{flex:0 0 44px;width:44px;min-height:44px;padding:0;background:transparent;color:var(--danger);border:0;font-size:18px;border-radius:12px}
.trash:hover:not(:disabled){background:var(--warn-bg)}
.back{width:auto;margin-bottom:16px}
.detail-subj{font-size:22px;font-weight:800;line-height:1.3;letter-spacing:-.01em;overflow-wrap:anywhere;margin:0 0 8px}
.detail-meta{font-size:14px;color:var(--muted);overflow-wrap:anywhere;line-height:1.6}
.count{background:var(--accent);color:#fff;border-radius:999px;padding:2px 10px;font-size:13px;font-weight:700;vertical-align:middle;margin-left:4px}
.theme-btn{flex:0 0 44px;width:44px;height:44px;min-height:44px;padding:0;border-radius:50%;background:transparent;border:1px solid var(--border);color:var(--text);font-size:20px;line-height:1}
.theme-btn:hover:not(:disabled){background:var(--soft)}
.warn-link{color:var(--danger);text-decoration:underline dotted}
.link-warn{background:var(--warn-bg);color:var(--warn-text);border:1px solid var(--danger);border-radius:12px;padding:16px;margin:16px 0 0;font-size:14px;line-height:1.6}
.att{border:1px solid var(--border);border-radius:12px;padding:16px;margin:16px 0 0}
.att h4{margin:0 0 8px;font-size:16px}
.att-row{display:flex;gap:12px;align-items:center;justify-content:space-between;padding:12px 0;border-top:1px solid var(--border)}
.att-row:first-of-type{border-top:0}
.att-main{min-width:0;overflow-wrap:anywhere}
.att-name{font-weight:600;overflow-wrap:anywhere}
.att-meta{font-size:13px;color:var(--muted)}
.att-dl{display:inline-flex;align-items:center;min-height:44px;padding:8px 16px;text-decoration:none;background:var(--accent);color:#fff;border-radius:12px;font-weight:600;white-space:nowrap}
.att-dl:hover{background:var(--accent-hover)}
.att-blocked{background:var(--warn-bg);color:var(--warn-text);border-radius:12px;padding:12px;font-size:13px;font-weight:600}
.toast{position:fixed;left:50%;bottom:24px;transform:translate(-50%,16px);background:var(--text);color:var(--card);padding:12px 20px;border-radius:999px;font-weight:600;font-size:15px;opacity:0;pointer-events:none;transition:opacity .2s ease,transform .2s ease;z-index:10;max-width:calc(100vw - 32px);text-align:center}
.toast.show{opacity:1;transform:translate(-50%,0)}
@media(max-width:480px){main{padding:16px 12px 40px}.card{padding:20px 16px}.addr{font-size:16px}.att-row{align-items:stretch;flex-direction:column}.att-dl,.att-blocked{justify-content:center;text-align:center}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important;scroll-behavior:auto!important}}
@keyframes sp{to{transform:rotate(360deg)}}`;
const THEME_HEAD = `<script>(function(){try{var p=localStorage.getItem('tm-theme');var d=p==='dark'||(p!=='light'&&window.matchMedia('(prefers-color-scheme: dark)').matches);document.documentElement.dataset.theme=d?'dark':'light';}catch(e){document.documentElement.dataset.theme='light';}})();</script>`;
const THEME_WIRE = `<script>(function(){function icon(){var d=document.documentElement.dataset.theme==='dark';document.querySelectorAll('.theme-btn').forEach(function(b){b.textContent=d?'\u2600\uFE0F':'\uD83C\uDF19';b.setAttribute('aria-label',d?'Ganti ke terang':'Ganti ke gelap');b.title=b.getAttribute('aria-label');});}icon();document.querySelectorAll('.theme-btn').forEach(function(b){b.addEventListener('click',function(){var d=document.documentElement.dataset.theme!=='dark';document.documentElement.dataset.theme=d?'dark':'light';try{localStorage.setItem('tm-theme',d?'dark':'light');}catch(e){}icon();});});})();</script>`;
const themeBtn = `<button type="button" class="theme-btn" aria-label="Ganti tema" title="Ganti tema">\uD83C\uDF19</button>`;
const page = (title, body) => `<!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>${title}</title>${THEME_HEAD}<style>${CSS}</style></head><body><main>${body}</main>${THEME_WIRE}</body></html>`;
const SHORTENERS = new Set(['bit.ly','tinyurl.com','t.co','goo.gl','rb.gy','cutt.ly','shorturl.at','is.gd','s.id','rebrand.ly','bl.ink','short.io']);
function suspiciousUrl(u) {
  try {
    const url = new URL(u.replace(/&amp;/g, '&'));
    const host = url.hostname.toLowerCase();
    if (url.username || url.password) return true;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return true;
    if (host.includes('xn--')) return true;
    if (SHORTENERS.has(host)) return true;
    if (host.split('.').length >= 5) return true;
    if (/\.(zip|mov|top|xyz|click|loan|work|gq|tk|ml|cf)$/.test(host)) return true;
    return false;
  } catch { return true; }
}
function linkify(escaped) {
  return escaped.replace(/https?:\/\/[^\s<>"']+/g, u => {
    const clean = u.replace(/[).,;:!?]+$/, '');
    const tail = u.slice(clean.length);
    const warn = suspiciousUrl(clean);
    return `<a href="${clean}" target="_blank" rel="noopener noreferrer nofollow"${warn ? ' class="warn-link" data-warn="1" title="Link mencurigakan — periksa domainnya"' : ''}>${clean}</a>${tail}`;
  });
}
function suspiciousLinkCount(text) {
  return (String(text || '').match(/https?:\/\/[^\s<>"']+/g) || []).filter(u => suspiciousUrl(u.replace(/[).,;:!?]+$/, ''))).length;
}
function msgParsed(m) {
  let subject = m.subject, from = m.from, text = cleanText(m.text), code = m.code, attachments = Array.isArray(m.attachments) ? m.attachments : null;
  if (!code) { const cm = String(text || '').match(/(?:kode|code|otp|verifikasi|verification|pin)[^\d]{0,40}(\d{4,8})\b/i); code = cm ? cm[1] : ''; }
  attachments = (attachments || []).slice(0, MAX_ATTACH_COUNT).map(a => ({ name: safeFilename(a.name, 'lampiran'), type: String(a.type || 'application/octet-stream').slice(0, 100), size: +a.size || 0, dangerous: !!a.dangerous || isDangerousAttachment(a), tooLarge: !!a.tooLarge, dataB64: a.dataB64 || '' }));
  return { subject: subject || '(tanpa subjek)', from: from || '(pengirim tidak dikenal)', text: text || '', code: code || '', attachments };
}
function fmtSize(n) {
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KB';
  return (n / 1048576).toFixed(1) + ' MB';
}
function senderName(from) {
  const name = String(from || '').replace(/<[^>]*>/g, '').replace(/["']/g, '').trim();
  return name || String(from || '').replace(/[<>]/g, '').trim() || '(pengirim tidak dikenal)';
}
function rowTime(at) {
  const d = new Date(at), now = new Date();
  const sameDay = d.toDateString() === now.toDateString();
  const yest = new Date(now); yest.setDate(now.getDate() - 1);
  if (sameDay) return d.toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit' });
  if (d.toDateString() === yest.toDateString()) return 'Kemarin';
  return d.toLocaleDateString('id-ID', { day: 'numeric', month: 'short' });
}
function rowHtml(m) {
  const p = msgParsed(m);
  const name = senderName(p.from);
  const preview = p.text.replace(/\s+/g, ' ').trim().slice(0, 120);
  const unread = !m.read;
  const search = esc((name + ' ' + p.subject + ' ' + preview).toLowerCase());
  return `<div class="row-msg${unread ? ' unread' : ''}" role="button" tabindex="0" data-open="${m.id}" data-search="${search}"><div class="avatar">${esc(name.charAt(0).toUpperCase() || '?')}</div><div class="row-main"><div class="row-top"><span class="sender">${esc(name)}</span><span class="row-time">${rowTime(m.at)}</span></div><div class="row-subj">${esc(p.subject)}${p.code ? `<span class="chip">Kode ${esc(p.code)}</span>` : ''}${p.attachments.length ? `<span class="chip">📎 ${p.attachments.length}</span>` : ''}</div><div class="row-prev">${esc(preview || '(isi kosong)')}</div></div><span class="dot${unread ? '' : ' off'}"></span><button type="button" class="trash" data-del="${m.id}" title="Hapus" aria-label="Hapus pesan">🗑</button></div>`;
}
function detailHtml(m) {
  const p = msgParsed(m);
  const when = new Date(m.at).toLocaleString('id-ID', { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
  const codeHtml = p.code ? `<div class="code"><div><small>Kode verifikasi</small><br><b>${esc(p.code)}</b></div><button type="button" data-copy="${esc(p.code)}">Salin kode</button></div>` : '';
  const warnCount = suspiciousLinkCount(p.text);
  const linkWarn = warnCount ? `<div class="link-warn">⚠️ Ada ${warnCount} link mencurigakan (domain pendek/IP/punycode/dsb). Periksa domainnya baik-baik sebelum klik; jangan masukkan password/kode di situs dari email ini.</div>` : '';
  const attHtml = p.attachments.length ? `<div class="att"><h4>📎 Lampiran (${p.attachments.length})</h4>${p.attachments.map((a, i) => {
    const meta = `${esc(a.type)} · ${fmtSize(a.size)}`;
    if (a.dangerous) return `<div class="att-row"><div class="att-main"><div class="att-name">${esc(a.name)}</div><div class="att-meta">${meta}</div></div><div class="att-blocked">⛔ Diblokir — tipe file berbahaya, tidak bisa diunduh</div></div>`;
    if (a.tooLarge || !a.dataB64) return `<div class="att-row"><div class="att-main"><div class="att-name">${esc(a.name)}</div><div class="att-meta">${meta}</div></div><div class="att-blocked">Terlalu besar — tidak disimpan</div></div>`;
    return `<div class="att-row"><div class="att-main"><div class="att-name">${esc(a.name)}</div><div class="att-meta">${meta}</div></div><a class="att-dl" href="/api/attachment?id=${encodeURIComponent(m.id)}&i=${i}" download>Unduh</a></div>`;
  }).join('')}<small>Lampiran tidak dibuka otomatis. Unduh hanya bila kamu yakin pengirimnya; pindai dulu sebelum membuka.</small></div>` : '';
  return `<button type="button" class="btn-sec back" id="backBtn">← Kembali</button><div class="detail-subj">${esc(p.subject)}</div><div class="detail-meta"><!--email_off-->Dari ${esc(p.from)} ${m.verified ? '<span class="chip">pengirim terverifikasi</span>' : '<span class="chip">⚠️ pengirim tidak terverifikasi</span>'}<br>Ke ${esc(m.to.split('@')[0])}<span>@</span>${esc(m.to.split('@')[1]||'')}<!--/email_off--> · ${when}</div>${codeHtml}${linkWarn}<div class="msg"><div class="body">${linkify(esc(p.text || '(isi kosong)'))}</div></div>${attHtml}<div style="margin-top:16px"><button type="button" class="btn-danger" data-del="${m.id}">Hapus pesan</button></div>`;
}
const fresh = m => Date.now() - m.at < TTL;
function inboxData(addr) {
  const msgs = db.messages.filter(m => fresh(m) && (!addr || m.to === addr)).slice(0, MAX_PER_ADDR);
  return { unread: msgs.filter(m => !m.read).length, messages: msgs.map(m => ({ id: m.id, at: m.at, read: !!m.read, html: rowHtml(m) })) };
}
http.createServer((req, res) => {
  const url = new URL(req.url, 'http://x');
  const SEC = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Content-Security-Policy': "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" };
  const html = (code, body, extra = {}) => { res.writeHead(code, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...SEC, ...extra }); res.end(body); };
  const json = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...SEC }); res.end(JSON.stringify(obj)); };
  if (url.pathname === '/health') { res.writeHead(200); return res.end('ok'); }
  if (url.pathname === '/webhook/email' && req.method === 'POST') {
    const given = req.headers['x-webhook-secret'] || '';
    const ok = WEBHOOK_SECRET && given.length === WEBHOOK_SECRET.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(WEBHOOK_SECRET));
    if (!ok) { res.writeHead(401); return res.end('unauthorized'); }
    // Body JSON boleh 1,5 MB: email raw maks 1 MB dikirim Worker sebagai base64
    // (~1,37 MB) agar lampiran biner 8-bit tidak rusak jadi teks.
    let b = '', size = 0;
    req.on('data', c => { size += c.length; if (size > 1536 * 1024) req.destroy(); else b += c; });
    req.on('end', () => {
      try {
        const { to, from, raw, rawB64 } = JSON.parse(b);
        const dest = String(to || '').toLowerCase();
        const registered = dest.endsWith('@' + DOMAIN) && db.addresses[dest] && Date.now() - db.addresses[dest] < TTL;
        // rawB64 jalur baru; raw string diterima selama Worker lama belum terganti.
        const rawBuf = rawB64 ? Buffer.from(String(rawB64), 'base64') : raw ? Buffer.from(String(raw).replace(/\n/g, '\r\n').replace(/\r\r\n/g, '\r\n'), 'utf8') : null;
        if (!registered) return json(200, { stored: false, reason: 'alamat tidak terdaftar/kedaluwarsa' });
        if (!rawBuf || !rawBuf.length) return json(200, { stored: false, reason: 'email kosong' });
        if (rawBuf.length > MAX_SIZE) { placeholder(dest, 'Email terlalu besar ditolak', 'Sebuah email melebihi 1 MB dan tidak disimpan.'); return json(200, { stored: false, reason: 'terlalu besar' }); }
        const n = store(String(from || ''), [dest], rawBuf.toString('latin1'));
        json(200, n ? { stored: true } : { stored: false, reason: 'inbox penuh' });
      } catch { res.writeHead(400); res.end('bad request'); }
    }); return;
  }
  if (!PASSWORD) return html(503, page('TempMail', '<div class="card">ACCESS_PASSWORD belum diatur.</div>'));
  if (url.pathname === '/login' && req.method === 'POST') {
    let b = ''; req.on('data', c => { b += c; if (b.length > 10240) req.destroy(); }); req.on('end', () => {
      const ip = clientIp(req);
      const fails = (loginFails.get(ip) || []).filter(t => Date.now() - t < 600000);
      if (fails.length >= 10) return html(429, page('Login', '<div class="card">Terlalu banyak percobaan dari alamat ini. Tunggu 10 menit.</div>'));
      const pw = new URLSearchParams(b).get('password') || '';
      const hash = v => crypto.createHash('sha256').update(String(v), 'utf8').digest();
      const ok = crypto.timingSafeEqual(hash(pw), hash(PASSWORD));
      if (!ok) { fails.push(Date.now()); loginFails.set(ip, fails); return html(401, page('Login', '<div class="card">Password salah. <a href="/">Coba lagi</a></div>')); }
      loginFails.delete(ip);
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, Date.now() + 86400000);
      res.writeHead(302, { Location: '/', 'Set-Cookie': `tm=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=86400` }); res.end();
    }); return;
  }
  if (!authed(req)) {
    if (url.pathname.startsWith('/api/')) return json(401, { error: 'unauthorized' });
    return html(200, page('TempMail', `<div class="card"><div class="head"><h2>TempMail Pribadi</h2>${themeBtn}</div><p class="muted">Inbox email sementara, otomatis terhapus 24 jam.</p><form method="post" action="/login"><label for="pw">Password akses</label><input id="pw" type="password" name="password" placeholder="Masukkan password" autocomplete="current-password" required><p><button style="width:100%">Masuk</button></p></form></div>`));
  }
  if (url.pathname === '/api/inbox' && req.method === 'GET') {
    const a = validLocal(url.searchParams.get('a'));
    return json(200, inboxData(a ? a + '@' + DOMAIN : null));
  }
  if (url.pathname === '/api/message' && req.method === 'GET') {
    const m = db.messages.find(x => x.id === url.searchParams.get('id'));
    if (!m || !fresh(m)) return json(404, { error: 'not found' });
    if (!m.read) { m.read = true; save(); }
    return json(200, { id: m.id, html: detailHtml(m) });
  }
  if (url.pathname === '/api/attachment' && req.method === 'GET') {
    const m = db.messages.find(x => x.id === url.searchParams.get('id'));
    const i = parseInt(url.searchParams.get('i') || '', 10);
    if (!m || !fresh(m) || !Number.isInteger(i)) return json(404, { error: 'not found' });
    const a = msgParsed(m).attachments[i];
    if (!a) return json(404, { error: 'not found' });
    if (a.dangerous) return json(403, { error: 'lampiran berbahaya diblokir' });
    if (a.tooLarge || !a.dataB64) return json(410, { error: 'lampiran tidak disimpan' });
    const buf = Buffer.from(a.dataB64, 'base64');
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(a.name),
      'Content-Length': buf.length, 'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; sandbox"
    });
    return res.end(buf);
  }
  if (url.pathname === '/logout' && req.method === 'POST') {
    let b = ''; req.on('data', c => { b += c; if (b.length > 10240) req.destroy(); }); req.on('end', () => {
      if (!csrfOk(req, b)) return html(403, page('TempMail', '<div class="card">Permintaan ditolak (CSRF).</div>'));
      sessions.delete(sessionToken(req));
      res.writeHead(302, { Location: '/', 'Set-Cookie': 'tm=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0' }); res.end();
    }); return;
  }
  if (url.pathname === '/new' && req.method === 'POST') {
    let b = ''; req.on('data', c => { b += c; if (b.length > 10240) req.destroy(); }); req.on('end', () => {
    if (!csrfOk(req, b)) return html(403, page('TempMail', '<div class="card">Permintaan ditolak (CSRF).</div>'));
    const local = crypto.randomBytes(5).toString('hex');
    // Alamat baru menggantikan yang lama: alamat lama + semua emailnya dihapus.
    db.addresses = { [local + '@' + DOMAIN]: Date.now() };
    db.messages = [];
    save();
    res.writeHead(302, { Location: '/?a=' + local }); res.end();
    }); return;
  }
  if (url.pathname === '/delete' && req.method === 'POST') {
    let b = ''; req.on('data', c => { b += c; if (b.length > 10240) req.destroy(); }); req.on('end', () => {
      if (!csrfOk(req, b)) return json(403, { error: 'csrf' });
      const id = new URLSearchParams(b).get('id');
      db.messages = db.messages.filter(m => m.id !== id); save();
      if ((req.headers.accept || '').includes('application/json')) return json(200, { ok: true });
      res.writeHead(302, { Location: '/' }); res.end();
    }); return;
  }
  const a = validLocal(url.searchParams.get('a'));
  const activeEntry = Object.entries(db.addresses).find(([, t]) => Date.now() - t < TTL);
  const active = activeEntry ? activeEntry[0] : null;
  const csrf = csrfToken(req);
  const addr = active; // ?a= penanda /new saja; tampil selalu alamat aktif terdaftar
  const data = inboxData(addr);
  const list = data.messages.map(m => m.html).join('') || '<div class="empty"><b>Belum ada email</b>Email masuk akan tampil di sini, otomatis terhapus setelah 24 jam.</div>';
  html(200, page('TempMail', `
<div class="card"><div class="head"><h2>TempMail Pribadi</h2><span style="display:flex;gap:8px">${themeBtn}<form method="post" action="/logout"><input type="hidden" name="csrf" value="${csrf}"><button class="btn-sec" style="width:auto">Keluar</button></form></span></div>
${addr ? `<!--email_off--><button type="button" class="addr" id="addr" title="Ketuk untuk menyalin">${esc(addr.split('@')[0])}<span>@</span>${esc(DOMAIN)}<small>Ketuk alamat untuk menyalin</small></button><!--/email_off--><div class="row"><button type="button" id="copyAddr">Salin alamat</button><form method="post" action="/new" onsubmit="return confirm('Buat alamat baru? Alamat ${esc(addr)} dan ${data.messages.length} email di inbox akan dihapus permanen.')"><input type="hidden" name="csrf" value="${csrf}"><button class="btn-sec">Alamat baru</button></form></div><p><small>Satu alamat aktif · berlaku sampai ${new Date(activeEntry[1] + TTL).toLocaleString('id-ID', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })} · terima saja</small></p>`
      : `<form method="post" action="/new"><input type="hidden" name="csrf" value="${csrf}"><button>Buat Alamat Acak Baru</button></form><p><small>Terima saja, tidak bisa kirim · auto-hapus 24 jam</small></p>`}
</div>
<div class="card"><div class="head"><h3>Inbox <span class="count" id="unreadCount" ${data.unread ? '' : 'hidden'}>${data.unread}</span></h3><button type="button" id="refresh">↻ Refresh</button></div>
<p><small id="status">Otomatis diperbarui tiap 15 detik.</small></p>
<input class="search" id="search" type="search" aria-label="Cari pesan" placeholder="Cari pengirim, subjek, isi…">
<div id="list">${list}</div><div id="detail" hidden></div></div><div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
const CSRF="${csrf}",addrLocal=${JSON.stringify(addr ? addr.split('@')[0] : '')},addrDomain=${JSON.stringify(DOMAIN)};
const listEl=document.getElementById('list'),detailEl=document.getElementById('detail'),statusEl=document.getElementById('status'),btn=document.getElementById('refresh'),searchEl=document.getElementById('search'),countEl=document.getElementById('unreadCount');
const EMPTY='<div class="empty"><b>Belum ada email</b>Email masuk akan tampil di sini, otomatis terhapus setelah 24 jam.</div>';
let busy=false,inDetail=false;const toastEl=document.getElementById('toast');let toastT;function toast(msg){toastEl.textContent=msg;toastEl.classList.add('show');clearTimeout(toastT);toastT=setTimeout(()=>toastEl.classList.remove('show'),2000)}async function copyText(t,msg){try{await navigator.clipboard.writeText(t);toast(msg)}catch(e){toast('Gagal menyalin, salin manual ya')}}
function applySearch(){
  const q=searchEl.value.trim().toLowerCase();let shown=0;
  listEl.querySelectorAll('.row-msg').forEach(r=>{const ok=!q||r.dataset.search.includes(q);r.style.display=ok?'':'none';if(ok)shown++});
  let none=listEl.querySelector('.no-result');
  if(q&&!shown){if(!none){none=document.createElement('div');none.className='empty no-result';none.textContent='Tidak ada pesan yang cocok.';listEl.appendChild(none)}}
  else if(none)none.remove();
}
searchEl.addEventListener('input',applySearch);
async function refresh(manual){
  if(busy)return;busy=true;btn.disabled=true;btn.innerHTML='<span class="spin">↻</span> Memuat…';
  try{
    const r=await fetch('/api/inbox'+(addrLocal?'?a='+encodeURIComponent(addrLocal):''),{headers:{Accept:'application/json'},signal:AbortSignal.timeout(10000)});
    if(r.status===401){location.reload();return}
    if(!r.ok)throw new Error(r.status);
    const d=await r.json();
    countEl.textContent=d.unread;countEl.hidden=!d.unread;
    if(!inDetail){listEl.innerHTML=d.messages.length?d.messages.map(m=>m.html).join(''):EMPTY;applySearch()}
    statusEl.textContent='Terakhir diperbarui '+new Date().toLocaleTimeString('id-ID')+' · '+d.messages.length+' email'+(d.unread?' · '+d.unread+' belum dibaca':'');
  }catch(e){statusEl.textContent='Gagal memuat, coba Refresh lagi.'}
  busy=false;btn.disabled=false;btn.textContent='↻ Refresh';
}
btn.addEventListener('click',()=>refresh(true));
setInterval(()=>{if(!document.hidden)refresh(false)},15000);
async function openMsg(id){
  try{
    const r=await fetch('/api/message?id='+encodeURIComponent(id),{headers:{Accept:'application/json'},signal:AbortSignal.timeout(10000)});
    if(r.status===401){location.reload();return}
    if(!r.ok){toast('Pesan sudah tidak ada');refresh(false);return}
    const d=await r.json();
    detailEl.innerHTML=d.html;detailEl.hidden=false;listEl.hidden=true;searchEl.hidden=true;inDetail=true;
    window.scrollTo({top:detailEl.offsetTop-16,behavior:'smooth'});
    refresh(false);
  }catch(e){statusEl.textContent='Gagal membuka pesan.'}
}
function backToList(){inDetail=false;detailEl.hidden=true;detailEl.innerHTML='';listEl.hidden=false;searchEl.hidden=false;refresh(false)}
document.addEventListener('click',async e=>{
  const wl=e.target.closest('a[data-warn]');if(wl&&!confirm('Link ini mencurigakan:\\n'+wl.href+'\\n\\nPeriksa domainnya. Tetap buka?')){e.preventDefault();return}
  const cp=e.target.closest('[data-copy]');if(cp){await copyText(cp.dataset.copy,'Kode tersalin ✓');return}
  if(e.target.closest('#backBtn')){backToList();return}
  const del=e.target.closest('[data-del]');
  if(del){e.stopPropagation();if(!confirm('Hapus pesan ini permanen?'))return;del.disabled=true;try{const r=await fetch('/delete',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json','x-csrf':CSRF},body:'id='+encodeURIComponent(del.dataset.del),signal:AbortSignal.timeout(10000)});if(!r.ok)throw new Error(r.status)}catch(err){toast('Gagal menghapus');del.disabled=false;return}if(inDetail)backToList();else refresh(false);return}
  const row=e.target.closest('[data-open]');if(row)openMsg(row.dataset.open);
});
document.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.matches&&e.target.matches('[data-open]'))openMsg(e.target.dataset.open)});
const ca=document.getElementById('copyAddr');
async function copyAddr(){await copyText(addrLocal+'@'+addrDomain,'Alamat tersalin ✓')}if(ca)ca.addEventListener('click',copyAddr);const addrEl=document.getElementById('addr');if(addrEl)addrEl.addEventListener('click',copyAddr);
</script>`));
}).listen(WEB_PORT, '127.0.0.1', () => console.log('WEB', WEB_PORT));
