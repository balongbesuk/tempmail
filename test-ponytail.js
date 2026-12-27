// Tes Ponytail: must+should audit (XSS, tanpa SMTP, batas, kedaluwarsa, login
// global, tanpa raw, simpan atomik, lampiran berbahaya/makro, biner base64).
// Jalankan: node test-ponytail.js  (server lokal, data sementara)
const { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const assert = require('assert'), vm = require('vm');
const src = fs.readFileSync(path.join(__dirname, 'server.js'), 'utf8');
assert(!src.includes("require('net')") && !src.includes('2525'), 'SMTP lokal harus hilang');
assert(!fs.existsSync(path.join(__dirname, 'deploy-vps.sh')) && !fs.existsSync(path.join(__dirname, 'deploy-relay.sh')), 'deploy script lama harus hilang');
const worker = fs.readFileSync(path.join(__dirname, 'email-worker.js'), 'utf8');
assert(worker.includes('arrayBuffer') && worker.includes('rawB64'), 'Worker harus kirim raw base64');
const PORT = 18790, BASE = 'http://127.0.0.1:' + PORT;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tm-test-'));
// Seed: alamat segar + email kedaluwarsa 25 jam (dengan lampiran) + email lama ber-raw.
const oldAt = Date.now() - 25 * 3600 * 1000;
fs.writeFileSync(path.join(dir, 'mail.json'), JSON.stringify({
  addresses: { 'abc123@contoh.test': Date.now() },
  messages: [
    { id: 'lama1', to: 'abc123@contoh.test', from: 'a@b.c', subject: 'kedaluwarsa', text: 'rahasia lama', code: '', at: oldAt, read: false,
      attachments: [{ name: 'x.pdf', type: 'application/pdf', size: 3, dangerous: false, tooLarge: false, dataB64: Buffer.from('pdf').toString('base64') }] },
    { id: 'raw1', to: 'abc123@contoh.test', from: 'a@b.c', subject: 'mentah', text: '.ib_row{color:red} kode 112233', code: '', at: Date.now(), read: false,
      raw: 'From: a@b.c\r\nSubject: bersih\r\nContent-Type: text/plain\r\n\r\nkode verifikasi 112233' }
  ]
}));
const env = { ...process.env, DOMAIN: 'contoh.test', WEB_PORT: PORT, ACCESS_PASSWORD: 'kuat-tes-12345', SESSION_SECRET: 's'.repeat(40), WEBHOOK_SECRET: 'w'.repeat(40), DATA_DIR: dir };
const srv = spawn('node', [path.join(__dirname, 'server.js')], { env, stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const post = (p, body, headers = {}) => fetch(BASE + p, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
(async () => {
  try {
    for (let i = 0; i < 50; i++) { try { if ((await fetch(BASE + '/health')).ok) break; } catch {} await sleep(100); }
    const login = await fetch(BASE + '/login', { method: 'POST', body: new URLSearchParams({ password: 'kuat-tes-12345' }), redirect: 'manual' });
    const cookie = login.headers.get('set-cookie').split(';')[0];
    // Kedaluwarsa: tidak tampil di inbox, detail + lampiran 404.
    const inbox0 = await (await fetch(BASE + '/api/inbox?a=abc123', { headers: { cookie } })).json();
    assert(!JSON.stringify(inbox0).includes('kedaluwarsa') && !('addresses' in inbox0), 'email kedaluwarsa tampil / addresses bocor');
    assert.strictEqual((await fetch(BASE + '/api/message?id=lama1', { headers: { cookie } })).status, 404);
    assert.strictEqual((await fetch(BASE + '/api/attachment?id=lama1&i=0', { headers: { cookie } })).status, 404);
    // Migrasi raw: teks bersih, raw terbuang dari file, simpan atomik 600 tanpa .tmp.
    const detailRaw = await (await fetch(BASE + '/api/message?id=raw1', { headers: { cookie } })).json();
    assert(detailRaw.html.includes('112233') && !detailRaw.html.includes('ib_row'), 'migrasi raw tidak bersih');
    const dbFile = fs.readFileSync(path.join(dir, 'mail.json'), 'utf8');
    assert(!dbFile.includes('"raw"'), 'raw masih tersimpan');
    assert.strictEqual(fs.statSync(path.join(dir, 'mail.json')).mode & 0o777, 0o600, 'mail.json bukan 600');
    assert(!fs.existsSync(path.join(dir, 'mail.json.tmp')), 'file .tmp tertinggal');
    // ?a= jahat tidak masuk script
    const evil = encodeURIComponent('x</script><script>alert(1)</script>');
    const page = await (await fetch(BASE + '/?a=' + evil, { headers: { cookie } })).text();
    assert(!page.includes('alert(1)'), 'XSS ?a= bocor');
    // Webhook tanpa secret 401; alamat @mail. lama tidak diterima.
    assert.strictEqual((await post('/webhook/email', { to: 'abc123@contoh.test', raw: 'x' })).status, 401);
    const mailOld = await post('/webhook/email', { to: 'abc123@mail.contoh.test', from: 'a@b.c', raw: 'From: a@b.c\r\n\r\nisi' }, { 'x-webhook-secret': 'w'.repeat(40) });
    assert.strictEqual((await mailOld.json()).stored, false, 'cabang @mail. masih hidup');
    // Alamat baru + multipart bersarang sangat dalam tidak crash
    const home0 = await (await fetch(BASE + '/', { headers: { cookie } })).text();
    const csrf = (home0.match(/name="csrf" value="([a-f0-9]{64})"/) || [])[1];
    assert(csrf, 'token CSRF tidak ada');
    assert.strictEqual((await fetch(BASE + '/new', { method: 'POST', headers: { cookie }, redirect: 'manual' })).status, 403, 'POST /new tanpa CSRF lolos');
    const nw = await fetch(BASE + '/new', { method: 'POST', headers: { cookie }, body: new URLSearchParams({ csrf }), redirect: 'manual' });
    const local = new URL(nw.headers.get('location'), BASE).searchParams.get('a');
    const to = local + '@contoh.test';
    let raw = 'From: a@b.c\r\nSubject: dalam\r\nContent-Type: text/plain\r\n\r\nisi';
    for (let i = 0; i < 200; i++) raw = 'From: a@b.c\r\nSubject: dalam\r\nContent-Type: multipart/mixed; boundary=B' + i + '\r\n\r\n--B' + i + '\r\n' + raw.replace(/^From:.*\r\nSubject:.*\r\n/, '') + '\r\n--B' + i + '--';
    assert.strictEqual((await (await post('/webhook/email', { to, from: 'a@b.c', raw }, { 'x-webhook-secret': 'w'.repeat(40) })).json()).stored, true);
    assert((await fetch(BASE + '/health')).ok, 'server crash oleh multipart dalam');
    // HTML jahat + lampiran EXE/docm diblokir, biner 8-bit via rawB64 utuh.
    const bin = Buffer.from(Array.from({ length: 256 }, (_, i) => i));
    const mime = Buffer.concat([
      Buffer.from('From: Jahat <j@b.c>\r\nSubject: hai\r\nContent-Type: multipart/mixed; boundary=BB\r\n\r\n' +
        '--BB\r\nContent-Type: text/html\r\n\r\n<html><script>alert(2)</script><p onclick="x()">kode verifikasi 731905</p><img src=x onerror=alert(3)></html>\r\n' +
        '--BB\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="jahat.exe"\r\nContent-Transfer-Encoding: base64\r\n\r\nTVo=\r\n' +
        '--BB\r\nContent-Type: application/vnd.ms-word.document.macroEnabled.12\r\nContent-Disposition: attachment; filename="makro.docm"\r\nContent-Transfer-Encoding: base64\r\n\r\nUEs=\r\n' +
        '--BB\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="data.dat"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n'),
      bin, Buffer.from('\r\n--BB--\r\n')]);
    assert.strictEqual((await (await post('/webhook/email', { to, from: 'j@b.c', rawB64: mime.toString('base64') }, { 'x-webhook-secret': 'w'.repeat(40) })).json()).stored, true);
    const inbox = await (await fetch(BASE + '/api/inbox?a=' + local, { headers: { cookie } })).json();
    const id = inbox.messages[0].id;
    const detail = await (await fetch(BASE + '/api/message?id=' + id, { headers: { cookie } })).json();
    assert(detail.html.includes('731905') && !detail.html.includes('alert(2)') && !detail.html.includes('onerror'), 'HTML jahat bocor');
    assert(detail.html.includes('Diblokir'), 'lampiran berbahaya tidak ditandai');
    assert.strictEqual((await fetch(BASE + '/api/attachment?id=' + id + '&i=0', { headers: { cookie } })).status, 403, 'EXE bisa diunduh');
    assert.strictEqual((await fetch(BASE + '/api/attachment?id=' + id + '&i=1', { headers: { cookie } })).status, 403, 'docm bisa diunduh');
    const dl = Buffer.from(await (await fetch(BASE + '/api/attachment?id=' + id + '&i=2', { headers: { cookie } })).arrayBuffer());
    assert(dl.equals(bin), 'lampiran biner rusak');
    assert(!fs.readFileSync(path.join(dir, 'mail.json'), 'utf8').includes('"raw"'), 'raw tersimpan lagi');
    // Email raw ~900 KB via base64 diterima (batas Worker/server klop).
    const big = 'From: a@b.c\r\nSubject: besar\r\nContent-Type: text/plain\r\n\r\n' + 'a'.repeat(900000);
    assert.strictEqual((await (await post('/webhook/email', { to, from: 'a@b.c', rawB64: Buffer.from(big).toString('base64') }, { 'x-webhook-secret': 'w'.repeat(40) })).json()).stored, true, 'email 900KB mental');
    // Body login raksasa tidak mematikan server
    await fetch(BASE + '/login', { method: 'POST', body: 'password=' + 'x'.repeat(100000) }).catch(() => {});
    assert((await fetch(BASE + '/health')).ok, 'server crash oleh body besar');
    // Batas login per-IP: x-forwarded-for berganti-ganti tetap terkunci sesudah 10 gagal.
    for (let i = 0; i < 10; i++) await fetch(BASE + '/login', { method: 'POST', headers: { 'cf-connecting-ip': '1.2.3.4' }, body: new URLSearchParams({ password: 'salah' }) });
    const locked = await fetch(BASE + '/login', { method: 'POST', headers: { 'cf-connecting-ip': '1.2.3.4' }, body: new URLSearchParams({ password: 'kuat-tes-12345' }), redirect: 'manual' });
    assert.strictEqual(locked.status, 429, 'batas login per-IP tidak mengunci');
    const otherIp = await fetch(BASE + '/login', { method: 'POST', headers: { 'cf-connecting-ip': '9.9.9.9' }, body: new URLSearchParams({ password: 'kuat-tes-12345' }), redirect: 'manual' });
    assert.strictEqual(otherIp.status, 302, 'IP lain ikut terkunci');
    // Script inline halaman harus valid: satu SyntaxError mematikan salin/refresh/buka pesan.
    const home = await (await fetch(BASE + '/', { headers: { cookie } })).text();
    const scripts = [...home.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
    assert(scripts.length >= 3, 'script halaman hilang');
    for (const sc of scripts) new vm.Script(sc);
    assert(home.includes('copyAddr') && home.includes('setInterval') && home.includes('openMsg'), 'fungsi inbox hilang');
    console.log('LULUS: kedaluwarsa tersaring, login per-IP, tanpa raw, simpan atomik 600, EXE/docm diblokir, biner utuh, email 900KB masuk, XSS tertutup, script inline valid');
  } finally { srv.kill(); fs.rmSync(dir, { recursive: true, force: true }); }
})().catch(e => { console.error('GAGAL', e.message); process.exit(1); });
