// Cloudflare Email Worker: terima email Email Routing, teruskan ke webhook tempmail.
// Variabel Worker wajib: WEBHOOK_URL (mis. https://tempmail.contoh.com/webhook/email)
// dan secret WEBHOOK_SECRET yang sama dengan server.
export default {
  async email(message, env) {
    if (!env.WEBHOOK_URL || !env.WEBHOOK_SECRET) { message.setReject('Tempmail webhook belum dikonfigurasi'); return; }
    const buf = new Uint8Array(await new Response(message.raw).arrayBuffer());
    if (buf.length > 1024 * 1024) { message.setReject('Message too large'); return; }
    let bin = '';
    for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode(...buf.subarray(i, i + 32768));
    const res = await fetch(env.WEBHOOK_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
      body: JSON.stringify({ to: message.to, from: message.from, rawB64: btoa(bin) })
    });
    if (!res.ok) message.setReject('Tempmail webhook failed: ' + res.status);
  }
};
