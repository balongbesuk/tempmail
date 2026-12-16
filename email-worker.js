// Cloudflare Email Worker: terima email Email Routing, teruskan ke webhook tempmail.
// Raw dikirim base64 (bukan teks) agar lampiran biner 8-bit tidak rusak.
// Batas raw 1 MB sama dengan server; body JSON base64 ~1,37 MB < batas server 1,5 MB.
export default {
  async email(message, env) {
    const buf = new Uint8Array(await new Response(message.raw).arrayBuffer());
    if (buf.length > 1024 * 1024) { message.setReject('Message too large'); return; }
    let bin = '';
    for (let i = 0; i < buf.length; i += 32768) bin += String.fromCharCode(...buf.subarray(i, i + 32768));
    const res = await fetch('https://tempmail.galaxynet.my.id/webhook/email', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
      body: JSON.stringify({ to: message.to, from: message.from, rawB64: btoa(bin) })
    });
    if (!res.ok) message.setReject('Tempmail webhook failed: ' + res.status);
  }
};
