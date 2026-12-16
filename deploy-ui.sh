#!/bin/bash
# Jalankan sebagai root di VPS sesudah server.js baru diupload ke /www/wwwroot/tempmail/
# Hanya restart tempmail; password/webhook secret/relay tidak diubah.
set -e
cd /www/wwwroot/tempmail
node --check server.js
ufw delete allow 2525/tcp 2>/dev/null || true
pm2 restart tempmail
pm2 save
sleep 2
curl -s http://127.0.0.1:8790/health; echo
curl -s -o /dev/null -w 'api-noauth %{http_code}\n' http://127.0.0.1:8790/api/inbox
curl -s -o /dev/null -w 'api-message-noauth %{http_code}\n' 'http://127.0.0.1:8790/api/message?id=x'
curl -s -o /dev/null -w 'api-attachment-noauth %{http_code}\n' 'http://127.0.0.1:8790/api/attachment?id=x&i=0'
curl -s -o /dev/null -w 'webhook-no-secret %{http_code}\n' -X POST http://127.0.0.1:8790/webhook/email -d '{}'
pm2 list | grep tempmail
