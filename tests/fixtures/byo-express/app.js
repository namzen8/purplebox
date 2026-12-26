const http = require('http');
const fs = require('fs');
const LOG = '/var/log/app/app.jsonl';
const DATA = '/data';
function log(o) { try { fs.appendFileSync(LOG, JSON.stringify(Object.assign({ ts: Date.now() }, o)) + '\n'); } catch (e) {} }
const server = http.createServer((req, res) => {
  const u = req.url.split('?')[0];
  log({ method: req.method, path: u });
  if (u === '/health') { res.writeHead(200); return res.end('ok'); }
  if (u === '/ls') {
    let f = [];
    try { f = fs.readdirSync(DATA); } catch (e) {}
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify(f));
  }
  if (u === '/rows' && req.method === 'POST') {
    try { fs.mkdirSync(DATA, { recursive: true }); } catch (e) {}
    fs.appendFileSync(DATA + '/rows.txt', 'r\n');
    res.writeHead(201); return res.end('ok');
  }
  if (u === '/rows') {
    let n = 0;
    try { n = fs.readFileSync(DATA + '/rows.txt', 'utf8').split('\n').filter(Boolean).length; } catch (e) {}
    res.writeHead(200); return res.end(String(n));
  }
  res.writeHead(200); res.end('home');
});
server.listen(3000, () => log({ up: true }));
