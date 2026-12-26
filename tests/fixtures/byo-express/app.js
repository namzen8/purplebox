const http = require('http');
const fs = require('fs');
const LOG = '/var/log/app/app.jsonl';
const DATA = '/data';
function log(o) { try { fs.appendFileSync(LOG, JSON.stringify(Object.assign({ ts: Date.now() }, o)) + '\n'); } catch (e) {} }
const server = http.createServer((req, res) => {
  log({ method: req.method, path: req.url });
  if (req.url === '/health') { res.writeHead(200); return res.end('ok'); }
  if (req.url === '/ls') {
    let f = [];
    try { f = fs.readdirSync(DATA); } catch (e) {}
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify(f));
  }
  if (req.url === '/rows' && req.method === 'POST') {
    try { fs.mkdirSync(DATA, { recursive: true }); } catch (e) {}
    fs.appendFileSync(DATA + '/rows.txt', 'r\n');
    res.writeHead(201); return res.end('ok');
  }
  if (req.url === '/rows') {
    let n = 0;
    try { n = fs.readFileSync(DATA + '/rows.txt', 'utf8').split('\n').filter(Boolean).length; } catch (e) {}
    res.writeHead(200); return res.end(String(n));
  }
  res.writeHead(200); res.end('home');
});
server.listen(3000, () => log({ up: true }));
