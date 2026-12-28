const express = require('express');
const fs = require('fs');

const app = express();
const LOG = '/var/log/app/app.jsonl';
const DATA = '/data';

function log(o) {
  try {
    fs.appendFileSync(LOG, JSON.stringify(Object.assign({ ts: Math.floor(Date.now() / 1000) }, o)) + '\n');
  } catch (e) { /* the log directory may be read-only for this user; see docs/safety.md */ }
}

app.use((req, res, next) => { log({ method: req.method, path: req.path }); next(); });
app.get('/health', (req, res) => res.send('ok'));
app.get('/ls', (req, res) => {
  let f = [];
  try { f = fs.readdirSync(DATA); } catch (e) { f = []; }
  res.json(f);
});
app.post('/rows', (req, res) => {
  try { fs.mkdirSync(DATA, { recursive: true }); } catch (e) { /* already there */ }
  fs.appendFileSync(DATA + '/rows.txt', 'r\n');
  res.status(201).send('ok');
});
app.get('/rows', (req, res) => {
  let n = 0;
  try { n = fs.readFileSync(DATA + '/rows.txt', 'utf8').split('\n').filter(Boolean).length; } catch (e) { n = 0; }
  res.send(String(n));
});
app.get('/', (req, res) => res.send('home'));
app.listen(3000, () => log({ up: true }));
