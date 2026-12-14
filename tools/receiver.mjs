// 接收端：POST /notify/request|response -> 存盘 + 打印概要
// 用法: node packet-forward/tools/receiver.mjs [port]
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const port = Number(process.argv[2] || 4693);
const dir = 'packet-forward/captures';
fs.mkdirSync(dir, { recursive: true });

let n = 0;
const hex = (b, len = 48) => b.subarray(0, len).toString('hex');
const printable = (b) => Array.from(b.subarray(0, 64)).map((c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('');

http.createServer((req, res) => {
  const chunks = [];
  req.on('data', (c) => chunks.push(c));
  req.on('end', () => {
    const body = Buffer.concat(chunks);
    n++;
    const id = String(n).padStart(4, '0');
    const kind = req.url.includes('request') ? 'req' : req.url.includes('response') ? 'resp' : 'other';
    const file = path.join(dir, `${id}-${kind}.msgpack`);
    fs.writeFileSync(file, body);
    const line = `#${id} ${req.method} ${req.url} ${body.length}B pair=${req.headers['x-cap-pair-id'] || '-'}\n` +
      `  head=${hex(body)}  |${printable(body)}|\n  hdrs=${JSON.stringify(req.headers)}\n`;
    process.stdout.write(line);
    fs.appendFileSync(path.join(dir, 'index.log'), line);
    res.writeHead(200, { 'content-type': 'text/plain' });
    res.end('ok');
  });
}).listen(port, '0.0.0.0', () => console.log(`receiver listening on 0.0.0.0:${port} -> ${dir}`));
