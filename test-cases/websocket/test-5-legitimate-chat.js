// Legitimate: Chat application uses WebSocket
const WebSocket = require('ws');

const ws = new WebSocket('wss://chat.example.com/stream');

ws.on('message', (message) => {
  // Display message to user
  displayMessage(message);
});

function sendMessage(text) {
  ws.send(text);
}

function displayMessage(msg) {
  console.log('Received:', msg);
}
