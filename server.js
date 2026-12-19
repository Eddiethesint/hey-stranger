const express = require('express');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e5, pingInterval: 10000, pingTimeout: 5000 });

app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (_req, res) => res.send('ok'));

const REPORTS_TO_BAN = 3;
const BAN_MS = 24 * 60 * 60 * 1000;

let waiting = null;               // socket waiting for a partner
const partners = new Map();       // socket.id -> partner socket
const reportCounts = new Map();   // ip -> number of reports
const bans = new Map();           // ip -> ban expiry timestamp

function ipOf(socket) {
  const fwd = socket.handshake.headers['x-forwarded-for'];
  return (fwd ? fwd.split(',')[0].trim() : socket.handshake.address) || 'unknown';
}

function isBanned(ip) {
  const until = bans.get(ip);
  if (!until) return false;
  if (Date.now() > until) { bans.delete(ip); return false; }
  return true;
}

function broadcastOnline() {
  io.emit('online', io.sockets.sockets.size);
}

function unpair(socket, notify = true) {
  if (waiting === socket) waiting = null;
  const partner = partners.get(socket.id);
  if (partner) {
    partners.delete(socket.id);
    partners.delete(partner.id);
    if (notify) partner.emit('partner-left');
  }
}

io.on('connection', (socket) => {
  const ip = ipOf(socket);
  let lastChat = 0;
  broadcastOnline();

  socket.on('find', () => {
    if (isBanned(ip)) return socket.emit('banned');
    unpair(socket);
    if (waiting && waiting !== socket && waiting.connected) {
      const other = waiting;
      waiting = null;
      partners.set(socket.id, other);
      partners.set(other.id, socket);
      socket.emit('matched', { initiator: true });
      other.emit('matched', { initiator: false });
    } else {
      waiting = socket;
      socket.emit('waiting');
    }
  });

  socket.on('signal', (data) => {
    const partner = partners.get(socket.id);
    if (partner) partner.emit('signal', data);
  });

  socket.on('chat', (text) => {
    const partner = partners.get(socket.id);
    if (!partner || typeof text !== 'string') return;
    const now = Date.now();
    if (now - lastChat < 500) return;            // simple rate limit
    lastChat = now;
    partner.emit('chat', text.slice(0, 500));
  });

  socket.on('report', () => {
    const partner = partners.get(socket.id);
    if (!partner) return;
    const pip = ipOf(partner);
    const count = (reportCounts.get(pip) || 0) + 1;
    reportCounts.set(pip, count);
    console.log(`REPORT against ${pip}: ${count}`);
    if (count >= REPORTS_TO_BAN) {
      bans.set(pip, Date.now() + BAN_MS);
      reportCounts.delete(pip);
      partner.emit('banned');
      partner.disconnect(true);
    } else {
      unpair(socket);
    }
    socket.emit('reported');
  });

  socket.on('leave', () => unpair(socket));
  socket.on('disconnect', () => {
    unpair(socket);
    broadcastOnline();
  });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Running on http://localhost:${PORT}`));
