const express = require('express');
const http = require('http');
const path = require('path');
const { Server } = require('socket.io');
const admin = require('firebase-admin');

let db = null;
try {
  admin.initializeApp({ credential: admin.credential.cert(JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)) });
  db = admin.firestore();
} catch (e) { console.error('Firebase is not configured:', e.message); }
const FV = admin.firestore.FieldValue;

const crypto = require('crypto');
const sha = (x) => crypto.createHash('sha256').update(String(x)).digest('hex');
const normEmail = (e) => {
  e = String(e || '').toLowerCase().trim();
  let [l, d] = e.split('@');
  if (!d) return e;
  if (d === 'googlemail.com') d = 'gmail.com';
  l = l.split('+')[0];
  if (d === 'gmail.com') l = l.replace(/\./g, '');
  return l + '@' + d;
};
const bannedEmails = new Set();
if (db) db.collection('bannedEmails').get().then((q) => q.forEach((d) => bannedEmails.add(d.id))).catch(console.error);

// One active session per account (single server instance, kept in memory)
const sessions = new Map(); // uid -> { tab, seen, pend, lastMail }
const FRESH = 45000;
const activeSession = (uid) => { const x = sessions.get(uid); return x && Date.now() - x.seen < FRESH ? x : null; };
const sessionOk = (uid, tab) => { const x = activeSession(uid); return !!x && x.tab === tab; };

const mailOn = !!(process.env.BREVO_API_KEY && process.env.MAIL_FROM);
async function sendMail(to, subject, text) {
  const r = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': process.env.BREVO_API_KEY, 'content-type': 'application/json' },
    body: JSON.stringify({ sender: { name: 'Hey Stranger', email: process.env.MAIL_FROM }, to: [{ email: to }], subject, textContent: text })
  });
  if (!r.ok) throw new Error('mail-' + r.status);
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, { maxHttpBufferSize: 1e5, pingInterval: 10000, pingTimeout: 5000 });
app.use(express.json({ limit: '80kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('/health', (_req, res) => res.send('ok'));
process.on('unhandledRejection', (e) => console.error('Unhandled:', e));
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch((e) => {
  console.error(e);
  res.status(500).json({ error: 'Server error (' + (e.code || e.message) + '). Please try again.' });
});

const GENDERS = ['female', 'male', 'non-binary', 'prefer not to say'];
const REFERRER_POINTS = 100, NEW_USER_POINTS = 50;
const TEMP_BAN_AT = 3, TEMP_BAN_MS = 24 * 60 * 60 * 1000, PERMANENT_BAN_OVER = 10;
const SEARCH_MS = 30000;

const keyOf = (ip) => String(ip).replace(/[^a-zA-Z0-9]/g, '_');
const clientIp = (headers, addr) => ((headers['x-forwarded-for'] || '').split(',')[0].trim() || addr || 'unknown');
const permBans = new Set();
const tempBans = new Map();
const recentReporters = new Map(); // ip -> Set(uid)
const isBanned = (ip) => {
  if (permBans.has(keyOf(ip))) return true;
  const until = tempBans.get(ip);
  if (until && Date.now() < until) return true;
  tempBans.delete(ip);
  return false;
};
if (db) db.collection('bans').get().then((s) => s.forEach((d) => permBans.add(d.id))).catch(console.error);

// ---------- accounts ----------
async function authMw(req, res, next) {
  if (!db) return res.status(503).json({ error: 'Accounts are not set up yet.' });
  req.ip2 = clientIp(req.headers, req.socket.remoteAddress);
  if (isBanned(req.ip2)) return res.status(403).json({ error: 'This device is banned.' });
  try {
    const tok = (req.headers.authorization || '').replace('Bearer ', '') || (req.body && req.body.token) || '';
    const d = await admin.auth().verifyIdToken(tok);
    if (bannedEmails.has(sha(normEmail(d.email)))) return res.status(403).json({ error: 'banned-email' });
    if (!d.email_verified) return res.status(403).json({ error: 'Please verify your email first.' });
    req.uid = d.uid; req.email = d.email || '';
    req.tab = String(req.headers['x-tab-id'] || (req.body && req.body.tab) || '').slice(0, 64);
    if (!req.path.startsWith('/api/session/') && !sessionOk(req.uid, req.tab)) return res.status(409).json({ error: 'session' });
    next();
  } catch (e) { res.status(401).json({ error: 'Please sign in again.' }); }
}
const publicProfile = ({ signupIp, ...p }) => p;

app.get('/api/me', authMw, wrap(async (req, res) => {
  const s = await db.collection('users').doc(req.uid).get();
  res.json({ profile: s.exists ? publicProfile(s.data()) : null });
}));

app.post('/api/profile', authMw, wrap(async (req, res) => {
  const { name, age, gender, country, ref } = req.body || {};
  const a = parseInt(age, 10);
  if (Number.isFinite(a) && a < 18) {
    const h = sha(normEmail(req.email));
    bannedEmails.add(h);
    await db.collection('bannedEmails').doc(h).set({ at: Date.now() });
    admin.auth().updateUser(req.uid, { disabled: true }).catch(console.error);
    return res.status(403).json({ error: 'banned-minor' });
  }
  if (!(a >= 18 && a <= 99)) return res.status(400).json({ error: 'Please enter a valid age.' });
  if (typeof name !== 'string' || name.trim().length < 2 || name.length > 40 || !GENDERS.includes(gender) || !/^[A-Z]{2}$/.test(country || ''))
    return res.status(400).json({ error: 'Please fill in every field.' });
  const me = db.collection('users').doc(req.uid);
  let result;
  try {
    await db.runTransaction(async (tx) => {
      const snap = await tx.get(me);
      if (snap.exists) { result = snap.data(); return; }
      let referrer = null;
      if (ref) {
        const q = await tx.get(db.collection('users').where('refCode', '==', String(ref).toUpperCase().slice(0, 12)).limit(1));
        if (!q.empty && q.docs[0].id !== req.uid && q.docs[0].data().signupIp !== req.ip2) referrer = q.docs[0];
      }
      result = { name: name.trim(), age: a, avatar: '', gender, country, email: req.email, refCode: Math.random().toString(36).slice(2, 8).toUpperCase(),
        points: referrer ? NEW_USER_POINTS : 0, referrals: 0, premium: false, waitlist: false, signupIp: req.ip2,
        referredBy: referrer ? referrer.id : null, createdAt: Date.now() };
      tx.set(me, result);
      if (referrer) tx.update(referrer.ref, { points: FV.increment(REFERRER_POINTS), referrals: FV.increment(1) });
    });
    res.json({ profile: publicProfile(result) });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Something went wrong. Try again.' }); }
}));

app.post('/api/waitlist', authMw, wrap(async (req, res) => {
  await db.collection('users').doc(req.uid).update({ waitlist: true });
  res.json({ ok: true });
}));

app.post('/api/avatar', authMw, wrap(async (req, res) => {
  const av = (req.body || {}).avatar;
  if (av !== '' && !(typeof av === 'string' && /^data:image\/jpeg;base64,[A-Za-z0-9+\/=]+$/.test(av) && av.length < 60000))
    return res.status(400).json({ error: 'That photo is too large or not a valid image.' });
  await db.collection('users').doc(req.uid).update({ avatar: av });
  res.json({ ok: true });
}));

function takeover(uid, tab) {
  sessions.set(uid, { tab, seen: Date.now() });
  for (const [, sk] of io.sockets.sockets) if (sk.data.uid === uid && sk.data.tab !== tab) { sk.emit('kicked'); sk.disconnect(true); }
}

app.post('/api/session/claim', authMw, wrap(async (req, res) => {
  if (!req.tab) return res.status(400).json({ error: 'Bad request' });
  const cur = activeSession(req.uid);
  if (!cur || cur.tab === req.tab) { takeover(req.uid, req.tab); return res.json({ ok: true }); }
  if (!mailOn) return res.json({ blocked: 'This account is already open in another tab or device. Close it there, wait a minute, then reload this page.' });
  if (!cur.lastMail || Date.now() - cur.lastMail > 60000) {
    const code = String(crypto.randomInt(100000, 1000000));
    cur.pend = { h: sha(code + req.uid), exp: Date.now() + 600000, tries: 0 };
    cur.lastMail = Date.now();
    await sendMail(req.email, 'Your Hey Stranger verification code',
      `Your verification code is ${code}. It expires in 10 minutes.\n\nSomeone just tried to open your Hey Stranger account in another tab or device. If that was you, enter the code. If not, change your password right away.`);
  }
  res.json({ needCode: true });
}));

app.post('/api/session/verify', authMw, wrap(async (req, res) => {
  const cur = sessions.get(req.uid);
  const code = String((req.body || {}).code || '').trim();
  if (!cur || !cur.pend || Date.now() > cur.pend.exp) return res.status(400).json({ error: 'That code expired. Press Resend code.' });
  if (++cur.pend.tries > 5) { cur.pend = null; return res.status(429).json({ error: 'Too many wrong tries. Press Resend code for a new one.' }); }
  if (sha(code + req.uid) !== cur.pend.h) return res.status(400).json({ error: 'That code isn’t right.' });
  takeover(req.uid, req.tab);
  res.json({ ok: true });
}));

app.post('/api/session/heartbeat', authMw, (req, res) => {
  const cur = activeSession(req.uid);
  if (!cur) { takeover(req.uid, req.tab); return res.json({ ok: true }); }
  if (cur.tab !== req.tab) return res.status(409).json({ error: 'session' });
  cur.seen = Date.now();
  res.json({ ok: true });
});

app.post('/api/session/release', authMw, (req, res) => {
  const cur = sessions.get(req.uid);
  if (cur && cur.tab === req.tab) sessions.delete(req.uid);
  res.json({ ok: true });
});

app.get('/api/leaderboard', wrap(async (_req, res) => {
  if (!db) return res.json({ top: [] });
  const s = await db.collection('users').where('points', '>', 0).orderBy('points', 'desc').limit(10).get();
  res.json({ top: s.docs.map((d) => ({ name: d.data().name.split(' ')[0], country: d.data().country, points: d.data().points })) });
}));
app.get('/api/stats', (_req, res) => res.json({ online: io.sockets.sockets.size }));

// ---------- chat ----------
let waiting = null;
const partners = new Map();
const peerOf = (d) => ({ name: d.name, age: d.age, country: d.country, avatar: d.avatar });
const broadcastOnline = () => io.emit('online', io.sockets.sockets.size);

function unpair(socket, notify = true) {
  clearTimeout(socket.data.timer);
  if (waiting === socket) waiting = null;
  const partner = partners.get(socket.id);
  if (partner) {
    partners.delete(socket.id);
    partners.delete(partner.id);
    if (notify) partner.emit('partner-left');
  }
}

io.use(async (socket, next) => {
  try {
    const ip = clientIp(socket.handshake.headers, socket.handshake.address);
    if (isBanned(ip)) return next(new Error('banned'));
    const dec = await admin.auth().verifyIdToken(socket.handshake.auth.token);
    if (!dec.email_verified) return next(new Error('unverified'));
    if (bannedEmails.has(sha(normEmail(dec.email)))) return next(new Error('banned'));
    const tab = String(socket.handshake.auth.tab || '').slice(0, 64);
    if (!sessionOk(dec.uid, tab)) return next(new Error('session'));
    const s = await db.collection('users').doc(dec.uid).get();
    if (!s.exists) return next(new Error('no-profile'));
    const p = s.data();
    socket.data = { uid: dec.uid, tab, ip, name: p.name.split(' ')[0], age: p.age, country: p.country, avatar: p.avatar || '' };
    next();
  } catch (e) { next(new Error('auth')); }
});

io.on('connection', (socket) => {
  let lastChat = 0;
  broadcastOnline();

  socket.on('find', () => {
    unpair(socket);
    if (waiting && waiting !== socket && waiting.connected) {
      const other = waiting;
      waiting = null;
      clearTimeout(other.data.timer);
      partners.set(socket.id, other);
      partners.set(other.id, socket);
      socket.emit('matched', { initiator: true, peer: peerOf(other.data) });
      other.emit('matched', { initiator: false, peer: peerOf(socket.data) });
    } else {
      waiting = socket;
      socket.emit('waiting');
      socket.data.timer = setTimeout(() => {
        if (waiting === socket) { waiting = null; socket.emit('no-one'); }
      }, SEARCH_MS);
    }
  });

  socket.on('signal', (data) => { const p = partners.get(socket.id); if (p) p.emit('signal', data); });

  socket.on('chat', (text) => {
    const p = partners.get(socket.id);
    if (!p || typeof text !== 'string' || Date.now() - lastChat < 500) return;
    lastChat = Date.now();
    p.emit('chat', text.slice(0, 500));
  });

  socket.on('report', async () => {
    const partner = partners.get(socket.id);
    if (!partner) return;
    const pip = partner.data.ip;
    const set = recentReporters.get(pip) || new Set();
    set.add(socket.data.uid);
    recentReporters.set(pip, set);
    let total = set.size;
    try {
      const r = db.collection('reports').doc(keyOf(pip));
      await r.set({ reporters: FV.arrayUnion(socket.data.uid) }, { merge: true });
      total = (await r.get()).data().reporters.length;
    } catch (e) { console.error(e); }
    console.log(`REPORT against ${pip}: ${total} reporters`);
    if (total > PERMANENT_BAN_OVER) {
      permBans.add(keyOf(pip));
      db.collection('bans').doc(keyOf(pip)).set({ at: Date.now() }).catch(console.error);
      partner.emit('banned'); partner.disconnect(true);
    } else if (set.size >= TEMP_BAN_AT) {
      tempBans.set(pip, Date.now() + TEMP_BAN_MS);
      recentReporters.delete(pip);
      partner.emit('banned'); partner.disconnect(true);
    } else unpair(socket);
    socket.emit('reported');
  });

  socket.on('leave', () => unpair(socket));
  socket.on('disconnect', () => { unpair(socket); broadcastOnline(); });
});

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`Running on http://localhost:${PORT}`));
