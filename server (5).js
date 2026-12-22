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
process.on('unhandledRejection', (e) => logErr(e));
const errLog = [];
const logErr = (e) => { console.error(e); errLog.unshift(new Date().toISOString() + ' ' + String((e && (e.code || e.message)) || e)); errLog.length = Math.min(errLog.length, 20); };
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch((e) => {
  logErr(e);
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
    if (!req.path.startsWith('/api/session/') && !req.path.startsWith('/api/admin/') && !sessionOk(req.uid, req.tab)) return res.status(409).json({ error: 'session' });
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


// ---------- TURN (Cloudflare Realtime, free tier) ----------
let iceCache = null, iceAt = 0;
const STUN_ONLY = [{ urls: 'stun:stun.l.google.com:19302' }];
app.get('/api/ice', authMw, wrap(async (_req, res) => {
  const id = process.env.TURN_KEY_ID, tok = process.env.TURN_KEY_API_TOKEN;
  if (!id || !tok) return res.json({ iceServers: STUN_ONLY });
  if (!iceCache || Date.now() - iceAt > 3600000) {
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${id}/credentials/generate-ice-servers`, {
      method: 'POST', headers: { Authorization: 'Bearer ' + tok, 'Content-Type': 'application/json' }, body: JSON.stringify({ ttl: 86400 })
    });
    if (!r.ok) { logErr('turn-' + r.status); return res.json({ iceServers: STUN_ONLY }); }
    const j = await r.json();
    iceCache = (j.iceServers || []).map((o) => ({ ...o, urls: [].concat(o.urls).filter((u) => !/:53(\?|$)/.test(u)) }));
    iceAt = Date.now();
  }
  res.json({ iceServers: iceCache.concat(STUN_ONLY) });
}));

// ---------- admin (read-only) ----------
const isAdmin = (req) => process.env.ADMIN_EMAIL && req.email.toLowerCase() === process.env.ADMIN_EMAIL.toLowerCase();
app.get('/api/admin/stats', authMw, wrap(async (req, res) => {
  if (!isAdmin(req)) return res.status(403).json({ error: 'Not allowed.' });
  const users = (await db.collection('users').count().get()).data().count;
  const recent = await db.collection('users').orderBy('createdAt', 'desc').limit(10).get();
  const reps = await db.collection('reports').get();
  const reported = reps.docs.map((d) => ({ who: d.id.slice(0, 8) + '…', reporters: (d.data().reporters || []).length })).sort((a, b) => b.reporters - a.reporters).slice(0, 10);
  res.json({
    users, online: io.sockets.sockets.size, waiting: waiting ? 1 : 0, uptimeMin: Math.round(process.uptime() / 60),
    permanentIpBans: permBans.size, bannedEmails: bannedEmails.size, activeTempBans: [...tempBans.values()].filter((t) => t > Date.now()).length,
    turn: !!process.env.TURN_KEY_ID, mail: mailOn, errors: errLog,
    recentSignups: recent.docs.map((d) => ({ name: d.data().name.split(' ')[0], country: d.data().country, at: d.data().createdAt })), mostReported: reported
  });
}));
app.get('/admin', (_req, res) => res.type('html').send(`<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin</title>
<style>body{font:16px system-ui;background:#1B1030;color:#FFF4E3;max-width:760px;margin:0 auto;padding:20px}button{font:inherit;padding:10px 18px;border-radius:99px;border:0;background:#FFC93C;cursor:pointer}.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}.t{background:#2A1A47;border-radius:14px;padding:12px}.t b{display:block;font-size:26px;color:#FFC93C}pre{background:#2A1A47;padding:12px;border-radius:14px;white-space:pre-wrap}</style>
<h1>Hey Stranger admin</h1><p id="m">Sign in with the admin Google account.</p><button id="b">Sign in with Google</button><div id="o"></div>
<script src="/firebase-config.js"></script><script type="module">
import { initializeApp } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-app.js';
import { getAuth, GoogleAuthProvider, signInWithPopup } from 'https://www.gstatic.com/firebasejs/10.12.2/firebase-auth.js';
const auth = getAuth(initializeApp(window.FIREBASE_CONFIG)), $ = (i) => document.getElementById(i);
async function load() {
  const r = await fetch('/api/admin/stats', { headers: { Authorization: 'Bearer ' + await auth.currentUser.getIdToken() } }), j = await r.json();
  if (!r.ok) { $('m').textContent = j.error || 'Failed'; return; }
  $('m').textContent = 'Updated ' + new Date().toLocaleTimeString() + ' (refreshes every 30s)'; $('b').hidden = true;
  const tile = (k, v) => '<div class="t"><b>' + v + '</b>' + k + '</div>';
  const txt = (x) => String(x).replace(/[<>&]/g, '');
  $('o').innerHTML = '<div class="g">' + tile('Accounts', j.users) + tile('Chatting now', j.online) + tile('Waiting', j.waiting) + tile('Uptime (min)', j.uptimeMin) + tile('Permanent IP bans', j.permanentIpBans) + tile('Banned emails', j.bannedEmails) + tile('24h bans active', j.activeTempBans) + tile('TURN on', j.turn ? 'yes' : 'NO') + tile('Email codes on', j.mail ? 'yes' : 'no') + '</div>'
   + '<h2>Newest signups</h2><pre>' + j.recentSignups.map((s) => txt(s.name) + ' (' + txt(s.country) + ') ' + new Date(s.at).toLocaleString()).join('\\n') + '</pre>'
   + '<h2>Most reported (distinct reporters)</h2><pre>' + (j.mostReported.map((x) => x.who + ': ' + x.reporters).join('\\n') || 'none') + '</pre>'
   + '<h2>Recent server errors</h2><pre>' + (j.errors.map(txt).join('\\n') || 'none') + '</pre>';
  setTimeout(load, 30000);
}
$('b').onclick = async () => { try { await signInWithPopup(auth, new GoogleAuthProvider()); load(); } catch (e) { $('m').textContent = 'Sign-in failed.'; } };
</script>`));

// ---------- Terms and Privacy ----------
const legal = (title, body) => `<!DOCTYPE html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} – Hey Stranger</title>
<style>body{font:17px/1.6 system-ui,sans-serif;background:#1B1030;color:#FFF4E3;max-width:720px;margin:0 auto;padding:24px 18px}a{color:#FFC93C}h1,h2{font-family:system-ui;line-height:1.2}</style>
<p><a href="/">← Back to Hey Stranger</a></p><h1>${title}</h1><p><small>Last updated December 2026</small></p>${body}</html>`;
const contact = () => process.env.CONTACT_EMAIL || 'the site owner';
app.get('/terms', (_req, res) => res.type('html').send(legal('Terms of Use', `
<h2>Who can use Hey Stranger</h2><p>You must be 18 or older. If you are under 18, you may not sign up or use this site. Accounts that belong to minors are removed and the email address is permanently banned.</p>
<h2>Rules</h2><ul><li>No nudity, sexual content, harassment, hate, threats, scams or illegal content.</li><li>Do not record, screenshot or share another person’s video, photo or details without their permission.</li><li>Do not use another person’s account, create fake accounts, or try to get around bans, age checks or the one-session rule.</li><li>Do not share personal details such as your address or financial information with strangers.</li></ul>
<h2>Moderation and bans</h2><p>Users can report each other, and the site uses automatic checks that may hide video that looks inappropriate. People who are reported by several users can be banned for 24 hours, and people reported by many users can be banned permanently by IP address and email. We can suspend any account at any time. Automatic checks are not perfect, so you use the service at your own risk and should report anything that is not okay.</p>
<h2>Safety</h2><p>You are talking to strangers. We cannot verify who anyone is or what they say. Be careful, and leave a chat whenever you want.</p>
<h2>Stranger Points and Premium</h2><p>Stranger Points have no cash value and can be changed or removed. Self-referrals and duplicate signups do not earn points. Paid Premium features, if offered, will have their own price and terms shown before you pay.</p>
<h2>No guarantees</h2><p>The service is provided as it is, may be unavailable at times, and we are not responsible for what other users say or do.</p>
<h2 id="contact">Contact and abuse reports</h2><p>To report abuse or ask a question, email ${contact()}.</p>`)));
app.get('/privacy', (_req, res) => res.type('html').send(legal('Privacy Policy', `
<h2>What we collect</h2><ul><li>Account details: email, name or nickname, age, gender, country or region, and an optional profile photo.</li><li>Referral and points data.</li><li>Your IP address, used to prevent abuse and enforce bans.</li><li>Reports made about users, and ban records.</li></ul>
<h2>What other users see</h2><p>The person you are matched with sees your name, age, country and profile photo, and your live video and chat.</p>
<h2>Video and chat</h2><p>Video and audio go directly between users (peer to peer) and are not recorded or stored by us. Some connections pass through a relay service to connect, and the content stays encrypted. Chat messages pass through our server to reach the other person and are not saved. Automatic nudity checks run on your device and the images are not uploaded.</p>
<h2>Services we use</h2><p>Google Firebase (sign-in and database), Render (hosting), Cloudflare (connection relay) and, if you buy Premium, a payment provider. They process data for us under their own policies. We do not sell your data.</p>
<h2>Age</h2><p>Hey Stranger is for adults only. We do not knowingly keep information from anyone under 18. If we learn that an account belongs to a minor, we delete the profile and keep only a one-way scrambled form of the email address so it stays banned.</p>
<h2>Your choices</h2><p>You can change your photo any time. To ask for your account and data to be deleted, email ${contact()}.</p>`)));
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
