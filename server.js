// server.js
// Backend for the desktop chat app (Discord-like).
// Handles: registration/login, servers (guilds), channels, real-time messages,
// and WebRTC signaling for voice calls (the server never sees/hears audio itself —
// it only relays connection info so two clients can talk directly, peer-to-peer).

const express = require('express');
const http = require('http');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const { v4: uuid } = require('uuid');
const { Server } = require('socket.io');
const fs = require('fs');
const path = require('path');

const DB_PATH = path.join(__dirname, 'db.json');
const PORT = process.env.PORT || 4000;

// ---------- Simple JSON "database" ----------
function loadDB() {
  if (!fs.existsSync(DB_PATH)) {
    const empty = { users: [], servers: [], messages: [], sessions: {}, dms: [], friendships: [] };
    fs.writeFileSync(DB_PATH, JSON.stringify(empty, null, 2));
    return empty;
  }
  const data = JSON.parse(fs.readFileSync(DB_PATH, 'utf-8'));
  if (!data.sessions) data.sessions = {}; // migrate older db.json files
  if (!data.dms) data.dms = [];
  if (!data.friendships) data.friendships = [];
  return data;
}
function saveDB(db) {
  fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}
let db = loadDB();

// Session tokens now live in db.sessions (persisted to disk), so restarting
// the server no longer logs everyone out. `sessions` below is just a shortcut
// reference to the same object.
const sessions = db.sessions;

// In-memory voice presence: channelId -> Map(socketId -> { userId, username })
const voiceRooms = {};

// ---------- Express setup ----------
const app = express();
app.use(cors());
app.use(express.json());

function authMiddleware(req, res, next) {
  const token = req.headers['authorization'];
  const userId = sessions[token];
  if (!userId) return res.status(401).json({ error: 'Не авторизован' });
  req.userId = userId;
  next();
}

// --- Register ---
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || password.length < 4) {
    return res.status(400).json({ error: 'Некорректные данные (пароль от 4 символов)' });
  }
  if (db.users.find(u => u.username === username)) {
    return res.status(400).json({ error: 'Имя пользователя уже занято' });
  }
  const user = {
    id: uuid(),
    username,
    passwordHash: bcrypt.hashSync(password, 8),
    displayName: username,
    avatarDataUrl: null,
  };
  db.users.push(user);
  const token = uuid();
  sessions[token] = user.id;
  saveDB(db);
  res.json({ token, user: publicUser(user) });
});

function publicUser(user) {
  return {
    id: user.id,
    username: user.username,
    displayName: user.displayName || user.username,
    avatarDataUrl: user.avatarDataUrl || null,
  };
}

// --- Login ---
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.users.find(u => u.username === username);
  if (!user || !bcrypt.compareSync(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Неверный логин или пароль' });
  }
  const token = uuid();
  sessions[token] = user.id;
  saveDB(db);
  res.json({ token, user: publicUser(user) });
});

// --- Get my profile ---
app.get('/api/me', authMiddleware, (req, res) => {
  const user = db.users.find(u => u.id === req.userId);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  res.json(publicUser(user));
});

// --- Update my profile (nickname, username, avatar) ---
app.patch('/api/profile', authMiddleware, (req, res) => {
  const user = db.users.find(u => u.id === req.userId);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  const { username, displayName, avatarDataUrl } = req.body;

  if (username && username !== user.username) {
    if (db.users.find(u => u.username === username && u.id !== user.id)) {
      return res.status(400).json({ error: 'Это имя пользователя уже занято' });
    }
    user.username = username;
  }
  if (typeof displayName === 'string' && displayName.trim()) {
    user.displayName = displayName.trim();
  }
  if (typeof avatarDataUrl === 'string') {
    // Basic sanity limit (~1.5MB base64) so db.json doesn't balloon.
    if (avatarDataUrl.length > 2_000_000) {
      return res.status(400).json({ error: 'Изображение слишком большое' });
    }
    user.avatarDataUrl = avatarDataUrl;
  }
  saveDB(db);
  res.json(publicUser(user));
});

// --- Get public info for any user (used to show names/avatars in chat) ---
app.get('/api/users/:id/public', authMiddleware, (req, res) => {
  const user = db.users.find(u => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: 'Пользователь не найден' });
  res.json(publicUser(user));
});

// --- Get my servers ---
app.get('/api/servers', authMiddleware, (req, res) => {
  const myServers = db.servers.filter(s => s.members.includes(req.userId));
  res.json(myServers);
});

// --- Create a server (guild) ---
app.post('/api/servers', authMiddleware, (req, res) => {
  const { name } = req.body;
  if (!name) return res.status(400).json({ error: 'Укажите название сервера' });
  const server = {
    id: uuid(),
    name,
    ownerId: req.userId,
    members: [req.userId],
    channels: [{ id: uuid(), name: 'general' }],
    inviteCode: uuid().slice(0, 8),
  };
  db.servers.push(server);
  saveDB(db);
  res.json(server);
});

// --- Join a server via invite code ---
app.post('/api/servers/join', authMiddleware, (req, res) => {
  const { inviteCode } = req.body;
  const server = db.servers.find(s => s.inviteCode === inviteCode);
  if (!server) return res.status(404).json({ error: 'Сервер с таким кодом не найден' });
  if (!server.members.includes(req.userId)) {
    server.members.push(req.userId);
    saveDB(db);
  }
  res.json(server);
});

// --- Create a channel inside a server ---
app.post('/api/servers/:serverId/channels', authMiddleware, (req, res) => {
  const server = db.servers.find(s => s.id === req.params.serverId);
  if (!server) return res.status(404).json({ error: 'Сервер не найден' });
  if (!server.members.includes(req.userId)) return res.status(403).json({ error: 'Нет доступа' });
  const { name } = req.body;
  const channel = { id: uuid(), name: name || 'new-channel' };
  server.channels.push(channel);
  saveDB(db);
  res.json(channel);
});

// --- Get message history for a channel ---
app.get('/api/channels/:channelId/messages', authMiddleware, (req, res) => {
  const msgs = db.messages
    .filter(m => m.channelId === req.params.channelId)
    .slice(-200); // last 200 messages
  res.json(msgs);
});

// ---------- Direct messages (DMs) ----------
// A DM "room" is identified by a deterministic id built from both users' ids,
// so it's found the same way from either side of the conversation.
function dmIdFor(a, b) { return 'dm:' + [a, b].sort().join(':'); }

// --- List my DM conversations ---
app.get('/api/dms', authMiddleware, (req, res) => {
  const mine = db.dms.filter(d => d.participantIds.includes(req.userId));
  const result = mine.map(d => {
    const otherId = d.participantIds.find(id => id !== req.userId);
    const other = db.users.find(u => u.id === otherId);
    return {
      dmId: d.id,
      otherUser: other ? publicUser(other) : { id: otherId, username: 'unknown', displayName: 'Удалённый пользователь', avatarDataUrl: null },
    };
  });
  res.json(result);
});

// --- Start (or reuse) a DM conversation by username ---
app.post('/api/dms', authMiddleware, (req, res) => {
  const { username } = req.body;
  const target = db.users.find(u => u.username === username);
  if (!target) return res.status(404).json({ error: 'Пользователь не найден' });
  if (target.id === req.userId) return res.status(400).json({ error: 'Нельзя написать самому себе' });
  const id = dmIdFor(req.userId, target.id);
  let dm = db.dms.find(d => d.id === id);
  if (!dm) {
    dm = { id, participantIds: [req.userId, target.id] };
    db.dms.push(dm);
    saveDB(db);
  }
  res.json({ dmId: dm.id, otherUser: publicUser(target) });
});

// --- DM message history ---
app.get('/api/dms/:dmId/messages', authMiddleware, (req, res) => {
  const dm = db.dms.find(d => d.id === req.params.dmId);
  if (!dm || !dm.participantIds.includes(req.userId)) return res.status(403).json({ error: 'Нет доступа' });
  const msgs = db.messages.filter(m => m.channelId === req.params.dmId).slice(-200);
  res.json(msgs);
});

// ---------- Friends ----------
// A friendship row goes through two states: 'pending' (request sent, not yet
// answered) then 'accepted'. Declining or unfriending just removes the row.

app.get('/api/friends', authMiddleware, (req, res) => {
  const mine = db.friendships.filter(f => f.users.includes(req.userId));
  const otherOf = (f) => db.users.find(u => u.id === f.users.find(id => id !== req.userId));

  const accepted = mine
    .filter(f => f.status === 'accepted')
    .map(f => ({ friendshipId: f.id, user: publicUser(otherOf(f)) }));

  const incoming = mine
    .filter(f => f.status === 'pending' && f.requestedBy !== req.userId)
    .map(f => ({ friendshipId: f.id, user: publicUser(otherOf(f)) }));

  const outgoing = mine
    .filter(f => f.status === 'pending' && f.requestedBy === req.userId)
    .map(f => ({ friendshipId: f.id, user: publicUser(otherOf(f)) }));

  res.json({ accepted, incoming, outgoing });
});

app.post('/api/friends/request', authMiddleware, (req, res) => {
  const { username } = req.body;
  const target = db.users.find(u => u.username === username);
  if (!target) return res.status(404).json({ error: 'Пользователь не найден' });
  if (target.id === req.userId) return res.status(400).json({ error: 'Нельзя добавить самого себя' });
  const existing = db.friendships.find(f => f.users.includes(req.userId) && f.users.includes(target.id));
  if (existing) {
    return res.status(400).json({ error: existing.status === 'accepted' ? 'Уже в друзьях' : 'Заявка уже отправлена' });
  }
  const friendship = { id: uuid(), users: [req.userId, target.id], status: 'pending', requestedBy: req.userId };
  db.friendships.push(friendship);
  saveDB(db);
  res.json({ friendshipId: friendship.id, user: publicUser(target) });
});

app.post('/api/friends/:id/accept', authMiddleware, (req, res) => {
  const f = db.friendships.find(x => x.id === req.params.id);
  if (!f || !f.users.includes(req.userId)) return res.status(404).json({ error: 'Заявка не найдена' });
  if (f.requestedBy === req.userId) return res.status(400).json({ error: 'Нельзя принять свою же заявку' });
  f.status = 'accepted';
  saveDB(db);
  res.json({ ok: true });
});

// Declining an incoming request or cancelling one you sent both just delete the row.
app.post('/api/friends/:id/decline', authMiddleware, (req, res) => {
  const idx = db.friendships.findIndex(x => x.id === req.params.id && x.users.includes(req.userId));
  if (idx === -1) return res.status(404).json({ error: 'Заявка не найдена' });
  db.friendships.splice(idx, 1);
  saveDB(db);
  res.json({ ok: true });
});

// Unfriending an existing friend.
app.delete('/api/friends/:id', authMiddleware, (req, res) => {
  const idx = db.friendships.findIndex(x => x.id === req.params.id && x.users.includes(req.userId));
  if (idx === -1) return res.status(404).json({ error: 'Не найдено' });
  db.friendships.splice(idx, 1);
  saveDB(db);
  res.json({ ok: true });
});

// ---------- HTTP + Socket.io ----------
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

io.use((socket, next) => {
  const token = socket.handshake.auth?.token;
  const userId = sessions[token];
  if (!userId) return next(new Error('Не авторизован'));
  socket.userId = userId;
  const user = db.users.find(u => u.id === userId);
  socket.username = user ? (user.displayName || user.username) : 'unknown';
  next();
});

function voiceParticipants(channelId) {
  const room = voiceRooms[channelId];
  if (!room) return [];
  return Array.from(room.entries()).map(([socketId, info]) => ({ socketId, ...info }));
}

function leaveAllVoiceRooms(socket) {
  Object.keys(voiceRooms).forEach((channelId) => {
    const room = voiceRooms[channelId];
    if (room && room.has(socket.id)) {
      room.delete(socket.id);
      socket.to(channelId + ':voice').emit('voice_user_left', { socketId: socket.id });
      socket.leave(channelId + ':voice');
      if (room.size === 0) delete voiceRooms[channelId];
    }
  });
}

// In-memory online presence: userId -> number of connected sockets
// (a person can have the app open in more than one window/device).
const onlineCounts = new Map();

io.on('connection', (socket) => {
  console.log(`[connect] ${socket.username} (${socket.id})`);

  const wasOffline = !onlineCounts.has(socket.userId);
  onlineCounts.set(socket.userId, (onlineCounts.get(socket.userId) || 0) + 1);
  if (wasOffline) io.emit('presence', { userId: socket.userId, online: true });
  socket.emit('presence_snapshot', { onlineUserIds: Array.from(onlineCounts.keys()) });

  socket.on('join_channel', (channelId) => {
    socket.join(channelId);
  });

  socket.on('leave_channel', (channelId) => {
    socket.leave(channelId);
  });

  socket.on('send_message', ({ channelId, content }) => {
    if (!content || !content.trim()) return;
    if (channelId.startsWith('dm:')) {
      const dm = db.dms.find(d => d.id === channelId);
      if (!dm || !dm.participantIds.includes(socket.userId)) return; // not a participant, ignore
    }
    const message = {
      id: uuid(),
      channelId,
      userId: socket.userId,
      username: socket.username,
      content: content.trim(),
      timestamp: Date.now(),
    };
    db.messages.push(message);
    saveDB(db);
    io.to(channelId).emit('new_message', message);
  });

  socket.on('typing', ({ channelId }) => {
    socket.to(channelId).emit('typing', { username: socket.username });
  });

  // ---------- Voice call signaling ----------
  // The server only relays WebRTC handshake data (offers/answers/ICE candidates).
  // Actual audio flows directly between the two clients, never through the server.

  socket.on('voice_join', ({ channelId }) => {
    if (!voiceRooms[channelId]) voiceRooms[channelId] = new Map();
    const existing = voiceParticipants(channelId);
    voiceRooms[channelId].set(socket.id, { userId: socket.userId, username: socket.username });
    socket.join(channelId + ':voice');
    // Tell the newcomer who is already in the room, so it can initiate connections to them
    socket.emit('voice_room_state', { participants: existing });
    // Tell everyone else that a newcomer joined
    socket.to(channelId + ':voice').emit('voice_user_joined', {
      socketId: socket.id, userId: socket.userId, username: socket.username,
    });
  });

  socket.on('voice_leave', ({ channelId }) => {
    const room = voiceRooms[channelId];
    if (room && room.has(socket.id)) {
      room.delete(socket.id);
      socket.to(channelId + ':voice').emit('voice_user_left', { socketId: socket.id });
      socket.leave(channelId + ':voice');
      if (room.size === 0) delete voiceRooms[channelId];
    }
  });

  // Generic relay: { to: socketId, description } or { to: socketId, candidate }
  socket.on('voice_signal', ({ to, data }) => {
    io.to(to).emit('voice_signal', { from: socket.id, username: socket.username, data });
  });

  socket.on('disconnect', () => {
    console.log(`[disconnect] ${socket.username}`);
    leaveAllVoiceRooms(socket);
    const count = (onlineCounts.get(socket.userId) || 1) - 1;
    if (count <= 0) {
      onlineCounts.delete(socket.userId);
      io.emit('presence', { userId: socket.userId, online: false });
    } else {
      onlineCounts.set(socket.userId, count);
    }
  });
});

server.listen(PORT, () => {
  console.log(`Chat server running on http://localhost:${PORT}`);
});
