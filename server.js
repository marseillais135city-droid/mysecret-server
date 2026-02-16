const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const nacl = require('tweetnacl');
const path = require('path');
const { createHash } = require('crypto');

// ─── SQLite Setup ───────────────────────────────────────────────
const Database = require('better-sqlite3');
const dbPath = path.join(__dirname, 'ghost.db');
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        public_key TEXT NOT NULL,
        signing_key TEXT NOT NULL,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        recipient_id TEXT NOT NULL,
        content TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        acknowledged INTEGER DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS friend_requests (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        to_id TEXT NOT NULL,
        from_id TEXT NOT NULL,
        from_name TEXT,
        from_key TEXT,
        from_avatar TEXT,
        timestamp TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS deleted_users (
        id TEXT PRIMARY KEY,
        deleted_at TEXT DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient_id, acknowledged);
    CREATE INDEX IF NOT EXISTS idx_friend_requests_to ON friend_requests(to_id);
`);

// Prepared statements
const stmts = {
    getUser: db.prepare('SELECT * FROM users WHERE id = ?'),
    insertUser: db.prepare('INSERT OR IGNORE INTO users (id, public_key, signing_key) VALUES (?, ?, ?)'),
    insertMessage: db.prepare('INSERT INTO messages (recipient_id, content, timestamp) VALUES (?, ?, ?)'),
    getMessages: db.prepare('SELECT id, content, timestamp FROM messages WHERE recipient_id = ? AND acknowledged = 0'),
    ackMessages: db.prepare('UPDATE messages SET acknowledged = 1 WHERE id IN (SELECT value FROM json_each(?)) AND recipient_id = ?'),
    cleanOldMessages: db.prepare("DELETE FROM messages WHERE acknowledged = 1 OR (acknowledged = 0 AND timestamp < datetime('now', '-7 days'))"),
    insertFriendRequest: db.prepare('INSERT INTO friend_requests (to_id, from_id, from_name, from_key, from_avatar, timestamp) VALUES (?, ?, ?, ?, ?, ?)'),
    getFriendRequests: db.prepare('SELECT * FROM friend_requests WHERE to_id = ?'),
    checkExistingRequest: db.prepare('SELECT id FROM friend_requests WHERE to_id = ? AND from_id = ?'),
    removeFriendRequest: db.prepare('DELETE FROM friend_requests WHERE to_id = ? AND from_id = ?'),
    deleteFriendRequests: db.prepare('DELETE FROM friend_requests WHERE to_id = ? OR from_id = ?'),
    insertDeletedUser: db.prepare('INSERT OR IGNORE INTO deleted_users (id) VALUES (?)'),
    isDeleted: db.prepare('SELECT id FROM deleted_users WHERE id = ?'),
    deleteUser: db.prepare('DELETE FROM users WHERE id = ?'),
    deleteUserMessages: db.prepare('DELETE FROM messages WHERE recipient_id = ?'),
};

// ─── Helpers ────────────────────────────────────────────────────
function fromHex(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < hex.length; i += 2) {
        bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
    }
    return bytes;
}

function stringToUint8Array(str) {
    return new Uint8Array(Buffer.from(str, 'utf-8'));
}

function verifyIdMatchesKey(id, publicKeyHex) {
    const hash = createHash('sha256').update(publicKeyHex).digest('hex');
    return hash.substring(0, 12).toUpperCase() === id;
}

// ─── Rate Limiting ──────────────────────────────────────────────
const rateLimit = require('express-rate-limit');

const globalLimiter = rateLimit({ windowMs: 60 * 1000, max: 100, message: { error: 'Too many requests' }, keyGenerator: (req) => req.headers['x-ghost-id'] || req.ip });
const sendLimiter = rateLimit({ windowMs: 60 * 1000, max: 30, message: { error: 'Too many messages' }, keyGenerator: (req) => req.headers['x-ghost-id'] || req.ip });
const requestLimiter = rateLimit({ windowMs: 60 * 1000, max: 30, message: { error: 'Too many friend requests' }, keyGenerator: (req) => req.headers['x-ghost-id'] || req.ip });
const registerLimiter = rateLimit({ windowMs: 60 * 1000, max: 5, message: { error: 'Too many registrations' } });
const checkLimiter = rateLimit({ windowMs: 60 * 1000, max: 30, message: { error: 'Too many checks' }, keyGenerator: (req) => req.headers['x-ghost-id'] || req.ip });
const ackLimiter = rateLimit({ windowMs: 60 * 1000, max: 30, message: { error: 'Too many ack requests' }, keyGenerator: (req) => req.headers['x-ghost-id'] || req.ip });

// ─── Express Setup ──────────────────────────────────────────────
const app = express();
// CORS: restrict to known origins in production, permissive in dev
const ALLOWED_ORIGINS = process.env.ALLOWED_ORIGINS ? process.env.ALLOWED_ORIGINS.split(',') : [];
app.use(cors({
    origin: ALLOWED_ORIGINS.length > 0 ? ALLOWED_ORIGINS : false,
    methods: ['GET', 'POST']
}));
app.use(bodyParser.json({ limit: '5mb' }));
app.use(bodyParser.urlencoded({ limit: '5mb', extended: true }));
app.use(globalLimiter);

// ─── Auth Middleware ────────────────────────────────────────────
function verifyAuth(req, res, next) {
    const id = req.headers['x-ghost-id'];
    const timestamp = req.headers['x-ghost-timestamp'];
    const signatureB64 = req.headers['x-ghost-signature'];

    if (!id || !timestamp || !signatureB64) {
        return res.status(401).json({ error: 'Missing authentication headers' });
    }

    // Check timestamp freshness (30 second window)
    const now = Date.now();
    const ts = parseInt(timestamp);
    if (isNaN(ts) || Math.abs(now - ts) > 30000) {
        return res.status(401).json({ error: 'Expired or invalid timestamp' });
    }

    // Look up the user's signing key
    const user = stmts.getUser.get(id);
    if (!user) {
        return res.status(401).json({ error: 'Unknown user. Register first.' });
    }

    // Verify signature
    const method = req.method.toUpperCase();
    const reqPath = req.path;
    const message = `${id}:${timestamp}:${method}:${reqPath}`;
    const messageBytes = stringToUint8Array(message);

    try {
        const sigStr = Buffer.from(signatureB64, 'base64').toString('binary');
        const signature = new Uint8Array(sigStr.length);
        for (let i = 0; i < sigStr.length; i++) signature[i] = sigStr.charCodeAt(i);

        const signingKey = fromHex(user.signing_key);

        if (!nacl.sign.detached.verify(messageBytes, signature, signingKey)) {
            return res.status(401).json({ error: 'Invalid signature' });
        }
    } catch (e) {
        return res.status(401).json({ error: 'Signature verification failed' });
    }

    req.authId = id;
    next();
}

// ─── Registration (Self-verified) ──────────────────────────────
app.post('/register', registerLimiter, (req, res) => {
    const { id, publicKey, signingKey } = req.body;

    if (!id || !publicKey || !signingKey) {
        return res.status(400).json({ error: 'Missing fields' });
    }

    if (typeof id !== 'string' || id.length !== 12 || !/^[A-F0-9]+$/i.test(id)) {
        return res.status(400).json({ error: 'Invalid ID format' });
    }
    if (typeof publicKey !== 'string' || publicKey.length !== 64 || !/^[a-f0-9]+$/i.test(publicKey)) {
        return res.status(400).json({ error: 'Invalid public key format' });
    }
    if (typeof signingKey !== 'string' || signingKey.length !== 64 || !/^[a-f0-9]+$/i.test(signingKey)) {
        return res.status(400).json({ error: 'Invalid signing key format' });
    }

    if (!verifyIdMatchesKey(id, publicKey)) {
        return res.status(400).json({ error: 'ID does not match public key' });
    }

    const existing = stmts.getUser.get(id);
    if (existing) {
        return res.json({ status: 'ALREADY_REGISTERED' });
    }

    // MANDATORY: Verify the registration signature to prove key ownership
    const timestamp = req.headers['x-ghost-timestamp'];
    const signatureB64 = req.headers['x-ghost-signature'];
    if (!timestamp || !signatureB64) {
        return res.status(401).json({ error: 'Registration signature required' });
    }

    const ts = parseInt(timestamp);
    if (isNaN(ts) || Math.abs(Date.now() - ts) > 30000) {
        return res.status(401).json({ error: 'Expired or invalid timestamp' });
    }

    try {
        const message = `${id}:${timestamp}:POST:/register`;
        const messageBytes = stringToUint8Array(message);
        const sigStr = Buffer.from(signatureB64, 'base64').toString('binary');
        const signature = new Uint8Array(sigStr.length);
        for (let i = 0; i < sigStr.length; i++) signature[i] = sigStr.charCodeAt(i);
        const sigKeyBytes = fromHex(signingKey);

        if (!nacl.sign.detached.verify(messageBytes, signature, sigKeyBytes)) {
            return res.status(401).json({ error: 'Registration signature invalid' });
        }
    } catch (e) {
        return res.status(401).json({ error: 'Registration signature verification failed' });
    }

    stmts.insertUser.run(id, publicKey, signingKey);
    console.log(`[REGISTER] New user registered`);
    res.json({ status: 'OK' });
});

// ─── Send Message (Authenticated) ──────────────────────────────
app.post('/send', verifyAuth, sendLimiter, (req, res) => {
    const { to, encryptedContent } = req.body;
    if (!to || !encryptedContent) return res.status(400).json({ error: 'Missing fields' });

    if (typeof to !== 'string' || to.length !== 12 || !/^[A-F0-9]+$/i.test(to)) {
        return res.status(400).json({ error: 'Invalid recipient ID format' });
    }

    // Verify recipient exists
    const recipient = stmts.getUser.get(to);
    if (!recipient) {
        return res.status(404).json({ error: 'Recipient not found' });
    }

    if (typeof encryptedContent !== 'string' || encryptedContent.length > 5 * 1024 * 1024) {
        return res.status(400).json({ error: 'Content too large' });
    }

    stmts.insertMessage.run(to, encryptedContent, new Date().toISOString());
    res.json({ status: 'OK' });
});

// ─── Check Messages (Authenticated, owner only) ────────────────
app.get('/check/:id', verifyAuth, checkLimiter, (req, res) => {
    const targetId = req.params.id;

    if (req.authId !== targetId) {
        return res.status(403).json({ error: 'Cannot access another user\'s mailbox' });
    }

    const messages = stmts.getMessages.all(targetId);
    // No metadata logging for privacy
    res.json(messages);
});

// ─── Acknowledge Messages (Authenticated) ──────────────────────
app.post('/ack', verifyAuth, ackLimiter, (req, res) => {
    const { messageIds } = req.body;
    if (!messageIds || !Array.isArray(messageIds)) {
        return res.status(400).json({ error: 'Missing messageIds' });
    }

    // Bound the array size to prevent DoS
    if (messageIds.length > 500) {
        return res.status(400).json({ error: 'Too many message IDs (max 500)' });
    }

    // Validate all IDs are integers
    if (!messageIds.every(id => Number.isInteger(id) && id > 0)) {
        return res.status(400).json({ error: 'Invalid message ID format' });
    }

    const idsJson = JSON.stringify(messageIds);
    stmts.ackMessages.run(idsJson, req.authId);
    res.json({ status: 'OK' });
});

// ─── Presence System ────────────────────────────────────────────
let onlineUsers = {};
const MAX_ONLINE_USERS = 10000;

app.post('/ping', verifyAuth, (req, res) => {
    // Prevent unbounded memory growth
    if (Object.keys(onlineUsers).length >= MAX_ONLINE_USERS && !onlineUsers[req.authId]) {
        return res.status(503).json({ error: 'Presence system at capacity' });
    }
    onlineUsers[req.authId] = Date.now();
    res.json({ status: 'PONG' });
});

app.get('/status/:id', verifyAuth, (req, res) => {
    const targetId = req.params.id;
    const lastSeen = onlineUsers[targetId];
    const isOnline = lastSeen && (Date.now() - lastSeen < 15000);
    const isDeleted = !!stmts.isDeleted.get(targetId);
    res.json({ isOnline, lastSeen: lastSeen || null, isDeleted });
});

app.post('/status/batch', verifyAuth, (req, res) => {
    const { ids } = req.body;
    if (!ids || !Array.isArray(ids)) return res.status(400).json({ error: 'Invalid IDs' });
    // Limit to 20 IDs (only actual contacts, not enumeration)
    if (ids.length > 20) return res.status(400).json({ error: 'Too many IDs (max 20)' });

    // Validate all IDs have correct format
    if (!ids.every(id => typeof id === 'string' && id.length === 12 && /^[A-F0-9]+$/i.test(id))) {
        return res.status(400).json({ error: 'Invalid ID format' });
    }

    const results = {};
    const now = Date.now();

    ids.forEach(id => {
        const lastSeen = onlineUsers[id];
        // Only return online status, not deleted status (prevents user enumeration)
        results[id] = {
            isOnline: !!(lastSeen && (now - lastSeen < 15000)),
            lastSeen: lastSeen || null
        };
    });

    res.json(results);
});

// ─── Friend Requests (Authenticated) ───────────────────────────
app.post('/friend-request', verifyAuth, requestLimiter, (req, res) => {
    const { to, from } = req.body;
    if (!to || !from) return res.status(400).json({ error: 'Missing data' });

    if (from.id !== req.authId) {
        return res.status(403).json({ error: 'Cannot send request as another user' });
    }

    const existing = stmts.checkExistingRequest.get(to, from.id);
    if (existing) {
        return res.json({ status: 'ALREADY_SENT' });
    }

    // Limit avatar size stored in DB (max 500KB base64)
    const avatar = from.avatar && from.avatar.length <= 500000 ? from.avatar : '';
    stmts.insertFriendRequest.run(to, from.id, from.name || '', from.key || '', avatar, new Date().toISOString());
    res.json({ status: 'OK' });
});

app.get('/friend-requests/:id', verifyAuth, (req, res) => {
    const userId = req.params.id;

    if (req.authId !== userId) {
        return res.status(403).json({ error: 'Cannot access another user\'s requests' });
    }

    const rows = stmts.getFriendRequests.all(userId);
    const requests = rows.map(r => ({
        from: {
            id: r.from_id,
            name: r.from_name,
            key: r.from_key,
            avatar: r.from_avatar
        },
        timestamp: r.timestamp
    }));
    res.json(requests);
});

app.post('/friend-request/remove', verifyAuth, (req, res) => {
    const { userId, fromId } = req.body;

    if (req.authId !== userId) {
        return res.status(403).json({ error: 'Cannot modify another user\'s requests' });
    }

    stmts.removeFriendRequest.run(userId, fromId);
    res.json({ status: 'OK' });
});

// ─── Account Deletion (Authenticated, owner only) ──────────────
app.post('/delete-account', verifyAuth, (req, res) => {
    const { id } = req.body;

    if (!id || req.authId !== id) {
        return res.status(403).json({ error: 'Cannot delete another user\'s account' });
    }

    stmts.insertDeletedUser.run(id);
    stmts.deleteUser.run(id);
    stmts.deleteUserMessages.run(id);
    stmts.deleteFriendRequests.run(id, id);
    delete onlineUsers[id];

    res.json({ status: 'OK' });
});

// ─── Health Check ───────────────────────────────────────────────
app.get('/', (req, res) => res.send('GHOST ONLINE'));

// ─── Cleanup Jobs ───────────────────────────────────────────────
setInterval(() => {
    try {
        const result = stmts.cleanOldMessages.run();
        if (result.changes > 0) {
            console.log(`[CLEANUP] Removed ${result.changes} old messages`);
        }
    } catch (e) {
        console.error('[CLEANUP] Error:', e);
    }
}, 60 * 60 * 1000);

setInterval(() => {
    const now = Date.now();
    for (const id in onlineUsers) {
        if (now - onlineUsers[id] > 60000) {
            delete onlineUsers[id];
        }
    }
}, 60 * 1000);

// ─── Start Server ───────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`[GHOST] Server running on port ${PORT}`);
    console.log('[GHOST] Database:', dbPath);
});

process.on('SIGINT', () => {
    console.log('\n[GHOST] Shutting down...');
    db.close();
    process.exit(0);
});
