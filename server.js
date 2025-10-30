require('dotenv').config();
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const { open } = require('sqlite');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { v4: uuidv4 } = require('uuid');

const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;

// storage for uploads (serve statically later)
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if(!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

// multer for image/file uploads
const upload = multer({
  dest: UPLOAD_DIR,
  limits: { fileSize: 50 * 1024 * 1024 } // 50MB
});

// init mailer
const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: (process.env.SMTP_SECURE === 'true'),
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS
  }
});

// simple send mail wrapper
async function sendVerificationMail(toEmail, code){
  const from = process.env.FROM_EMAIL || `611GROUP <no-reply@localhost>`;
  const subject = '611GROUP — Email verification code';
  const text = `Your verification code: ${code}\n\nIf you didn't request this, ignore.`;
  const html = `<p>Your verification code:</p><h2>${code}</h2><p>If you didn't request this, ignore.</p>`;
  return transporter.sendMail({ from, to: toEmail, subject, text, html });
}

// open sqlite DB
let db;
(async () => {
  db = await open({
    filename: path.join(__dirname, 'data.sqlite'),
    driver: sqlite3.Database
  });

  // create tables if not exists
  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE,
      email TEXT UNIQUE,
      password TEXT,
      verified INTEGER DEFAULT 0,
      role TEXT DEFAULT 'user',
      created_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS verifications (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      code TEXT,
      expires_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS items (
      id TEXT PRIMARY KEY,
      section TEXT,
      name TEXT,
      desc TEXT,
      link TEXT,
      image TEXT,
      owner_id TEXT,
      created_at INTEGER
    );
  `);

  // create admin user from env if not exists
  const adminUser = process.env.ADMIN_USER;
  const adminPass = process.env.ADMIN_PASS;
  if(adminUser && adminPass){
    const row = await db.get('SELECT * FROM users WHERE username = ?', adminUser);
    if(!row){
      const hashed = await bcrypt.hash(adminPass, 12);
      await db.run('INSERT INTO users (id, username, email, password, verified, role, created_at) VALUES (?,?,?,?,?,?,?)',
        uuidv4(), adminUser, `${adminUser}@local`, hashed, 1, 'admin', Date.now());
      console.log('Admin user created:', adminUser);
    }
  }

})();

const app = express();
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());
app.use('/uploads', express.static(UPLOAD_DIR));

// helper: create JWT
function createToken(user){
  return jwt.sign({ id: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
}
async function getUserFromToken(req){
  const auth = (req.headers.authorization || '').replace('Bearer ', '');
  if(!auth) return null;
  try {
    const payload = jwt.verify(auth, JWT_SECRET);
    const u = await db.get('SELECT id, username, email, role, verified FROM users WHERE id = ?', payload.id);
    return u;
  } catch(e){ return null; }
}

// --- API routes ---

// Signup: create user (unverified), send verification code
app.post('/api/signup', async (req,res) => {
  try{
    const { username, email, password } = req.body;
    if(!username || !email || !password) return res.status(400).json({ error: 'Missing fields' });

    // simple uniqueness checks
    const exists = await db.get('SELECT id FROM users WHERE username = ? OR email = ?', username, email);
    if(exists) return res.status(409).json({ error: 'Username or email already exists' });

    const hashed = await bcrypt.hash(password, 12);
    const userId = uuidv4();
    await db.run('INSERT INTO users (id, username, email, password, verified, role, created_at) VALUES (?,?,?,?,?,?,?)',
      userId, username, email, hashed, 0, 'user', Date.now());

    // create verification code
    const code = Math.floor(100000 + Math.random()*900000).toString(); // 6-digit
    const vid = uuidv4();
    const expires = Date.now() + (10 * 60 * 1000); // 10 minutes
    await db.run('INSERT INTO verifications (id, user_id, code, expires_at) VALUES (?,?,?,?)', vid, userId, code, expires);

    // send email (async)
    try{
      await sendVerificationMail(email, code);
    }catch(err){
      console.error('mail error', err);
      // if mail fails, still return success but inform user to contact admin
      return res.status(500).json({ error: 'Failed to send verification email. Check SMTP settings.'});
    }

    return res.json({ ok: true, message: 'Verification code sent to email' });
  }catch(err){
    console.error(err);
    return res.status(500).json({ error: 'Server error' });
  }
});

// Verify code endpoint
app.post('/api/verify', async (req,res) => {
  const { email, code } = req.body;
  if(!email || !code) return res.status(400).json({ error: 'Missing fields' });
  const user = await db.get('SELECT id, verified FROM users WHERE email = ?', email);
  if(!user) return res.status(404).json({ error: 'No such user' });
  if(user.verified) return res.json({ ok: true, message: 'Already verified' });

  const v = await db.get('SELECT * FROM verifications WHERE user_id = ? ORDER BY expires_at DESC', user.id);
  if(!v) return res.status(400).json({ error: 'No verification found' });
  if(Date.now() > v.expires_at) return res.status(400).json({ error: 'Verification expired' });
  if(v.code !== String(code)) return res.status(400).json({ error: 'Invalid code' });

  await db.run('UPDATE users SET verified = 1 WHERE id = ?', user.id);
  await db.run('DELETE FROM verifications WHERE user_id = ?', user.id);
  const u = await db.get('SELECT id, username, role FROM users WHERE id = ?', user.id);
  const token = createToken(u);
  return res.json({ ok: true, token, user: { id: u.id, username: u.username, role: u.role } });
});

// Login (email or username)
app.post('/api/login', async (req,res) => {
  const { userOrEmail, password } = req.body;
  if(!userOrEmail || !password) return res.status(400).json({ error: 'Missing fields' });

  const row = await db.get('SELECT id, username, email, password, verified, role FROM users WHERE username = ? OR email = ?', userOrEmail, userOrEmail);
  if(!row) return res.status(404).json({ error: 'User not found' });

  const match = await bcrypt.compare(password, row.password);
  if(!match) return res.status(401).json({ error: 'Invalid credentials' });
  if(!row.verified) return res.status(403).json({ error: 'Email not verified' });

  const token = createToken(row);
  return res.json({ ok: true, token, user: { id: row.id, username: row.username, role: row.role } });
});

// Protected route to create item (tool/file)
app.post('/api/items', upload.single('file'), async (req,res) => {
  const user = await getUserFromToken(req);
  if(!user) return res.status(401).json({ error: 'Unauthorized' });

  // parse input (if multipart/form-data, text fields in req.body)
  const { section, name, desc, link } = req.body;
  if(!section || !name) return res.status(400).json({ error: 'Missing section or name' });

  let image = null;
  if(req.file){
    // store file path URL
    image = `${BASE_URL}/uploads/${path.basename(req.file.path)}`;
  } else if(req.body.imageUrl){
    image = req.body.imageUrl;
  }

  const id = uuidv4();
  await db.run('INSERT INTO items (id, section, name, desc, link, image, owner_id, created_at) VALUES (?,?,?,?,?,?,?,?)',
    id, section, name, desc || '', link || '', image, user.id, Date.now());

  return res.json({ ok: true, id });
});

// Get items (public)
app.get('/api/items', async (req,res) => {
  const rows = await db.all('SELECT * FROM items ORDER BY created_at DESC');
  return res.json(rows);
});

// Delete item (owner or admin)
app.delete('/api/items/:id', async (req,res) => {
  const user = await getUserFromToken(req);
  if(!user) return res.status(401).json({ error: 'Unauthorized' });
  const id = req.params.id;
  const row = await db.get('SELECT * FROM items WHERE id = ?', id);
  if(!row) return res.status(404).json({ error: 'Not found' });
  // allow if owner or admin
  if(row.owner_id !== user.id && user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  await db.run('DELETE FROM items WHERE id = ?', id);
  return res.json({ ok: true });
});

// helper route to get current user
app.get('/api/me', async (req,res) => {
  const user = await getUserFromToken(req);
  if(!user) return res.status(401).json({ error: 'Unauthorized' });
  return res.json({ user });
});

app.listen(PORT, ()=> console.log(`Server running on port ${PORT}`));
