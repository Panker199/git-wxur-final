/*
  PAK UNITED FC — RENDER API
  Repo  : https://github.com/Panker199/git
  Live  : https://git-wxur.onrender.com
  DB    : Render PostgreSQL  dpg-d6tuv2fafjfc73fpna50-a
  ─────────────────────────────────────────────────────
  Routes
    GET  /health
    POST /api/auth/signup
    POST /api/auth/login
    POST /api/auth/logout          (Bearer)
    GET  /api/auth/me              (Bearer)
    POST /api/auth/forgot-password
    POST /api/auth/reset-password

    GET  /api/users                (admin)

    GET  /api/players              ?category=senior|junior
    GET  /api/players/:id
    GET  /api/players/:id/skills
    GET  /api/players/:id/stats
    POST /api/players              (admin)
    PUT  /api/players/:id          (admin)
    PUT  /api/players/:id/skills   (admin)
    PUT  /api/players/:id/stats    (admin)
    DELETE /api/players/:id        (admin)

    GET  /api/matches              ?status=upcoming|completed&limit=10
    GET  /api/matches/next
    GET  /api/matches/:id
    POST /api/matches              (admin)
    PUT  /api/matches/:id/result   (admin)
    DELETE /api/matches/:id        (admin)

    GET  /api/posts                ?limit=10&offset=0
    GET  /api/posts/:idOrSlug
    GET  /api/posts/:id/comments
    POST /api/posts/:id/comments   (Bearer)
    POST /api/posts                (admin)
    PUT  /api/posts/:id            (admin)
    DELETE /api/posts/:id          (admin)
*/

/* ═══════════════════════════════════════════════════════
   LOAD .env FILE  (works on Node 18+ without dotenv pkg)
═══════════════════════════════════════════════════════ */
import { readFileSync, existsSync } from 'fs';
import { resolve }                  from 'path';

const envPath = resolve(process.cwd(), '.env');
if (existsSync(envPath)) {
  for (const line of readFileSync(envPath, 'utf8').split('\n')) {
    const t = line.trim();
    if (!t || t.startsWith('#')) continue;
    const eq = t.indexOf('=');
    if (eq === -1) continue;
    const key = t.slice(0, eq).trim();
    const val = t.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (key && !(key in process.env)) process.env[key] = val;
  }
  console.log('✅ .env loaded');
} else {
  console.warn('⚠️  No .env file found — using process environment variables');
}

import express    from 'express';
import pkg        from 'pg';
import cors       from 'cors';
import bcrypt     from 'bcryptjs';
import jwt        from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';
import nodemailer from 'nodemailer';

const { Pool } = pkg;
const app  = express();
const PORT = process.env.PORT || 3001;

/* ═══════════════════════════════════════════════════════
   DB POOL  — uses DATABASE_URL when available (Render)
═══════════════════════════════════════════════════════ */
const pool = new Pool(
  process.env.DATABASE_URL
    ? {
        connectionString: process.env.DATABASE_URL,
        ssl: { rejectUnauthorized: false },
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
      }
    : {
        host:     process.env.DB_HOST     || 'localhost',
        port:     process.env.DB_PORT     || 5432,
        database: process.env.DB_NAME     || 'pufc_db',
        user:     process.env.DB_USER     || 'postgres',
        password: process.env.DB_PASSWORD || 'password',
        ssl: false,
        max: 10,
        idleTimeoutMillis: 30000,
        connectionTimeoutMillis: 5000,
      }
);

pool.on('error', (err) => console.error('DB pool error:', err.message));

/* ═══════════════════════════════════════════════════════
   MIDDLEWARE
═══════════════════════════════════════════════════════ */
app.set('trust proxy', 1);

const ALLOWED = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim());
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED.includes('*') || ALLOWED.includes(origin)) return cb(null, true);
    cb(new Error('CORS: origin not allowed'));
  },
  credentials: true,
  methods: ['GET','POST','PUT','DELETE','OPTIONS'],
  allowedHeaders: ['Content-Type','Authorization'],
}));

app.use(express.json({ limit: '1mb' }));

/* ═══════════════════════════════════════════════════════
   DB INIT — CREATE TABLES IF NOT EXISTS
═══════════════════════════════════════════════════════ */
async function initDB() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username VARCHAR(50) UNIQUE,
      email VARCHAR(100) UNIQUE NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
      first_name VARCHAR(50), last_name VARCHAR(50),
      phone_number VARCHAR(20), playing_position VARCHAR(50),
      role VARCHAR(20) DEFAULT 'fan',
      is_verified BOOLEAN DEFAULT FALSE,
      last_login TIMESTAMPTZ,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id SERIAL PRIMARY KEY,
      user_id INT REFERENCES users(id) ON DELETE CASCADE,
      session_token VARCHAR(512) UNIQUE NOT NULL,
      ip_address VARCHAR(50), user_agent TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    );
    CREATE TABLE IF NOT EXISTS password_resets (
      id SERIAL PRIMARY KEY,
      user_id INT REFERENCES users(id) ON DELETE CASCADE,
      reset_token VARCHAR(255) UNIQUE NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL,
      used BOOLEAN DEFAULT FALSE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS audit_log (
      id SERIAL PRIMARY KEY,
      action_by INT REFERENCES users(id) ON DELETE SET NULL,
      action_type VARCHAR(100) NOT NULL,
      action_description TEXT,
      ip_address VARCHAR(50),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS players (
      id SERIAL PRIMARY KEY,
      full_name VARCHAR(100) NOT NULL, nickname VARCHAR(50),
      date_of_birth DATE, position VARCHAR(50),
      jersey_number VARCHAR(5), category VARCHAR(30) DEFAULT 'senior',
      apps INT DEFAULT 0, goals INT DEFAULT 0, assists INT DEFAULT 0,
      bio TEXT, profile_image_url TEXT,
      nationality VARCHAR(50) DEFAULT 'Pakistani',
      height_cm INT, weight_kg INT,
      created_by INT REFERENCES users(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS player_skills (
      id SERIAL PRIMARY KEY,
      player_id INT REFERENCES players(id) ON DELETE CASCADE,
      skill_name VARCHAR(100) NOT NULL, skill_level INT DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(player_id, skill_name)
    );
    CREATE TABLE IF NOT EXISTS player_stats (
      id SERIAL PRIMARY KEY,
      player_id INT REFERENCES players(id) ON DELETE CASCADE,
      season_year INT NOT NULL,
      matches_played INT DEFAULT 0, goals_scored INT DEFAULT 0,
      assists INT DEFAULT 0, yellow_cards INT DEFAULT 0,
      red_cards INT DEFAULT 0, minutes_played INT DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      UNIQUE(player_id, season_year)
    );
    CREATE TABLE IF NOT EXISTS teams (
      id SERIAL PRIMARY KEY, name VARCHAR(100) NOT NULL,
      coach_id INT REFERENCES users(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS match_fixtures (
      id SERIAL PRIMARY KEY,
      home_team_id INT REFERENCES teams(id) ON DELETE CASCADE,
      away_team_id INT REFERENCES teams(id) ON DELETE CASCADE,
      match_date TIMESTAMPTZ NOT NULL, location VARCHAR(255),
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS match_results (
      id SERIAL PRIMARY KEY,
      fixture_id INT REFERENCES match_fixtures(id) ON DELETE CASCADE UNIQUE,
      home_team_score INT DEFAULT 0, away_team_score INT DEFAULT 0,
      completed BOOLEAN DEFAULT FALSE,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS posts (
      id SERIAL PRIMARY KEY,
      user_id INT REFERENCES users(id) ON DELETE CASCADE,
      title VARCHAR(255) NOT NULL, slug VARCHAR(255) UNIQUE NOT NULL,
      content TEXT NOT NULL, is_published BOOLEAN DEFAULT FALSE,
      views INT DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS comments (
      id SERIAL PRIMARY KEY,
      post_id INT REFERENCES posts(id) ON DELETE CASCADE,
      user_id INT REFERENCES users(id) ON DELETE SET NULL,
      comment TEXT NOT NULL,
      parent_comment_id INT REFERENCES comments(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_users_email       ON users(email);
    CREATE INDEX IF NOT EXISTS idx_sessions_token    ON sessions(session_token);
    CREATE INDEX IF NOT EXISTS idx_pw_reset_token    ON password_resets(reset_token);
    CREATE INDEX IF NOT EXISTS idx_players_category  ON players(category);
    CREATE INDEX IF NOT EXISTS idx_player_skills_pid ON player_skills(player_id);
    CREATE INDEX IF NOT EXISTS idx_player_stats_pid  ON player_stats(player_id);
    CREATE INDEX IF NOT EXISTS idx_fixtures_date     ON match_fixtures(match_date);
    CREATE INDEX IF NOT EXISTS idx_posts_slug        ON posts(slug);
    CREATE INDEX IF NOT EXISTS idx_posts_pub         ON posts(is_published, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_comments_post     ON comments(post_id);
  `);
  console.log('✅ DB schema ready');
}

/* ═══════════════════════════════════════════════════════
   HELPERS
═══════════════════════════════════════════════════════ */
const JWT_SECRET  = process.env.JWT_SECRET || 'pufc_change_me';
const JWT_EXPIRES = '7d';
const SESSION_TTL = 7 * 24 * 60 * 60 * 1000;

const isValidEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

function userPublic(u) {
  return { id: u.id, email: u.email, firstName: u.first_name,
           lastName: u.last_name, role: u.role,
           position: u.playing_position || null, isVerified: u.is_verified };
}

async function createSession(userId, token, req) {
  await pool.query(
    `INSERT INTO sessions (user_id, session_token, ip_address, user_agent, expires_at)
     VALUES ($1,$2,$3,$4,$5)`,
    [userId, token,
     req.ip || null, req.headers['user-agent'] || null,
     new Date(Date.now() + SESSION_TTL)]
  );
}

async function audit(userId, type, desc, req) {
  try {
    await pool.query(
      `INSERT INTO audit_log (action_by, action_type, action_description, ip_address)
       VALUES ($1,$2,$3,$4)`,
      [userId || null, type, desc, req?.ip || null]
    );
  } catch (_) {}
}

/* ── JWT auth middleware ── */
async function requireAuth(req, res, next) {
  try {
    const header = req.headers['authorization'] || '';
    const token  = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'Authentication required.' });
    let payload;
    try { payload = jwt.verify(token, JWT_SECRET); }
    catch (e) { return res.status(401).json({ error: 'Token expired or invalid.' }); }
    const sess = await pool.query(
      `SELECT id FROM sessions WHERE session_token=$1 AND expires_at>NOW() AND user_id=$2`,
      [token, payload.id]
    );
    if (!sess.rowCount) return res.status(401).json({ error: 'Session expired. Please log in again.' });
    req.user  = payload;
    req.token = token;
    next();
  } catch (err) { return res.status(500).json({ error: 'Auth error.' }); }
}

function requireAdmin(req, res, next) {
  if (req.user?.role === 'admin') return next();
  return res.status(403).json({ error: 'Admin access required.' });
}

async function dbPing() {
  const r = await pool.query('SELECT 1');
  return r.rowCount > 0;
}

/* ═══════════════════════════════════════════════════════
   HEALTH
═══════════════════════════════════════════════════════ */
app.get('/health', async (_req, res) => {
  const db = await dbPing().catch(() => false);
  res.status(db ? 200 : 503).json({
    status: db ? 'ok' : 'db_error',
    service: 'Pak United FC API',
    time: new Date().toISOString(),
  });
});

/* ═══════════════════════════════════════════════════════
   AUTH ROUTES
═══════════════════════════════════════════════════════ */

/* POST /api/auth/signup */
app.post('/api/auth/signup', async (req, res) => {
  try {
    const fn   = (req.body.firstName || '').trim();
    const ln   = (req.body.lastName  || '').trim();
    const em   = (req.body.email     || '').trim().toLowerCase();
    const pw   = (req.body.password  || '').trim();
    const ph   = (req.body.phone     || null);
    const pos  = (req.body.playingPosition || null);
    const role = ['player','coach','fan','media'].includes(req.body.role) ? req.body.role : 'fan';
    if (!fn || !ln)        return res.status(400).json({ error: 'First and last name required.' });
    if (!isValidEmail(em)) return res.status(400).json({ error: 'Valid email required.' });
    if (pw.length < 8)     return res.status(400).json({ error: 'Password must be 8+ characters.' });
    const dup = await pool.query('SELECT id FROM users WHERE email=$1', [em]);
    if (dup.rowCount) return res.status(409).json({ error: 'Email already registered.' });
    const hash = await bcrypt.hash(pw, 12);
    const r = await pool.query(
      `INSERT INTO users (first_name,last_name,email,password_hash,phone_number,playing_position,role)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
      [fn, ln, em, hash, ph, pos, role]
    );
    const user  = r.rows[0];
    const token = jwt.sign({ id:user.id, email:user.email, role:user.role,
                             firstName:user.first_name, lastName:user.last_name },
                           JWT_SECRET, { expiresIn: JWT_EXPIRES });
    await createSession(user.id, token, req);
    await audit(user.id, 'SIGNUP', `New ${role}: ${em}`, req);
    return res.status(201).json({ token, user: userPublic(user) });
  } catch (err) {
    console.error('signup:', err.message);
    return res.status(500).json({ error: 'Signup failed.' });
  }
});

/* POST /api/auth/login */
app.post('/api/auth/login', async (req, res) => {
  try {
    const em = (req.body.email    || '').trim().toLowerCase();
    const pw = (req.body.password || '').trim();
    if (!isValidEmail(em) || !pw) return res.status(400).json({ error: 'Email and password required.' });
    const r = await pool.query('SELECT * FROM users WHERE email=$1', [em]);
    if (!r.rowCount) return res.status(401).json({ error: 'Invalid email or password.' });
    const user  = r.rows[0];
    const valid = await bcrypt.compare(pw, user.password_hash);
    if (!valid) { await audit(user.id,'LOGIN_FAILED',`Failed: ${em}`,req); return res.status(401).json({ error: 'Invalid email or password.' }); }
    const token = jwt.sign({ id:user.id, email:user.email, role:user.role,
                             firstName:user.first_name, lastName:user.last_name },
                           JWT_SECRET, { expiresIn: JWT_EXPIRES });
    await createSession(user.id, token, req);
    await pool.query('UPDATE users SET last_login=NOW() WHERE id=$1', [user.id]);
    await audit(user.id, 'LOGIN', `Login: ${em}`, req);
    return res.status(200).json({ token, user: userPublic(user) });
  } catch (err) {
    console.error('login:', err.message);
    return res.status(500).json({ error: 'Login failed.' });
  }
});

/* POST /api/auth/logout */
app.post('/api/auth/logout', requireAuth, async (req, res) => {
  try {
    await pool.query('DELETE FROM sessions WHERE session_token=$1', [req.token]);
    await audit(req.user.id, 'LOGOUT', `Logout: ${req.user.email}`, req);
    return res.status(200).json({ message: 'Logged out.' });
  } catch (err) { return res.status(500).json({ error: 'Logout failed.' }); }
});

/* GET /api/auth/me */
app.get('/api/auth/me', requireAuth, async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
    if (!r.rowCount) return res.status(404).json({ error: 'User not found.' });
    return res.status(200).json({ user: userPublic(r.rows[0]) });
  } catch (err) {
    console.error('me:', err.message);
    return res.status(500).json({ error: 'Could not fetch user.' });
  }
});

/* POST /api/auth/forgot-password */
app.post('/api/auth/forgot-password', async (req, res) => {
  try {
    const em = (req.body.email || '').trim().toLowerCase();
    if (!isValidEmail(em)) return res.status(400).json({ error: 'Valid email required.' });
    const r = await pool.query('SELECT id FROM users WHERE email=$1', [em]);
    // Always 200 to prevent email enumeration
    if (!r.rowCount) return res.status(200).json({ message: 'If registered, a reset link was sent.' });
    const uid   = r.rows[0].id;
    const token = uuidv4();
    const exp   = new Date(Date.now() + 60 * 60 * 1000);
    await pool.query('UPDATE password_resets SET used=true WHERE user_id=$1 AND used=false', [uid]);
    await pool.query('INSERT INTO password_resets (user_id,reset_token,expires_at) VALUES ($1,$2,$3)', [uid,token,exp]);
    const smtpUser = process.env.SMTP_USER;
    const smtpPass = process.env.SMTP_PASS;
    const appUrl   = process.env.APP_URL || 'https://pakunitedfc.blogspot.com';
    if (smtpUser && smtpPass) {
      try {
        const t = nodemailer.createTransport({ service:'gmail', auth:{user:smtpUser,pass:smtpPass} });
        await t.sendMail({
          from: `"Pak United FC" <${smtpUser}>`,
          to: em, subject: 'Reset your password',
          html: `<p>Click <a href="${appUrl}/p/reset-password?token=${token}">here</a> to reset your password. Expires in 1 hour.</p>`
        });
      } catch (mailErr) { console.error('Email error:', mailErr.message); }
    } else {
      console.log(`[DEV] Reset token for ${em}: ${token}`);
    }
    await audit(uid, 'FORGOT_PW', `Reset requested: ${em}`, req);
    return res.status(200).json({ message: 'If registered, a reset link was sent.' });
  } catch (err) { return res.status(500).json({ error: 'Request failed.' }); }
});

/* POST /api/auth/reset-password */
app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { token, password } = req.body;
    if (!token || !password || password.length < 8)
      return res.status(400).json({ error: 'Token and password (8+ chars) required.' });
    const r = await pool.query(
      `SELECT pr.*, u.email FROM password_resets pr
       JOIN users u ON u.id = pr.user_id
       WHERE pr.reset_token=$1 AND pr.used=false AND pr.expires_at>NOW()`, [token]
    );
    if (!r.rowCount) return res.status(400).json({ error: 'Invalid or expired link.' });
    const reset = r.rows[0];
    const hash  = await bcrypt.hash(password, 12);
    await pool.query('UPDATE users SET password_hash=$1, updated_at=NOW() WHERE id=$2', [hash, reset.user_id]);
    await pool.query('UPDATE password_resets SET used=true WHERE id=$1', [reset.id]);
    await pool.query('DELETE FROM sessions WHERE user_id=$1', [reset.user_id]);
    await audit(reset.user_id, 'RESET_PW', `Password reset: ${reset.email}`, req);
    return res.status(200).json({ message: 'Password reset. Please log in.' });
  } catch (err) { return res.status(500).json({ error: 'Reset failed.' }); }
});

/* ═══════════════════════════════════════════════════════
   USERS  (admin only)
═══════════════════════════════════════════════════════ */
app.get('/api/users', requireAuth, requireAdmin, async (_req, res) => {
  try {
    const r = await pool.query(`SELECT id,email,first_name,last_name,role,created_at FROM users ORDER BY id`);
    return res.status(200).json({ users: r.rows });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch users.' }); }
});

/* ═══════════════════════════════════════════════════════
   PLAYERS ROUTES
═══════════════════════════════════════════════════════ */

/* GET /api/players */
app.get('/api/players', async (req, res) => {
  try {
    const { category } = req.query;
    let q = `SELECT p.*,
               COALESCE(json_agg(
                 json_build_object('skill_name',ps.skill_name,'skill_level',ps.skill_level)
                 ORDER BY ps.skill_name
               ) FILTER (WHERE ps.id IS NOT NULL),'[]') AS skills
             FROM players p
             LEFT JOIN player_skills ps ON ps.player_id=p.id`;
    const params = [];
    if (category) { q += ' WHERE p.category=$1'; params.push(category); }
    q += ' GROUP BY p.id ORDER BY p.id ASC';
    return res.status(200).json({ players: (await pool.query(q, params)).rows });
  } catch (err) {
    console.error('players GET:', err.message);
    return res.status(500).json({ error: 'Could not fetch players.' });
  }
});

/* GET /api/players/:id */
app.get('/api/players/:id', async (req, res) => {
  try {
    const id = req.params.id;
    const [p,sk,st] = await Promise.all([
      pool.query('SELECT * FROM players WHERE id=$1',[id]),
      pool.query('SELECT skill_name,skill_level FROM player_skills WHERE player_id=$1 ORDER BY skill_name',[id]),
      pool.query('SELECT * FROM player_stats WHERE player_id=$1 ORDER BY season_year DESC LIMIT 1',[id]),
    ]);
    if (!p.rowCount) return res.status(404).json({ error: 'Player not found.' });
    return res.status(200).json({ player:p.rows[0], skills:sk.rows, stats:st.rows[0]||null });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch player.' }); }
});

/* GET /api/players/:id/skills */
app.get('/api/players/:id/skills', async (req, res) => {
  try {
    const r = await pool.query('SELECT skill_name,skill_level FROM player_skills WHERE player_id=$1 ORDER BY skill_name',[req.params.id]);
    return res.status(200).json({ skills: r.rows });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch skills.' }); }
});

/* GET /api/players/:id/stats */
app.get('/api/players/:id/stats', async (req, res) => {
  try {
    const r = await pool.query('SELECT * FROM player_stats WHERE player_id=$1 ORDER BY season_year DESC',[req.params.id]);
    return res.status(200).json({ stats: r.rows });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch stats.' }); }
});

/* POST /api/players (admin) */
app.post('/api/players', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { fullName,nickname,position,jerseyNumber,category,nationality,heightCm,weightKg,bio } = req.body;
    if (!fullName) return res.status(400).json({ error: 'fullName required.' });
    const r = await pool.query(
      `INSERT INTO players (full_name,nickname,position,jersey_number,category,nationality,height_cm,weight_kg,bio,created_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
      [fullName,nickname||null,position||null,jerseyNumber||null,category||'senior',
       nationality||'Pakistani',heightCm||null,weightKg||null,bio||null,req.user.id]
    );
    return res.status(201).json({ player: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not create player.' }); }
});

/* PUT /api/players/:id (admin) */
app.put('/api/players/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { fullName,nickname,position,jerseyNumber,category,nationality,heightCm,weightKg,bio } = req.body;
    const r = await pool.query(
      `UPDATE players SET
         full_name=COALESCE($1,full_name), nickname=COALESCE($2,nickname),
         position=COALESCE($3,position), jersey_number=COALESCE($4,jersey_number),
         category=COALESCE($5,category), nationality=COALESCE($6,nationality),
         height_cm=COALESCE($7,height_cm), weight_kg=COALESCE($8,weight_kg),
         bio=COALESCE($9,bio), updated_at=NOW()
       WHERE id=$10 RETURNING *`,
      [fullName||null,nickname||null,position||null,jerseyNumber||null,category||null,
       nationality||null,heightCm??null,weightKg??null,bio||null,req.params.id]
    );
    if (!r.rowCount) return res.status(404).json({ error: 'Player not found.' });
    return res.status(200).json({ player: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not update player.' }); }
});

/* PUT /api/players/:id/skills (admin) */
app.put('/api/players/:id/skills', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { skills } = req.body;
    if (!Array.isArray(skills)) return res.status(400).json({ error: 'skills must be array.' });
    const saved = [];
    for (const s of skills) {
      const r = await pool.query(
        `INSERT INTO player_skills (player_id,skill_name,skill_level) VALUES ($1,$2,$3)
         ON CONFLICT (player_id,skill_name) DO UPDATE SET skill_level=$3, updated_at=NOW() RETURNING *`,
        [req.params.id, s.skillName, s.skillLevel ?? 0]
      );
      saved.push(r.rows[0]);
    }
    return res.status(200).json({ skills: saved });
  } catch (err) { return res.status(500).json({ error: 'Could not save skills.' }); }
});

/* PUT /api/players/:id/stats (admin) */
app.put('/api/players/:id/stats', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { seasonYear, matchesPlayed=0, goalsScored=0, assists=0, yellowCards=0, redCards=0, minutesPlayed=0 } = req.body;
    if (!seasonYear) return res.status(400).json({ error: 'seasonYear required.' });
    const r = await pool.query(
      `INSERT INTO player_stats (player_id,season_year,matches_played,goals_scored,assists,yellow_cards,red_cards,minutes_played)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (player_id,season_year) DO UPDATE SET
         matches_played=$3, goals_scored=$4, assists=$5,
         yellow_cards=$6, red_cards=$7, minutes_played=$8, updated_at=NOW()
       RETURNING *`,
      [req.params.id,seasonYear,matchesPlayed,goalsScored,assists,yellowCards,redCards,minutesPlayed]
    );
    return res.status(200).json({ stats: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not save stats.' }); }
});

/* DELETE /api/players/:id (admin) */
app.delete('/api/players/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM players WHERE id=$1',[req.params.id]);
    return res.status(200).json({ message: 'Player deleted.' });
  } catch (err) { return res.status(500).json({ error: 'Could not delete player.' }); }
});

/* ═══════════════════════════════════════════════════════
   MATCHES ROUTES
═══════════════════════════════════════════════════════ */

/* GET /api/matches */
app.get('/api/matches', async (req, res) => {
  try {
    const { status, limit=10 } = req.query;
    let q = `SELECT f.id, f.match_date, f.location,
               ht.name AS home_team, ht.id AS home_team_id,
               at.name AS away_team, at.id AS away_team_id,
               r.home_team_score, r.away_team_score, r.completed
             FROM match_fixtures f
             LEFT JOIN teams ht ON ht.id=f.home_team_id
             LEFT JOIN teams at ON at.id=f.away_team_id
             LEFT JOIN match_results r ON r.fixture_id=f.id`;
    const params = [];
    if (status === 'upcoming') q += ' WHERE f.match_date>NOW() AND (r.completed IS NULL OR r.completed=false)';
    else if (status === 'completed') q += ' WHERE r.completed=true';
    q += ` ORDER BY f.match_date ${status==='upcoming'?'ASC':'DESC'} LIMIT $${params.length+1}`;
    params.push(parseInt(limit));
    return res.status(200).json({ matches: (await pool.query(q,params)).rows });
  } catch (err) {
    console.error('matches GET:', err.message);
    return res.status(500).json({ error: 'Could not fetch matches.' });
  }
});

/* GET /api/matches/next — must be before /api/matches/:id */
app.get('/api/matches/next', async (_req, res) => {
  try {
    const r = await pool.query(
      `SELECT f.id, f.match_date, f.location,
              ht.name AS home_team, at.name AS away_team
       FROM match_fixtures f
       LEFT JOIN teams ht ON ht.id=f.home_team_id
       LEFT JOIN teams at ON at.id=f.away_team_id
       LEFT JOIN match_results mr ON mr.fixture_id=f.id
       WHERE f.match_date>NOW() AND (mr.completed IS NULL OR mr.completed=false)
       ORDER BY f.match_date ASC LIMIT 1`
    );
    return res.status(200).json({ match: r.rows[0] || null });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch next match.' }); }
});

/* GET /api/matches/:id */
app.get('/api/matches/:id', async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT f.*, r.home_team_score, r.away_team_score, r.completed,
              ht.name AS home_team, at.name AS away_team
       FROM match_fixtures f
       LEFT JOIN teams ht ON ht.id=f.home_team_id
       LEFT JOIN teams at ON at.id=f.away_team_id
       LEFT JOIN match_results r ON r.fixture_id=f.id
       WHERE f.id=$1`, [req.params.id]
    );
    if (!r.rowCount) return res.status(404).json({ error: 'Match not found.' });
    return res.status(200).json({ match: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch match.' }); }
});

/* POST /api/matches (admin) */
app.post('/api/matches', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { homeTeamId, awayTeamId, matchDate, location } = req.body;
    if (!homeTeamId || !awayTeamId || !matchDate)
      return res.status(400).json({ error: 'homeTeamId, awayTeamId, matchDate required.' });
    const r = await pool.query(
      'INSERT INTO match_fixtures (home_team_id,away_team_id,match_date,location) VALUES ($1,$2,$3,$4) RETURNING *',
      [homeTeamId, awayTeamId, matchDate, location||null]
    );
    return res.status(201).json({ fixture: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not create fixture.' }); }
});

/* PUT /api/matches/:id/result (admin) */
app.put('/api/matches/:id/result', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { homeScore=0, awayScore=0, completed=true } = req.body;
    const r = await pool.query(
      `INSERT INTO match_results (fixture_id,home_team_score,away_team_score,completed)
       VALUES ($1,$2,$3,$4)
       ON CONFLICT (fixture_id) DO UPDATE SET
         home_team_score=$2, away_team_score=$3, completed=$4, updated_at=NOW()
       RETURNING *`,
      [req.params.id, homeScore, awayScore, completed]
    );
    return res.status(200).json({ result: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not save result.' }); }
});

/* DELETE /api/matches/:id (admin) */
app.delete('/api/matches/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM match_fixtures WHERE id=$1',[req.params.id]);
    return res.status(200).json({ message: 'Fixture deleted.' });
  } catch (err) { return res.status(500).json({ error: 'Could not delete fixture.' }); }
});

/* ═══════════════════════════════════════════════════════
   POSTS + COMMENTS ROUTES
═══════════════════════════════════════════════════════ */

/* GET /api/posts */
app.get('/api/posts', async (req, res) => {
  try {
    const { limit=10, offset=0 } = req.query;
    const [postsRes, countRes] = await Promise.all([
      pool.query(
        `SELECT p.id, p.title, p.slug, p.views, p.created_at, p.updated_at,
                u.first_name || ' ' || u.last_name AS author
         FROM posts p LEFT JOIN users u ON u.id=p.user_id
         WHERE p.is_published=true
         ORDER BY p.created_at DESC LIMIT $1 OFFSET $2`,
        [parseInt(limit), parseInt(offset)]
      ),
      pool.query('SELECT COUNT(*) FROM posts WHERE is_published=true'),
    ]);
    return res.status(200).json({ posts: postsRes.rows, total: parseInt(countRes.rows[0].count) });
  } catch (err) {
    console.error('posts GET:', err.message);
    return res.status(500).json({ error: 'Could not fetch posts.' });
  }
});

/* GET /api/posts/:idOrSlug */
app.get('/api/posts/:idOrSlug', async (req, res) => {
  try {
    const key  = req.params.idOrSlug;
    const isId = /^\d+$/.test(key);
    const r = await pool.query(
      `SELECT p.*, u.first_name || ' ' || u.last_name AS author
       FROM posts p LEFT JOIN users u ON u.id=p.user_id
       WHERE ${isId ? 'p.id=$1' : 'p.slug=$1'} AND p.is_published=true`,
      [isId ? parseInt(key) : key]
    );
    if (!r.rowCount) return res.status(404).json({ error: 'Post not found.' });
    pool.query('UPDATE posts SET views=views+1 WHERE id=$1',[r.rows[0].id]).catch(()=>{});
    return res.status(200).json({ post: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch post.' }); }
});

/* GET /api/posts/:id/comments */
app.get('/api/posts/:id/comments', async (req, res) => {
  try {
    const r = await pool.query(
      `SELECT c.id, c.comment, c.created_at, c.parent_comment_id,
              u.first_name || ' ' || u.last_name AS author
       FROM comments c LEFT JOIN users u ON u.id=c.user_id
       WHERE c.post_id=$1 ORDER BY c.created_at ASC`,
      [req.params.id]
    );
    return res.status(200).json({ comments: r.rows });
  } catch (err) { return res.status(500).json({ error: 'Could not fetch comments.' }); }
});

/* POST /api/posts/:id/comments (auth) */
app.post('/api/posts/:id/comments', requireAuth, async (req, res) => {
  try {
    const { comment, parentCommentId } = req.body;
    if (!comment?.trim()) return res.status(400).json({ error: 'Comment text required.' });
    const pc = await pool.query('SELECT id FROM posts WHERE id=$1 AND is_published=true',[req.params.id]);
    if (!pc.rowCount) return res.status(404).json({ error: 'Post not found.' });
    const r = await pool.query(
      'INSERT INTO comments (post_id,user_id,comment,parent_comment_id) VALUES ($1,$2,$3,$4) RETURNING *',
      [req.params.id, req.user.id, comment.trim(), parentCommentId||null]
    );
    return res.status(201).json({ comment: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not post comment.' }); }
});

/* POST /api/posts (admin) */
app.post('/api/posts', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { title, slug, content, isPublished=false } = req.body;
    if (!title || !content) return res.status(400).json({ error: 'title and content required.' });
    const finalSlug = slug || title.toLowerCase().replace(/[^a-z0-9]+/g,'-').replace(/^-|-$/g,'');
    const r = await pool.query(
      'INSERT INTO posts (user_id,title,slug,content,is_published) VALUES ($1,$2,$3,$4,$5) RETURNING *',
      [req.user.id, title, finalSlug, content, isPublished]
    );
    return res.status(201).json({ post: r.rows[0] });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'Slug already exists.' });
    return res.status(500).json({ error: 'Could not create post.' });
  }
});

/* PUT /api/posts/:id (admin) */
app.put('/api/posts/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    const { title, slug, content, isPublished } = req.body;
    const r = await pool.query(
      `UPDATE posts SET title=COALESCE($1,title), slug=COALESCE($2,slug),
         content=COALESCE($3,content), is_published=COALESCE($4,is_published), updated_at=NOW()
       WHERE id=$5 RETURNING *`,
      [title||null, slug||null, content||null, isPublished??null, req.params.id]
    );
    if (!r.rowCount) return res.status(404).json({ error: 'Post not found.' });
    return res.status(200).json({ post: r.rows[0] });
  } catch (err) { return res.status(500).json({ error: 'Could not update post.' }); }
});

/* DELETE /api/posts/:id (admin) */
app.delete('/api/posts/:id', requireAuth, requireAdmin, async (req, res) => {
  try {
    await pool.query('DELETE FROM posts WHERE id=$1',[req.params.id]);
    return res.status(200).json({ message: 'Post deleted.' });
  } catch (err) { return res.status(500).json({ error: 'Could not delete post.' }); }
});

/* ═══════════════════════════════════════════════════════
   404 + ERROR HANDLER
═══════════════════════════════════════════════════════ */
app.use((req, res) => res.status(404).json({ error: `${req.method} ${req.path} not found.` }));
app.use((err, _req, res, _next) => {
  console.error('Unhandled:', err.message);
  res.status(500).json({ error: 'Internal server error.' });
});

/* ═══════════════════════════════════════════════════════
   BOOT
═══════════════════════════════════════════════════════ */
async function start() {
  try {
    await initDB();
    // Clean up expired sessions on boot and every 6 hours
    const cleanSessions = () =>
      pool.query('DELETE FROM sessions WHERE expires_at < NOW()').catch(() => {});
    await cleanSessions();
    setInterval(cleanSessions, 6 * 60 * 60 * 1000);
  } catch (err) {
    console.error('DB init failed:', err.message);
    console.log('Starting without DB initialization. Some routes may not work.');
  }
  try {
    app.listen(PORT, () => {
      console.log(`🚀 PUFC API running on port ${PORT}`);
      console.log(`   Health: http://localhost:${PORT}/health`);
    });
  } catch (err) {
    console.error('Failed to start server:', err.message);
    process.exit(1);
  }
}

start();
