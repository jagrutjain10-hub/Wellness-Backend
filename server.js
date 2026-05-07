const express   = require('express');
const cors      = require('cors');
const bcrypt    = require('bcryptjs');
const jwt       = require('jsonwebtoken');
const crypto    = require('crypto');
const { createClient } = require('@libsql/client');

const app = express();
const PORT         = process.env.PORT         || 3001;
const JWT_SECRET   = process.env.JWT_SECRET   || 'change-this-in-production';
const DEV_PASSWORD = process.env.DEV_PASSWORD || 'dev2025';
const FRONTEND_URL = process.env.FRONTEND_URL || '*';
const TURSO_URL    = process.env.TURSO_URL;
const TURSO_TOKEN  = process.env.TURSO_TOKEN;

if (!TURSO_URL || !TURSO_TOKEN) {
  console.error('❌ TURSO_URL and TURSO_TOKEN env vars are required');
  process.exit(1);
}

// ── Turso client ──────────────────────────────────────────────────────────
const db = createClient({
  url: TURSO_URL,
  authToken: TURSO_TOKEN,
});

// ── DB helpers ────────────────────────────────────────────────────────────
async function dbGet(sql, params = []) {
  try {
    const result = await db.execute({ sql, args: params });
    return result.rows.length ? result.rows[0] : undefined;
  } catch (e) {
    console.error('dbGet error:', e.message);
    return undefined;
  }
}

async function dbAll(sql, params = []) {
  try {
    const result = await db.execute({ sql, args: params });
    return result.rows;
  } catch (e) {
    console.error('dbAll error:', e.message);
    return [];
  }
}

async function dbRun(sql, params = []) {
  try {
    await db.execute({ sql, args: params });
  } catch (e) {
    console.error('dbRun error:', e.message);
    throw e;
  }
}

// ── DB Init ───────────────────────────────────────────────────────────────
async function initDb() {
  await db.executeMultiple(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      joined TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS health_logs (
      user_id TEXT NOT NULL,
      log_date TEXT NOT NULL,
      water INTEGER NOT NULL DEFAULT 0,
      meals TEXT NOT NULL DEFAULT '[]',
      exercise TEXT NOT NULL DEFAULT '[]',
      PRIMARY KEY(user_id, log_date)
    );

    CREATE TABLE IF NOT EXISTS bmi_records (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      bmi REAL,
      weight REAL,
      height_cm REAL,
      category TEXT,
      recorded_date TEXT
    );
  `);
  console.log('✅ Database tables ready (Turso)');
}

// ── Middleware ────────────────────────────────────────────────────────────
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET,PUT,POST,DELETE,OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});
app.use(cors());
app.use(express.json({ limit: '100kb' }));

// Rate limiter
const hits = new Map();
function rateLimit(ms, max) {
  return (req, res, next) => {
    const k = (req.ip || 'x') + req.path;
    const now = Date.now();
    const e = hits.get(k) || { n: 0, reset: now + ms };
    if (now > e.reset) { e.n = 0; e.reset = now + ms; }
    e.n++;
    hits.set(k, e);
    if (e.n > max) return res.status(429).json({ message: 'Too many requests' });
    next();
  };
}

// Auth middleware
async function requireAuth(req, res, next) {
  const h = req.headers.authorization;
  if (!h?.startsWith('Bearer ')) return res.status(401).json({ message: 'Unauthorized' });
  try {
    const token   = h.slice(7);
    const payload = jwt.verify(token, JWT_SECRET);
    const hash    = crypto.createHash('sha256').update(token).digest('hex');
    const s       = await dbGet('SELECT 1 as ok FROM sessions WHERE token_hash=? AND expires_at>?', [hash, Date.now()]);
    if (!s) return res.status(401).json({ message: 'Session expired' });
    req.user = payload;
    req.rawToken = token;
    next();
  } catch {
    return res.status(401).json({ message: 'Invalid token' });
  }
}

function requireDev(req, res, next) {
  if (req.user?.role !== 'dev') return res.status(403).json({ message: 'Forbidden' });
  next();
}

// ── Helpers ───────────────────────────────────────────────────────────────
function makeId()    { return crypto.randomBytes(12).toString('hex'); }
function today()     { return new Date().toISOString().split('T')[0]; }
function sanitize(u) { return { id: u.id, name: u.name, role: u.role, joined: u.joined }; }

async function issueToken(user) {
  const token = jwt.sign(
    { sub: user.id, role: user.role, name: user.name },
    JWT_SECRET,
    { expiresIn: '7d' }
  );
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  await dbRun(
    'INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)',
    [hash, user.id, Date.now() + 7 * 24 * 60 * 60 * 1000]
  );
  return token;
}

// ── SSE for dev dashboard ─────────────────────────────────────────────────
const devClients = new Set();
function broadcast(e) {
  const m = `data: ${JSON.stringify(e)}\n\n`;
  for (const r of devClients) {
    try { r.write(m); } catch { devClients.delete(r); }
  }
}

// ── Auth routes ───────────────────────────────────────────────────────────
app.post('/api/auth/register', rateLimit(900000, 20), async (req, res) => {
  const { name, password } = req.body || {};
  if (!name?.trim() || !password || password.length < 6)
    return res.status(400).json({ message: 'Name and password (6+ chars) required' });

  const existing = await dbGet('SELECT id FROM users WHERE name=?', [name.trim()]);
  if (existing) return res.status(409).json({ message: 'Name already taken' });

  const hash = bcrypt.hashSync(password, 10);
  const user = { id: makeId(), name: name.trim(), role: 'user', joined: today() };
  try {
    await dbRun(
      'INSERT INTO users(id,name,password_hash,role,joined) VALUES(?,?,?,?,?)',
      [user.id, user.name, hash, user.role, user.joined]
    );
  } catch(e) {
    if (e.code === 'SQLITE_CONSTRAINT') {
      return res.status(409).json({ message: 'Name already taken' });
    }
    return res.status(500).json({ message: 'Server error' });
  }
  broadcast({ type: 'USER_JOINED', userId: user.id });
  const token = await issueToken(user);
  res.json({ token, user: sanitize(user) });
});

app.post('/api/auth/login', rateLimit(900000, 30), async (req, res) => {
  const { name, password } = req.body || {};
  const user = await dbGet("SELECT * FROM users WHERE name=? AND role='user'", [name?.trim()]);
  if (!user || !bcrypt.compareSync(password, user.password_hash))
    return res.status(401).json({ message: 'Invalid name or password' });

  const token = await issueToken(user);
  res.json({ token, user: sanitize(user) });
});

app.post('/api/auth/dev/login', rateLimit(900000, 10), async (req, res) => {
  const { password } = req.body || {};
  if (password !== DEV_PASSWORD)
    return res.status(401).json({ message: 'Invalid developer password' });

  let dev = await dbGet("SELECT * FROM users WHERE role='dev' LIMIT 1");
  if (!dev) {
    const id = 'dev-' + makeId();
    await dbRun(
      'INSERT INTO users(id,name,password_hash,role,joined) VALUES(?,?,?,?,?)',
      [id, 'Admin', bcrypt.hashSync(password, 10), 'dev', today()]
    );
    dev = await dbGet('SELECT * FROM users WHERE id=?', [id]);
  }
  const token = await issueToken(dev);
  res.json({ token, user: sanitize(dev) });
});

app.delete('/api/auth/logout', requireAuth, async (req, res) => {
  const hash = crypto.createHash('sha256').update(req.rawToken).digest('hex');
  await dbRun('DELETE FROM sessions WHERE token_hash=?', [hash]);
  res.status(204).end();
});

// ── User routes ───────────────────────────────────────────────────────────
app.get('/api/me', requireAuth, async (req, res) => {
  const u = await dbGet('SELECT id,name,role,joined FROM users WHERE id=?', [req.user.sub]);
  u ? res.json(sanitize(u)) : res.status(404).end();
});

app.get('/api/me/log/:date', requireAuth, async (req, res) => {
  const row = await dbGet(
    'SELECT water,meals,exercise FROM health_logs WHERE user_id=? AND log_date=?',
    [req.user.sub, req.params.date]
  );
  if (!row) return res.json({ water: 0, meals: [], exercise: [] });
  res.json({
    water: row.water,
    meals: JSON.parse(row.meals),
    exercise: JSON.parse(row.exercise),
  });
});

app.put('/api/me/log/:date', requireAuth, async (req, res) => {
  const { water = 0, meals = [], exercise = [] } = req.body || {};
  await dbRun(
    `INSERT INTO health_logs(user_id,log_date,water,meals,exercise) VALUES(?,?,?,?,?)
     ON CONFLICT(user_id,log_date) DO UPDATE SET
       water=excluded.water,
       meals=excluded.meals,
       exercise=excluded.exercise`,
    [req.user.sub, req.params.date, water, JSON.stringify(meals), JSON.stringify(exercise)]
  );
  broadcast({ type: 'LOG_UPDATED', userId: req.user.sub });
  res.json({ water, meals, exercise });
});

app.get('/api/me/bmi', requireAuth, async (req, res) => {
  const rows = await dbAll(
    'SELECT bmi,weight,height_cm,category,recorded_date FROM bmi_records WHERE user_id=? ORDER BY recorded_date DESC LIMIT 1',
    [req.user.sub]
  );
  res.json(rows[0] || null);
});

app.put('/api/me/bmi', requireAuth, async (req, res) => {
  const { bmi, weight, height_cm, category } = req.body || {};
  await dbRun(
    'INSERT INTO bmi_records(id,user_id,bmi,weight,height_cm,category,recorded_date) VALUES(?,?,?,?,?,?,?)',
    [makeId(), req.user.sub, bmi, weight, height_cm, category, today()]
  );
  broadcast({ type: 'BMI_UPDATED', userId: req.user.sub });
  res.json({ bmi, weight, height_cm, category, recorded_date: today() });
});

app.get('/api/me/streak', requireAuth, async (req, res) => {
  let streak = 0;
  for (let i = 0; i <= 365; i++) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    const ds = d.toISOString().split('T')[0];
    const r = await dbGet(
      "SELECT 1 as ok FROM health_logs WHERE user_id=? AND log_date=? AND (water>0 OR meals!='[]' OR exercise!='[]')",
      [req.user.sub, ds]
    );
    if (r) streak++;
    else if (i > 0) break;
  }
  res.json({ streak });
});

// ── Dev routes ────────────────────────────────────────────────────────────
app.get('/api/dev/report', requireAuth, requireDev, async (req, res) => {
  const users = await dbAll("SELECT id,name,joined FROM users WHERE role='user' ORDER BY joined");
  const td = today();

  const report = await Promise.all(users.map(async (u) => {
    const lr = await dbGet(
      'SELECT water,meals,exercise FROM health_logs WHERE user_id=? AND log_date=?',
      [u.id, td]
    );
    const log = lr
      ? { water: lr.water, meals: JSON.parse(lr.meals), exercise: JSON.parse(lr.exercise) }
      : { water: 0, meals: [], exercise: [] };

    const br = await dbAll(
      'SELECT bmi,category FROM bmi_records WHERE user_id=? ORDER BY recorded_date DESC LIMIT 1',
      [u.id]
    );

    let streak = 0;
    for (let i = 0; i <= 60; i++) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      const ds = d.toISOString().split('T')[0];
      const r = await dbGet(
        "SELECT 1 as ok FROM health_logs WHERE user_id=? AND log_date=? AND (water>0 OR meals!='[]' OR exercise!='[]')",
        [u.id, ds]
      );
      if (r) streak++;
      else if (i > 0) break;
    }

    return { user: u, log, bmi: br[0] || null, streak };
  }));

  res.json(report);
});

app.get('/api/dev/events', requireAuth, requireDev, (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no');
  res.flushHeaders();
  res.write(': connected\n\n');
  devClients.add(res);
  const hb = setInterval(() => { try { res.write(': hb\n\n'); } catch { clearInterval(hb); } }, 25000);
  req.on('close', () => { devClients.delete(res); clearInterval(hb); });
});


app.delete('/api/dev/users/:id', requireAuth, requireDev, async (req, res) => {
  const uid = req.params.id;
  try {
    await dbRun('DELETE FROM health_logs WHERE user_id=?', [uid]);
    await dbRun('DELETE FROM bmi_records WHERE user_id=?', [uid]);
    await dbRun('DELETE FROM sessions WHERE user_id=?', [uid]);
    await dbRun("DELETE FROM users WHERE id=? AND role='user'", [uid]);
    broadcast({ type: 'USER_DELETED', userId: uid });
    res.status(204).end();
  } catch(e) {
    res.status(500).json({ message: 'Failed to delete user' });
  }
});


// ── Analytics routes ──────────────────────────────────────────────────────

// Get logs for last N days
app.get('/api/me/logs/range', requireAuth, async (req, res) => {
  const days = Math.min(parseInt(req.query.days) || 30, 365);
  const dates = [];
  for (let i = 0; i < days; i++) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    dates.push(d.toISOString().split('T')[0]);
  }
  const rows = await dbAll(
    `SELECT log_date, water, meals, exercise FROM health_logs 
     WHERE user_id=? AND log_date >= ? ORDER BY log_date ASC`,
    [req.user.sub, dates[dates.length - 1]]
  );
  const logs = rows.map(r => ({
    date: r.log_date,
    water: r.water,
    meals: JSON.parse(r.meals),
    exercise: JSON.parse(r.exercise),
  }));
  res.json(logs);
});

// Get all BMI records
app.get('/api/me/bmi/history', requireAuth, async (req, res) => {
  const rows = await dbAll(
    'SELECT bmi, weight, height_cm, category, recorded_date FROM bmi_records WHERE user_id=? ORDER BY recorded_date ASC',
    [req.user.sub]
  );
  res.json(rows);
});

// Get personal bests
app.get('/api/me/bests', requireAuth, async (req, res) => {
  const logs = await dbAll(
    'SELECT log_date, water, meals, exercise FROM health_logs WHERE user_id=? ORDER BY log_date ASC',
    [req.user.sub]
  );

  let bestWater = 0, bestWaterDate = null;
  let bestExerciseMins = 0, bestExerciseDate = null;
  let bestCaloriesBurned = 0, bestCaloriesDate = null;
  let bestMeals = 0, bestMealsDate = null;
  let longestStreak = 0, currentStreak = 0;
  let prevDate = null;

  for (const row of logs) {
    const meals = JSON.parse(row.meals);
    const exercise = JSON.parse(row.exercise);
    const water = row.water;
    const exMins = exercise.reduce((s, e) => s + (e.duration || 0), 0);
    const exCal = exercise.reduce((s, e) => s + (e.calories || 0), 0);
    const hasActivity = water > 0 || meals.length > 0 || exercise.length > 0;

    if (water > bestWater) { bestWater = water; bestWaterDate = row.log_date; }
    if (exMins > bestExerciseMins) { bestExerciseMins = exMins; bestExerciseDate = row.log_date; }
    if (exCal > bestCaloriesBurned) { bestCaloriesBurned = exCal; bestCaloriesDate = row.log_date; }
    if (meals.length > bestMeals) { bestMeals = meals.length; bestMealsDate = row.log_date; }

    if (hasActivity) {
      if (prevDate) {
        const diff = (new Date(row.log_date) - new Date(prevDate)) / 86400000;
        if (diff === 1) { currentStreak++; }
        else { currentStreak = 1; }
      } else { currentStreak = 1; }
      if (currentStreak > longestStreak) longestStreak = currentStreak;
      prevDate = row.log_date;
    } else { currentStreak = 0; prevDate = null; }
  }

  res.json({
    bestWater: { value: bestWater, date: bestWaterDate },
    bestExerciseMins: { value: bestExerciseMins, date: bestExerciseDate },
    bestCaloriesBurned: { value: bestCaloriesBurned, date: bestCaloriesDate },
    bestMeals: { value: bestMeals, date: bestMealsDate },
    longestStreak,
    totalDaysLogged: logs.length,
  });
});

app.get('/api/health', async (_, res) => {
  const r = await dbGet("SELECT COUNT(*) as c FROM users WHERE role='user'");
  res.json({ ok: true, users: r?.c || 0 });
});

// ── Cleanup expired sessions every hour ───────────────────────────────────
setInterval(async () => {
  try { await dbRun('DELETE FROM sessions WHERE expires_at<?', [Date.now()]); }
  catch (e) { console.error('Cleanup error:', e.message); }
}, 3600000);

// ── Start ─────────────────────────────────────────────────────────────────
initDb().then(() => {
  app.listen(PORT, () => console.log(`✅ Wellness API on port ${PORT} (Turso DB)`));
}).catch(e => {
  console.error('DB init failed:', e);
  process.exit(1);
});
