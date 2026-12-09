"use strict";
// Student Attendance Portal. Needs Node.js 22.13+. Uses Postgres when DATABASE_URL is set, else a local SQLite file.
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");

const PORT = Number(process.env.PORT) || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, "attendance.db");
const PUBLIC = path.join(__dirname, "public");
const DATABASE_URL = process.env.DATABASE_URL || "";

/* ---------- database layer: Postgres (DATABASE_URL set) or local SQLite file ---------- */
let DB;
if (DATABASE_URL) {
  const { Pool } = require("pg");
  const pool = new Pool({ connectionString: DATABASE_URL, max: 5, idleTimeoutMillis: 10000, connectionTimeoutMillis: 20000 });
  pool.on("error", (e) => console.error("Database idle connection error:", e.message));
  const conv = (sql) => { let i = 0; return sql.replace(/\?/g, () => "$" + ++i); };
  const retry = async (fn) => {
    try { return await fn(); }
    catch (e) { if (/ECONNRESET|ETIMEDOUT|terminat|Connection|57P0/i.test(String(e.code) + " " + e.message)) return fn(); throw e; }
  };
  const mk = (x) => ({
    all: (sql, p = []) => retry(async () => (await x.query(conv(sql), p)).rows),
    get: (sql, p = []) => retry(async () => (await x.query(conv(sql), p)).rows[0]),
    run: async (sql, p = []) => ({ changes: (await x.query(conv(sql), p)).rowCount }),
  });
  DB = {
    kind: "postgres", ...mk(pool),
    exec: (sql) => pool.query(sql),
    tx: async (fn) => {
      const c = await pool.connect();
      try { await c.query("BEGIN"); const r = await fn(mk(c)); await c.query("COMMIT"); return r; }
      catch (e) { try { await c.query("ROLLBACK"); } catch {} throw e; }
      finally { c.release(); }
    },
  };
} else {
  const { DatabaseSync } = require("node:sqlite");
  const sdb = new DatabaseSync(DB_FILE);
  sdb.exec("PRAGMA foreign_keys = ON;");
  const mk = () => ({
    all: async (sql, p = []) => sdb.prepare(sql).all(...p),
    get: async (sql, p = []) => sdb.prepare(sql).get(...p),
    run: async (sql, p = []) => ({ changes: sdb.prepare(sql).run(...p).changes }),
  });
  DB = {
    kind: "sqlite", ...mk(), raw: sdb,
    exec: async (sql) => sdb.exec(sql),
    tx: async (fn) => {
      sdb.exec("BEGIN");
      try { const r = await fn(mk()); sdb.exec("COMMIT"); return r; }
      catch (e) { sdb.exec("ROLLBACK"); throw e; }
    },
  };
}
const isDup = (e) => e && (e.code === "23505" || /UNIQUE/i.test(String(e.message)));

const SCHEMA_SQLITE = `
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','teacher','student')),
  pass TEXT NOT NULL, course TEXT, year INTEGER);
CREATE TABLE IF NOT EXISTS subjects(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS attendance(
  date TEXT NOT NULL,
  subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
  student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('P','A')),
  marked_by INTEGER,
  PRIMARY KEY(date, subject_id, student_id));
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL);`;
const SCHEMA_PG = `
CREATE TABLE IF NOT EXISTS users(
  id SERIAL PRIMARY KEY, username TEXT NOT NULL, name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','teacher','student')),
  pass TEXT NOT NULL, course TEXT, year INTEGER);
CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower ON users(LOWER(username));
CREATE TABLE IF NOT EXISTS subjects(id SERIAL PRIMARY KEY, name TEXT NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS subjects_name_lower ON subjects(LOWER(name));
CREATE TABLE IF NOT EXISTS attendance(
  date TEXT NOT NULL,
  subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
  student_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status TEXT NOT NULL CHECK(status IN ('P','A')),
  marked_by INTEGER,
  PRIMARY KEY(date, subject_id, student_id));
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires BIGINT NOT NULL);`;

function hash(pw) {
  const salt = crypto.randomBytes(16);
  return salt.toString("hex") + ":" + crypto.scryptSync(pw, salt, 32).toString("hex");
}
function verify(pw, stored) {
  const [s, h] = stored.split(":");
  const a = crypto.scryptSync(pw, Buffer.from(s, "hex"), 32);
  return crypto.timingSafeEqual(a, Buffer.from(h, "hex"));
}
const SQL = {
  user: "SELECT id,username,name,role,pass FROM users WHERE LOWER(username)=LOWER(?)",
  userById: "SELECT id,username,name,role FROM users WHERE id=?",
  session: "SELECT u.id,u.username,u.name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?",
};
const DAY = 864e5;
const fails = new Map(); // ip -> {n, until}

class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (m) => new HttpError(400, m);
const COURSES = ["BSc CS", "BCA"];

function parseCookies(req) {
  const o = {};
  (req.headers.cookie || "").split(";").forEach((p) => {
    const i = p.indexOf("=");
    if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return o;
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let d = "";
    req.on("data", (c) => { d += c; if (d.length > 200000) { reject(new HttpError(413, "Too large")); req.destroy(); } });
    req.on("end", () => { try { resolve(d ? JSON.parse(d) : {}); } catch { reject(bad("Invalid JSON")); } });
    req.on("error", reject);
  });
}
const isDate = (s) => typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(Date.parse(s));
const str = (v, max = 60) => (typeof v === "string" ? v.trim().slice(0, max) : "");
function need(user, ...roles) {
  if (!user) throw new HttpError(401, "Please log in");
  if (!roles.includes(user.role)) throw new HttpError(403, "Not allowed");
}
const initialPw = (u) => (u.length >= 6 ? u : u + "123");
const PRESENT = "CAST(COALESCE(SUM(CASE WHEN a.status='P' THEN 1 ELSE 0 END),0) AS INTEGER)";

/* ---------- API routes ---------- */
const routes = [];
const route = (m, re, fn) => routes.push([m, new RegExp("^" + re + "$"), fn]);

route("POST", "/api/login", async ({ body, ip, res, req }) => {
  const f = fails.get(ip);
  if (f && f.until > Date.now()) throw new HttpError(429, "Too many attempts. Try again in a few minutes.");
  const u = await DB.get(SQL.user, [str(body.username)]);
  if (!u || typeof body.password !== "string" || !verify(body.password, u.pass)) {
    const n = (f ? f.n : 0) + 1;
    fails.set(ip, { n, until: n >= 8 ? Date.now() + 5 * 60e3 : 0 });
    throw new HttpError(401, "Wrong username or password");
  }
  fails.delete(ip);
  const token = crypto.randomBytes(32).toString("hex");
  await DB.run("DELETE FROM sessions WHERE expires<?", [Date.now()]);
  await DB.run("INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)", [token, u.id, Date.now() + 7 * DAY]);
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${7 * 86400}${secure}`);
  return { id: u.id, username: u.username, name: u.name, role: u.role };
});
route("POST", "/api/logout", async ({ req, res }) => {
  const t = parseCookies(req).sid;
  if (t) await DB.run("DELETE FROM sessions WHERE token=?", [t]);
  res.setHeader("Set-Cookie", "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  return { ok: true };
});
route("GET", "/api/me", async ({ user }) => { need(user, "admin", "teacher", "student"); return user; });
route("POST", "/api/password", async ({ user, body }) => {
  need(user, "admin", "teacher", "student");
  const row = await DB.get(SQL.user, [user.username]);
  if (typeof body.old !== "string" || !verify(body.old, row.pass)) throw bad("Current password is wrong");
  if (typeof body.new !== "string" || body.new.length < 6) throw bad("New password must be at least 6 characters");
  await DB.run("UPDATE users SET pass=? WHERE id=?", [hash(body.new), user.id]);
  return { ok: true };
});

// Admin: users
route("GET", "/api/users", async ({ user }) => {
  need(user, "admin");
  return DB.all("SELECT id,username,name,role,course,year FROM users ORDER BY role,course,year,username");
});
route("POST", "/api/users", async ({ user, body }) => {
  need(user, "admin");
  const username = str(body.username, 30), name = str(body.name), role = body.role;
  if (!/^[A-Za-z0-9._-]{2,30}$/.test(username)) throw bad("Username: 2-30 letters, numbers, . _ -");
  if (!name) throw bad("Name is required");
  if (!["teacher", "student"].includes(role)) throw bad("Role must be teacher or student");
  const course = body.course, year = Number(body.year);
  if (role === "student") {
    if (!COURSES.includes(course)) throw bad("Choose course (BSc CS or BCA)");
    if (![1, 2, 3].includes(year)) throw bad("Choose year (1, 2 or 3)");
  }
  const pw = typeof body.password === "string" && body.password.length >= 6 ? body.password : initialPw(username);
  try {
    await DB.run("INSERT INTO users(username,name,role,pass,course,year) VALUES(?,?,?,?,?,?)",
      [username, name, role, hash(pw), role === "student" ? course : null, role === "student" ? year : null]);
  } catch (e) { if (isDup(e)) throw bad("That username already exists"); throw e; }
  return { ok: true, initialPassword: pw };
});
route("POST", "/api/users/(\\d+)/reset", async ({ user, m }) => {
  need(user, "admin");
  const u = await DB.get(SQL.userById, [+m[1]]);
  if (!u) throw new HttpError(404, "Not found");
  const pw = initialPw(u.username);
  await DB.run("UPDATE users SET pass=? WHERE id=?", [hash(pw), u.id]);
  return { ok: true, initialPassword: pw };
});
route("DELETE", "/api/users/(\\d+)", async ({ user, m }) => {
  need(user, "admin");
  const u = await DB.get(SQL.userById, [+m[1]]);
  if (!u) throw new HttpError(404, "Not found");
  if (u.role === "admin") throw bad("Admin cannot be deleted");
  await DB.run("DELETE FROM users WHERE id=?", [u.id]);
  return { ok: true };
});

// Subjects
route("GET", "/api/subjects", async ({ user }) => {
  need(user, "admin", "teacher", "student");
  return DB.all("SELECT id,name FROM subjects ORDER BY name");
});
route("POST", "/api/subjects", async ({ user, body }) => {
  need(user, "admin");
  const name = str(body.name, 40);
  if (!name) throw bad("Subject name is required");
  try { await DB.run("INSERT INTO subjects(name) VALUES(?)", [name]); }
  catch (e) { if (isDup(e)) throw bad("Subject already exists"); throw e; }
  return { ok: true };
});
route("DELETE", "/api/subjects/(\\d+)", async ({ user, m }) => {
  need(user, "admin");
  await DB.run("DELETE FROM subjects WHERE id=?", [+m[1]]);
  return { ok: true };
});

// Teacher: students + marking
route("GET", "/api/students", async ({ user }) => {
  need(user, "admin", "teacher");
  return DB.all("SELECT id,username,name,course,year FROM users WHERE role='student' ORDER BY username");
});
route("GET", "/api/attendance", async ({ user, url }) => {
  need(user, "admin", "teacher");
  const date = url.searchParams.get("date"), sub = +url.searchParams.get("subject_id");
  if (!isDate(date) || !sub) throw bad("date and subject_id required");
  const marks = {};
  (await DB.all("SELECT student_id,status FROM attendance WHERE date=? AND subject_id=?", [date, sub]))
    .forEach((r) => { marks[r.student_id] = r.status; });
  return { marks };
});
route("POST", "/api/attendance", async ({ user, body }) => {
  need(user, "teacher"); // only teachers mark attendance
  const sub = +body.subject_id;
  if (!isDate(body.date)) throw bad("Invalid date");
  if (!Number.isInteger(sub)) throw bad("Unknown subject");
  if (!(await DB.get("SELECT 1 AS x FROM subjects WHERE id=?", [sub]))) throw bad("Unknown subject");
  if (!body.marks || typeof body.marks !== "object") throw bad("marks required");
  const valid = new Set((await DB.all("SELECT id FROM users WHERE role='student'")).map((r) => r.id));
  const sql = `INSERT INTO attendance(date,subject_id,student_id,status,marked_by) VALUES(?,?,?,?,?)
    ON CONFLICT(date,subject_id,student_id) DO UPDATE SET status=excluded.status, marked_by=excluded.marked_by`;
  const rows = Object.entries(body.marks).filter(([id, st]) => valid.has(+id) && (st === "P" || st === "A"));
  await DB.tx(async (t) => { for (const [id, st] of rows) await t.run(sql, [body.date, sub, +id, st, user.id]); });
  return { saved: rows.length };
});
route("GET", "/api/report", async ({ user }) => {
  need(user, "admin", "teacher");
  return DB.all(`SELECT u.id,u.username,u.name,u.course,u.year, ${PRESENT} AS present, CAST(COUNT(a.status) AS INTEGER) AS total
    FROM users u LEFT JOIN attendance a ON a.student_id=u.id
    WHERE u.role='student' GROUP BY u.id ORDER BY u.username`);
});

// Student: own data only
route("GET", "/api/my", async ({ user }) => {
  need(user, "student");
  const per = await DB.all(`SELECT s.name AS subject, ${PRESENT} AS present, CAST(COUNT(*) AS INTEGER) AS total
    FROM attendance a JOIN subjects s ON s.id=a.subject_id WHERE a.student_id=? GROUP BY s.id, s.name ORDER BY s.name`, [user.id]);
  const recent = await DB.all(`SELECT a.date, s.name AS subject, a.status FROM attendance a
    JOIN subjects s ON s.id=a.subject_id WHERE a.student_id=? ORDER BY a.date DESC, s.name LIMIT 30`, [user.id]);
  return { per, recent };
});

/* ---------- server ---------- */
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".json": "application/json", ".svg": "image/svg+xml", ".css": "text/css" };
function serveStatic(req, res, pathname) {
  const p = pathname === "/" ? "/index.html" : pathname;
  const file = path.normalize(path.join(PUBLIC, p));
  if (!file.startsWith(PUBLIC + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
    res.writeHead(404, { "Content-Type": "text/plain" }); return res.end("Not found");
  }
  res.writeHead(200, { "Content-Type": MIME[path.extname(file)] || "application/octet-stream", "X-Content-Type-Options": "nosniff" });
  fs.createReadStream(file).pipe(res);
}
function send(res, code, obj) {
  res.writeHead(code, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(obj));
}
async function backup(res) {
  const day = new Date().toISOString().slice(0, 10);
  if (DB.kind === "sqlite") {
    const tmp = path.join(os.tmpdir(), "backup-" + crypto.randomBytes(6).toString("hex") + ".db");
    DB.raw.prepare("VACUUM INTO ?").run(tmp);
    const buf = fs.readFileSync(tmp); fs.unlinkSync(tmp);
    res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Disposition": `attachment; filename="attendance-backup-${day}.db"`, "Cache-Control": "no-store" });
    return res.end(buf);
  }
  const data = {
    users: await DB.all("SELECT id,username,name,role,pass,course,year FROM users ORDER BY id"),
    subjects: await DB.all("SELECT id,name FROM subjects ORDER BY id"),
    attendance: await DB.all("SELECT date,subject_id,student_id,status,marked_by FROM attendance ORDER BY date"),
  };
  res.writeHead(200, { "Content-Type": "application/json", "Content-Disposition": `attachment; filename="attendance-backup-${day}.json"`, "Cache-Control": "no-store" });
  res.end(JSON.stringify(data));
}
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    if (!url.pathname.startsWith("/api/")) return serveStatic(req, res, decodeURIComponent(url.pathname));
    const tok = parseCookies(req).sid;
    const user = tok ? (await DB.get(SQL.session, [tok, Date.now()])) || null : null;
    if (req.method === "GET" && url.pathname === "/api/backup") { need(user, "admin"); return await backup(res); }
    for (const [method, re, fn] of routes) {
      const m = re.exec(url.pathname);
      if (method === req.method && m) {
        const body = method === "GET" || method === "DELETE" ? {} : await readBody(req);
        const ip = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || req.socket.remoteAddress;
        return send(res, 200, await fn({ req, res, url, user, body, m, ip }));
      }
    }
    send(res, 404, { error: "Not found" });
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.code, { error: e.message });
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: "Server error. Please try again." });
  }
});

(async function main() {
  await DB.exec(DB.kind === "postgres" ? SCHEMA_PG : SCHEMA_SQLITE);
  if (DB.kind === "sqlite") { // upgrade databases created by older versions
    const cols = (await DB.all("PRAGMA table_info(users)")).map((c) => c.name);
    if (!cols.includes("course")) await DB.exec("ALTER TABLE users ADD COLUMN course TEXT");
    if (!cols.includes("year")) await DB.exec("ALTER TABLE users ADD COLUMN year INTEGER");
  }
  if (!(await DB.get("SELECT 1 AS x FROM users WHERE role='admin'"))) {
    await DB.run("INSERT INTO users(username,name,role,pass) VALUES('admin','Administrator','admin',?)", [hash("admin123")]);
    console.log("First run: created admin account  username=admin  password=admin123  (change it after login)");
  }
  server.listen(PORT, "0.0.0.0", () => {
    console.log(`Attendance portal running (database: ${DB.kind}):  http://localhost:${PORT}`);
    if (DB.kind === "sqlite")
      for (const list of Object.values(os.networkInterfaces()))
        for (const i of list || []) if (i.family === "IPv4" && !i.internal) console.log(`Share on same WiFi:        http://${i.address}:${PORT}`);
  });
})().catch((e) => { console.error("Startup failed:", e.message); process.exit(1); });
