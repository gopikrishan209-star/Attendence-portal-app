"use strict";
// Student Attendance Portal - zero dependencies. Needs Node.js 22.13 or newer.
const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const crypto = require("node:crypto");
const { DatabaseSync } = require("node:sqlite");

const PORT = Number(process.env.PORT) || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, "attendance.db");
const PUBLIC = path.join(__dirname, "public");
const db = new DatabaseSync(DB_FILE);
db.exec(`
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('admin','teacher','student')),
  pass TEXT NOT NULL);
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
  expires INTEGER NOT NULL);
`);

const _cols = db.prepare("PRAGMA table_info(users)").all().map((c) => c.name);
if (!_cols.includes("course")) db.exec("ALTER TABLE users ADD COLUMN course TEXT");
if (!_cols.includes("year")) db.exec("ALTER TABLE users ADD COLUMN year INTEGER");
const COURSES = ["BSc CS", "BCA"];

function hash(pw) {
  const salt = crypto.randomBytes(16);
  return salt.toString("hex") + ":" + crypto.scryptSync(pw, salt, 32).toString("hex");
}
function verify(pw, stored) {
  const [s, h] = stored.split(":");
  const a = crypto.scryptSync(pw, Buffer.from(s, "hex"), 32);
  return crypto.timingSafeEqual(a, Buffer.from(h, "hex"));
}
if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get()) {
  db.prepare("INSERT INTO users(username,name,role,pass) VALUES('admin','Administrator','admin',?)").run(hash("admin123"));
  console.log("First run: created admin account  username=admin  password=admin123  (change it after login)");
}

const q = {
  user: db.prepare("SELECT id,username,name,role,pass FROM users WHERE username=?"),
  userById: db.prepare("SELECT id,username,name,role FROM users WHERE id=?"),
  session: db.prepare("SELECT u.id,u.username,u.name,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?"),
};
const DAY = 864e5;
const fails = new Map(); // ip -> {n, until}

class HttpError extends Error { constructor(code, msg) { super(msg); this.code = code; } }
const bad = (m) => new HttpError(400, m);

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

/* ---------- API routes: [method, regex, handler(ctx)] ---------- */
const routes = [];
const route = (m, re, fn) => routes.push([m, new RegExp("^" + re + "$"), fn]);

route("POST", "/api/login", ({ body, ip, res, req }) => {
  const f = fails.get(ip);
  if (f && f.until > Date.now()) throw new HttpError(429, "Too many attempts. Try again in a few minutes.");
  const u = q.user.get(str(body.username));
  if (!u || typeof body.password !== "string" || !verify(body.password, u.pass)) {
    const n = (f ? f.n : 0) + 1;
    fails.set(ip, { n, until: n >= 8 ? Date.now() + 5 * 60e3 : 0 });
    throw new HttpError(401, "Wrong username or password");
  }
  fails.delete(ip);
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("DELETE FROM sessions WHERE expires<?").run(Date.now());
  db.prepare("INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)").run(token, u.id, Date.now() + 7 * DAY);
  const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
  res.setHeader("Set-Cookie", `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${7 * 86400}${secure}`);
  return { id: u.id, username: u.username, name: u.name, role: u.role };
});
route("POST", "/api/logout", ({ req, res }) => {
  const t = parseCookies(req).sid;
  if (t) db.prepare("DELETE FROM sessions WHERE token=?").run(t);
  res.setHeader("Set-Cookie", "sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0");
  return { ok: true };
});
route("GET", "/api/me", ({ user }) => { need(user, "admin", "teacher", "student"); return user; });
route("POST", "/api/password", ({ user, body }) => {
  need(user, "admin", "teacher", "student");
  const row = q.user.get(user.username);
  if (typeof body.old !== "string" || !verify(body.old, row.pass)) throw bad("Current password is wrong");
  if (typeof body.new !== "string" || body.new.length < 6) throw bad("New password must be at least 6 characters");
  db.prepare("UPDATE users SET pass=? WHERE id=?").run(hash(body.new), user.id);
  return { ok: true };
});

// Admin: users
route("GET", "/api/users", ({ user }) => {
  need(user, "admin");
  return db.prepare("SELECT id,username,name,role,course,year FROM users ORDER BY role,course,year,username").all();
});
route("POST", "/api/users", ({ user, body }) => {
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
  const pw = typeof body.password === "string" && body.password.length >= 6 ? body.password : username.length >= 6 ? username : username + "123";
  try {
    db.prepare("INSERT INTO users(username,name,role,pass,course,year) VALUES(?,?,?,?,?,?)")
      .run(username, name, role, hash(pw), role === "student" ? course : null, role === "student" ? year : null);
  } catch { throw bad("That username already exists"); }
  return { ok: true, initialPassword: pw };
});
route("POST", "/api/users/(\\d+)/reset", ({ user, m }) => {
  need(user, "admin");
  const u = q.userById.get(+m[1]);
  if (!u) throw new HttpError(404, "Not found");
  const pw = u.username.length >= 6 ? u.username : u.username + "123";
  db.prepare("UPDATE users SET pass=? WHERE id=?").run(hash(pw), u.id);
  return { ok: true, initialPassword: pw };
});
route("DELETE", "/api/users/(\\d+)", ({ user, m }) => {
  need(user, "admin");
  const u = q.userById.get(+m[1]);
  if (!u) throw new HttpError(404, "Not found");
  if (u.role === "admin") throw bad("Admin cannot be deleted");
  db.prepare("DELETE FROM users WHERE id=?").run(u.id);
  return { ok: true };
});

// Subjects
route("GET", "/api/subjects", ({ user }) => {
  need(user, "admin", "teacher", "student");
  return db.prepare("SELECT id,name FROM subjects ORDER BY name").all();
});
route("POST", "/api/subjects", ({ user, body }) => {
  need(user, "admin");
  const name = str(body.name, 40);
  if (!name) throw bad("Subject name is required");
  try { db.prepare("INSERT INTO subjects(name) VALUES(?)").run(name); } catch { throw bad("Subject already exists"); }
  return { ok: true };
});
route("DELETE", "/api/subjects/(\\d+)", ({ user, m }) => {
  need(user, "admin");
  db.prepare("DELETE FROM subjects WHERE id=?").run(+m[1]);
  return { ok: true };
});

// Teacher: students + marking
route("GET", "/api/students", ({ user }) => {
  need(user, "admin", "teacher");
  return db.prepare("SELECT id,username,name,course,year FROM users WHERE role='student' ORDER BY username").all();
});
route("GET", "/api/attendance", ({ user, url }) => {
  need(user, "admin", "teacher");
  const date = url.searchParams.get("date"), sub = +url.searchParams.get("subject_id");
  if (!isDate(date) || !sub) throw bad("date and subject_id required");
  const marks = {};
  db.prepare("SELECT student_id,status FROM attendance WHERE date=? AND subject_id=?").all(date, sub)
    .forEach((r) => { marks[r.student_id] = r.status; });
  return { marks };
});
route("POST", "/api/attendance", ({ user, body }) => {
  need(user, "teacher"); // only teachers mark attendance
  const sub = +body.subject_id;
  if (!isDate(body.date)) throw bad("Invalid date");
  if (!db.prepare("SELECT 1 FROM subjects WHERE id=?").get(sub)) throw bad("Unknown subject");
  if (!body.marks || typeof body.marks !== "object") throw bad("marks required");
  const ins = db.prepare(`INSERT INTO attendance(date,subject_id,student_id,status,marked_by) VALUES(?,?,?,?,?)
    ON CONFLICT(date,subject_id,student_id) DO UPDATE SET status=excluded.status, marked_by=excluded.marked_by`);
  const valid = new Set(db.prepare("SELECT id FROM users WHERE role='student'").all().map((r) => r.id));
  let n = 0;
  db.exec("BEGIN");
  try {
    for (const [id, st] of Object.entries(body.marks)) {
      if (!valid.has(+id) || (st !== "P" && st !== "A")) continue;
      ins.run(body.date, sub, +id, st, user.id); n++;
    }
    db.exec("COMMIT");
  } catch (e) { db.exec("ROLLBACK"); throw e; }
  return { saved: n };
});
route("GET", "/api/report", ({ user }) => {
  need(user, "admin", "teacher");
  return db.prepare(`SELECT u.id,u.username,u.name,u.course,u.year,
      COALESCE(SUM(a.status='P'),0) AS present, COUNT(a.status) AS total
    FROM users u LEFT JOIN attendance a ON a.student_id=u.id
    WHERE u.role='student' GROUP BY u.id ORDER BY u.username`).all();
});

// Student: own data only
route("GET", "/api/my", ({ user }) => {
  need(user, "student");
  const per = db.prepare(`SELECT s.name AS subject, SUM(a.status='P') AS present, COUNT(*) AS total
    FROM attendance a JOIN subjects s ON s.id=a.subject_id WHERE a.student_id=? GROUP BY s.id ORDER BY s.name`).all(user.id);
  const recent = db.prepare(`SELECT a.date, s.name AS subject, a.status FROM attendance a
    JOIN subjects s ON s.id=a.subject_id WHERE a.student_id=? ORDER BY a.date DESC, s.name LIMIT 30`).all(user.id);
  return { per, recent };
});

/* ---------- server ---------- */
const MIME = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".json": "application/json", ".svg": "image/svg+xml", ".css": "text/css" };
function serveStatic(req, res, pathname) {
  let p = pathname === "/" ? "/index.html" : pathname;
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
http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://x");
    if (!url.pathname.startsWith("/api/")) return serveStatic(req, res, decodeURIComponent(url.pathname));
    const tok = parseCookies(req).sid;
    const user = tok ? q.session.get(tok, Date.now()) || null : null;
    if (req.method === "GET" && url.pathname === "/api/backup") { // admin: download a copy of the whole database
      need(user, "admin");
      const tmp = path.join(os.tmpdir(), "backup-" + crypto.randomBytes(6).toString("hex") + ".db");
      db.prepare("VACUUM INTO ?").run(tmp);
      const buf = fs.readFileSync(tmp); fs.unlinkSync(tmp);
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Disposition": `attachment; filename="attendance-backup-${new Date().toISOString().slice(0, 10)}.db"`, "Cache-Control": "no-store" });
      return res.end(buf);
    }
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
    send(res, 500, { error: "Server error" });
  }
}).listen(PORT, "0.0.0.0", () => {
  console.log(`Attendance portal running:  http://localhost:${PORT}`);
  for (const list of Object.values(os.networkInterfaces()))
    for (const i of list || []) if (i.family === "IPv4" && !i.internal) console.log(`Share on same WiFi:        http://${i.address}:${PORT}`);
});
