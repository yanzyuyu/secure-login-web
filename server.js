import { createServer } from "node:http";
import { randomBytes, scryptSync, timingSafeEqual, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

const rootDir = dirname(fileURLToPath(import.meta.url));
const publicDir = join(rootDir, "public");
const port = Number(process.env.PORT ?? 3000);
const dbPath = process.env.DB_PATH ?? join(rootDir, "auth.db");
const sessionTtlMs = Number(process.env.SESSION_TTL_HOURS ?? 24) * 3600 * 1000;
const cookieSecure = process.env.COOKIE_SECURE === "true";
const sessionCookieName = "sid";
const usernamePattern = /^[a-zA-Z0-9_.-]{3,32}$/;
const maxBodyBytes = 4096;
const rateLimitWindowMs = 60_000;
const rateLimitMax = 15;
const rateBuckets = new Map();

const staticFiles = new Map([
  ["/", { path: join(publicDir, "index.html"), type: "text/html; charset=utf-8" }],
  ["/index.html", { path: join(publicDir, "index.html"), type: "text/html; charset=utf-8" }],
  ["/style.css", { path: join(publicDir, "style.css"), type: "text/css; charset=utf-8" }],
  ["/app.js", { path: join(publicDir, "app.js"), type: "text/javascript; charset=utf-8" }]
]);

const db = new DatabaseSync(dbPath);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  );
`);

const stmts = {
  insertUser: db.prepare("INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)"),
  findUser: db.prepare("SELECT id, username, password_hash FROM users WHERE username = ?"),
  insertSession: db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"),
  findSession: db.prepare(
    "SELECT u.id, u.username, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?"
  ),
  deleteSession: db.prepare("DELETE FROM sessions WHERE token_hash = ?"),
  purgeExpired: db.prepare("DELETE FROM sessions WHERE expires_at <= ?")
};

const securityHeaders = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'self'"
};

const hashPassword = (password) => {
  const salt = randomBytes(16).toString("hex");
  const derived = scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
};

const verifyPassword = (password, storedHash) => {
  const [salt, expectedHex] = storedHash.split(":");
  if (!salt || !expectedHex) return false;
  const actual = scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
};

const hashToken = (rawToken) => createHash("sha256").update(rawToken).digest("hex");

const buildSessionCookie = (rawToken, maxAgeSec) => {
  const parts = [
    `${sessionCookieName}=${rawToken}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAgeSec}`
  ];
  if (cookieSecure) parts.push("Secure");
  return parts.join("; ");
};

const readCookieToken = (cookieHeader) => {
  if (!cookieHeader) return null;
  for (const pair of cookieHeader.split(";")) {
    const [key, ...rest] = pair.trim().split("=");
    if (key === sessionCookieName) return rest.join("=") || null;
  }
  return null;
};

const isRateLimited = (ip) => {
  const now = Date.now();
  const bucket = rateBuckets.get(ip);
  if (!bucket || now >= bucket.resetAt) {
    rateBuckets.set(ip, { count: 1, resetAt: now + rateLimitWindowMs });
    return false;
  }
  bucket.count += 1;
  return bucket.count > rateLimitMax;
};

const sendJson = (res, status, payload, extraHeaders = {}) => {
  res.writeHead(status, {
    ...securityHeaders,
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders
  });
  res.end(JSON.stringify(payload));
};

const readJsonBody = (req) =>
  new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBodyBytes) {
        reject(new Error("BODY_TOO_LARGE"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });

const validateCredentials = (body) => {
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  if (!usernamePattern.test(username)) {
    return { error: "Username must be 3-32 characters (letters, numbers, _ . -)." };
  }
  if (password.length < 8 || password.length > 128) {
    return { error: "Password must be 8-128 characters." };
  }
  return { username, password };
};

const createSessionCookie = (userId) => {
  const rawToken = randomBytes(32).toString("hex");
  const now = Date.now();
  stmts.purgeExpired.run(now);
  stmts.insertSession.run(hashToken(rawToken), userId, now + sessionTtlMs, now);
  return buildSessionCookie(rawToken, Math.floor(sessionTtlMs / 1000));
};

const getAuthenticatedUser = (req) => {
  const rawToken = readCookieToken(req.headers.cookie);
  if (!rawToken) return null;
  const row = stmts.findSession.get(hashToken(rawToken));
  if (!row || row.expires_at <= Date.now()) return null;
  return { id: row.id, username: row.username };
};

const handleRequest = async (req, res) => {
  const { pathname } = new URL(req.url ?? "/", "http://localhost");
  const method = req.method ?? "GET";

  if (method === "GET" && staticFiles.has(pathname)) {
    const asset = staticFiles.get(pathname);
    res.writeHead(200, { ...securityHeaders, "Content-Type": asset.type });
    res.end(readFileSync(asset.path));
    return;
  }

  if (method === "POST" && (pathname === "/api/register" || pathname === "/api/login")) {
    const clientIp = req.socket.remoteAddress ?? "unknown";
    if (isRateLimited(clientIp)) {
      sendJson(res, 429, { error: "Too many attempts. Try again shortly." });
      return;
    }

    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      const code = err.message === "BODY_TOO_LARGE" ? 413 : 400;
      sendJson(res, code, { error: "Invalid request payload." });
      return;
    }

    const creds = validateCredentials(body);
    if (creds.error) {
      sendJson(res, 400, { error: creds.error });
      return;
    }

    if (pathname === "/api/register") {
      try {
        const result = stmts.insertUser.run(creds.username, hashPassword(creds.password), Date.now());
        const cookie = createSessionCookie(Number(result.lastInsertRowid));
        sendJson(res, 201, { username: creds.username }, { "Set-Cookie": cookie });
      } catch (err) {
        if (String(err.message).includes("UNIQUE")) {
          sendJson(res, 409, { error: "Username already registered." });
          return;
        }
        throw err;
      }
      return;
    }

    const user = stmts.findUser.get(creds.username);
    if (!user || !verifyPassword(creds.password, user.password_hash)) {
      sendJson(res, 401, { error: "Invalid username or password." });
      return;
    }

    const cookie = createSessionCookie(user.id);
    sendJson(res, 200, { username: user.username }, { "Set-Cookie": cookie });
    return;
  }

  if (method === "GET" && pathname === "/api/me") {
    const user = getAuthenticatedUser(req);
    if (!user) {
      sendJson(res, 401, { error: "Unauthorized." });
      return;
    }
    sendJson(res, 200, { username: user.username });
    return;
  }

  if (method === "POST" && pathname === "/api/logout") {
    const rawToken = readCookieToken(req.headers.cookie);
    if (rawToken) stmts.deleteSession.run(hashToken(rawToken));
    sendJson(res, 200, { ok: true }, { "Set-Cookie": buildSessionCookie("", 0) });
    return;
  }

  sendJson(res, 404, { error: "Not found." });
};

const server = createServer((req, res) => {
  handleRequest(req, res).catch(() => {
    if (!res.headersSent) sendJson(res, 500, { error: "Internal server error." });
  });
});

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  server.listen(port, () => {
    process.stdout.write(`http://localhost:${port}\n`);
  });
}

export { server, db };
