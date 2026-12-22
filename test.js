import assert from "node:assert/strict";
import { rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const testDbPath = join(tmpdir(), `secure-login-test-${Date.now()}.db`);
process.env.DB_PATH = testDbPath;

const { server, db } = await import("./server.js");

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
const baseUrl = `http://127.0.0.1:${port}`;

const post = (path, body, cookie = "") =>
  fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(cookie ? { Cookie: cookie } : {})
    },
    body: JSON.stringify(body)
  });

try {
  const unauthMe = await fetch(`${baseUrl}/api/me`);
  assert.equal(unauthMe.status, 401);

  const badReg = await post("/api/register", { username: "a", password: "123" });
  assert.equal(badReg.status, 400);

  const regRes = await post("/api/register", { username: "budi_01", password: "PasswordAman123!" });
  assert.equal(regRes.status, 201);
  const regCookie = regRes.headers.get("set-cookie") ?? "";
  assert.ok(regCookie.includes("HttpOnly"));
  assert.ok(regCookie.includes("SameSite=Lax"));
  const sidCookie = regCookie.split(";")[0];

  const dupRes = await post("/api/register", { username: "budi_01", password: "PasswordAman123!" });
  assert.equal(dupRes.status, 409);

  const badLogin = await post("/api/login", { username: "budi_01", password: "WrongPassword!" });
  assert.equal(badLogin.status, 401);

  const loginRes = await post("/api/login", { username: "budi_01", password: "PasswordAman123!" });
  assert.equal(loginRes.status, 200);
  const loginCookie = (loginRes.headers.get("set-cookie") ?? "").split(";")[0];

  const meRes = await fetch(`${baseUrl}/api/me`, { headers: { Cookie: loginCookie } });
  assert.equal(meRes.status, 200);
  const meJson = await meRes.json();
  assert.equal(meJson.username, "budi_01");

  const logoutRes = await post("/api/logout", {}, sidCookie);
  assert.equal(logoutRes.status, 200);

  const afterLogout = await fetch(`${baseUrl}/api/me`, { headers: { Cookie: sidCookie } });
  assert.equal(afterLogout.status, 401);

  process.stdout.write("all auth checks passed\n");
} finally {
  await new Promise((resolve) => server.close(resolve));
  db.close();
  rmSync(testDbPath, { force: true });
  rmSync(`${testDbPath}-wal`, { force: true });
  rmSync(`${testDbPath}-shm`, { force: true });
}
