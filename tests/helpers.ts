import app from "../main.ts";
import { databaseUrl, db, isTest, runMigrations } from "../database/knex.ts";
import { setTransport } from "../email.ts";
import knex from "knex";

/** Gives a test file an empty database. Never touches a non-test database. */
export async function resetDatabase() {
  if (isTest) return; // each test file has its own in-memory SQLite

  const url = new URL(databaseUrl);
  const name = url.pathname.slice(1);
  if (!/^[a-z0-9_]+_test$/.test(name)) {
    throw new Error(`Refusing to wipe "${name}": name must end in _test`);
  }

  url.pathname = "/postgres";
  const admin = knex({ client: "pg", connection: url.href });
  try {
    const found = await admin.raw(
      "SELECT 1 FROM pg_database WHERE datname = ?",
      [name],
    );
    if (found.rows.length === 0) {
      await admin.raw("CREATE DATABASE ??", [name]);
    }
  } finally {
    await admin.destroy();
  }

  await db.raw("DROP SCHEMA public CASCADE");
  await db.raw("CREATE SCHEMA public");
}

export type Mail = { to: string; subject: string; text: string };

/** Captures outgoing mail instead of sending it. */
export function captureMail() {
  const sent: Mail[] = [];
  setTransport({
    send(message) {
      sent.push(message);
      return Promise.resolve();
    },
  });
  return {
    sent,
    /** The code in the newest message to an address. */
    codeFor(address: string): string {
      const message = sent.findLast((m) => m.to === address);
      const code = message?.text.match(/^([0-9A-Z]{8})$/m)?.[1];
      if (!code) throw new Error(`No code was sent to ${address}`);
      return code;
    },
  };
}

let addresses = 0;
export const newIp = () => `10.${++addresses >> 8}.${addresses & 255}.1`;

/** A browser: keeps cookies, and has an address and a user agent. */
export class Client {
  cookies = new Map<string, string>();
  constructor(public ip = newIp(), public userAgent = "test-browser") {}

  async request(
    method: string,
    path: string,
    form?: Record<string, string>,
    headers: Record<string, string> = {},
  ) {
    const response = await app.request(path, {
      method,
      body: form && new URLSearchParams(form),
      headers: {
        "HX-Request": "true",
        Origin: "http://localhost",
        "User-Agent": this.userAgent,
        Cookie: [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "),
        ...headers,
      },
    }, { remoteAddr: { transport: "tcp", hostname: this.ip, port: 1 } });

    for (const cookie of response.headers.getSetCookie()) {
      const [pair] = cookie.split(";");
      const name = pair.slice(0, pair.indexOf("="));
      if (/max-age=0(;|$)/i.test(cookie)) this.cookies.delete(name);
      else this.cookies.set(name, pair.slice(name.length + 1));
    }
    return {
      status: response.status,
      headers: response.headers,
      redirect: response.headers.get("HX-Redirect"),
      text: await response.text(),
    };
  }

  get = (path: string) => this.request("GET", path);
  post = (path: string, form: Record<string, string> = {}) =>
    this.request("POST", path, form);

  async nonce(path: string): Promise<string> {
    return nonceIn((await this.get(path)).text);
  }

  async signup(username: string, password = PASSWORD) {
    return await this.request("PUT", "/api/account/signup", {
      username,
      password,
      nonce: await this.nonce("/api/account/signup"),
    });
  }

  async login(username: string, password = PASSWORD) {
    return await this.post("/api/account/login", {
      username,
      password,
      nonce: await this.nonce("/api/account/login"),
    });
  }
}

export const PASSWORD = "correct horse battery";

export function nonceIn(text: string): string {
  const nonce = text.match(/name="nonce"\s+value="(-?\d+)"/)?.[1];
  if (!nonce) throw new Error(`No nonce in: ${text}`);
  return nonce;
}

/** Signs up, logs in and verifies an email address. */
export async function newUser(
  mail: ReturnType<typeof captureMail>,
  username: string,
) {
  const client = new Client();
  const address = `${username}@example.test`;
  await client.signup(username);
  await client.login(username);
  await client.post("/api/verify-email/start", { email: address });
  const result = await client.post("/api/verify-email/confirm", {
    code: mail.codeFor(address),
  });
  if (result.redirect !== "/homepage") throw new Error(result.text);
  const row = await db("user_by_username").where({ username }).first();
  return { client, username, address, userId: row!.user_id };
}

/** One empty database per test file, closed at the end. */
export function databaseTest(
  name: string,
  fn: (t: Deno.TestContext) => Promise<void>,
) {
  Deno.test({
    name,
    sanitizeOps: false,
    sanitizeResources: false,
    async fn(t) {
      await resetDatabase();
      await runMigrations();
      try {
        await fn(t);
      } finally {
        await db.destroy();
      }
    },
  });
}
