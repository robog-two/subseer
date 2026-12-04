import type { Context } from "hono";
import {
  deleteCookie,
  getCookie,
  getSignedCookie,
  setCookie,
  setSignedCookie,
} from "hono/cookie";
import { createMiddleware } from "hono/factory";
import { html } from "hono/html";
import { validator } from "hono/validator";
import { getClientIp, readStaticText } from "./crosscompat.ts";
import { sessionSecret, sha256 } from "./cryptography.ts";
import { db } from "./database/knex.ts";
import {
  AppError,
  checkSession,
  createLoginSession,
  evaluateSession,
  findLoginSession,
  issueNonce,
  loadSessionRecord,
  type Location,
  RateLimited,
  readVerdict,
  SessionState,
} from "./sessions.ts";

export const upgradeHTTPS = (exclude?: Array<string>) =>
  createMiddleware(async (c, next) => {
    const url = new URL(c.req.url);
    if (exclude?.includes(url.hostname) || url.protocol === "https:") {
      await next();
    } else {
      url.protocol = "https:";
      return c.redirect(url.href, 302);
    }
  });

// Read on first use: Workers cannot fetch files while a module is loading
let headHTML: Promise<string> | undefined;
const headHTMLString = () => headHTML ??= readStaticText("head.html");

export const addHeadHTML = () =>
  createMiddleware(async (c, next) => {
    await next();

    // Only pages: reading fonts or images as text would corrupt them
    if (c.res.headers.get("content-type")?.startsWith("text/html")) {
      const originalBody = await c.res.text();
      const transformedBody = originalBody.replace(
        "<!-- INSERT_HEAD_HTML -->",
        await headHTMLString(),
      );

      const response = new Response(transformedBody, c.res);
      response.headers.delete("content-length");
      c.res = response;
    }
  });

// Sessions =======================================================

export type AppEnv = {
  Variables: {
    auth: { sessionId: number; userId: number };
  };
};

/** Cookie of an authenticated session: "<session id>.<token>" */
const SESSION_COOKIE = "session";
/** Signed cookie naming a session which has not been logged in yet */
const LOGIN_COOKIE = "login_session";

const cookieOptions = {
  httpOnly: true,
  secure: true,
  sameSite: "Strict",
  path: "/",
} as const;

export function getLocation(c: Context): Location {
  return {
    // Unknown when a route is called directly, without a connection
    ipAddress: getClientIp(c) ?? "unknown",
    userAgent: (c.req.header("user-agent") ?? "").slice(0, 512),
  };
}

export function setSessionCookie(c: Context, sessionId: number, token: string) {
  setCookie(c, SESSION_COOKIE, `${sessionId}.${token}`, {
    ...cookieOptions,
    maxAge: 60 * 60 * 24,
  });
}

export function readSessionCookie(c: Context) {
  const match = getCookie(c, SESSION_COOKIE)?.match(/^(\d{1,9})\.([\w-]+)$/);
  return match ? { sessionId: Number(match[1]), token: match[2] } : undefined;
}

export const clearSessionCookie = (c: Context) =>
  deleteCookie(c, SESSION_COOKIE, cookieOptions);

export const clearLoginCookie = (c: Context) =>
  deleteCookie(c, LOGIN_COOKIE, cookieOptions);

/** The unexpired, not yet logged in session named by the signed cookie. */
export async function currentLoginSession(c: Context) {
  const id = await getSignedCookie(c, sessionSecret(), LOGIN_COOKIE);
  if (!id) return undefined;
  const session = await findLoginSession(Number(id));
  return session?.ipAddress === getLocation(c).ipAddress ? session : undefined;
}

/** Finds or creates a login session and gives it a nonce for a form. */
export async function loginFormNonce(c: Context): Promise<number> {
  const existing = await currentLoginSession(c);
  let sessionId = existing?.stateId === SessionState.LOGIN_NONCE
    ? existing.sessionId
    : undefined;
  if (sessionId === undefined) {
    sessionId = await createLoginSession(getLocation(c));
    await setSignedCookie(
      c,
      LOGIN_COOKIE,
      String(sessionId),
      sessionSecret(),
      cookieOptions,
    );
  }
  return await issueNonce(sessionId);
}

/** A nonce for confirming a password while already logged in. */
export async function confirmationNonce(sessionId: number): Promise<number> {
  try {
    return await issueNonce(sessionId);
  } catch (e) {
    if (e instanceof RateLimited) {
      throw new RateLimited(
        e.retryAt,
        "Too many wrong passwords. Log out and back in to continue.",
      );
    }
    throw e;
  }
}

/** Sends the browser elsewhere, whether or not htmx made the request. */
export function goTo(c: Context, path: string) {
  if (!c.req.header("HX-Request")) return c.redirect(path, 302);
  c.header("HX-Redirect", path);
  return c.html(`<p><a href="${path}">Continue</a></p>`);
}

/** Like sessionVerdict, but never changes a session or sends a code. */
export async function peekVerdict(c: Context) {
  const cookie = readSessionCookie(c);
  if (!cookie) return undefined;
  const { verdict } = await readVerdict(
    cookie.sessionId,
    cookie.token,
    getLocation(c),
  );
  return { ...verdict, sessionId: cookie.sessionId };
}

export async function sessionVerdict(c: Context) {
  const cookie = readSessionCookie(c);
  if (!cookie) return undefined;
  const verdict = await checkSession(
    cookie.sessionId,
    cookie.token,
    getLocation(c),
  );
  return { ...verdict, sessionId: cookie.sessionId };
}

/**
 * The session whose token the browser holds, without changing its state: used
 * where being somewhere new must not send a code.
 */
export async function heldSession(c: Context) {
  const cookie = readSessionCookie(c);
  if (!cookie) return undefined;
  const record = await loadSessionRecord(cookie.sessionId);
  const verdict = evaluateSession(record, {
    ...getLocation(c),
    tokenHash: await sha256(cookie.token),
    trustedLocations: [],
  }, new Date());
  return verdict.kind === "invalid"
    ? undefined
    : { sessionId: cookie.sessionId, stateId: record!.stateId };
}

/**
 * The session waiting for an emailed code: either a logged-in session which
 * moved, or a first login named by the signed cookie.
 */
export async function twostepSessionId(
  c: Context,
): Promise<number | undefined> {
  const held = await heldSession(c);
  if (held?.stateId === SessionState.NEEDS_2FA_EMAIL) return held.sessionId;

  const pending = await currentLoginSession(c);
  return pending?.stateId === SessionState.NEEDS_2FA_EMAIL
    ? pending.sessionId
    : undefined;
}

/** Logged in, whether or not an email address has been verified. */
export const requireSession = createMiddleware<AppEnv>(async (c, next) => {
  const verdict = await sessionVerdict(c);
  if (verdict?.kind === "needs_2fa") return goTo(c, "/two-step");
  if (verdict?.kind !== "valid") {
    if (verdict) clearSessionCookie(c);
    return goTo(c, "/login");
  }
  c.set("auth", { sessionId: verdict.sessionId, userId: verdict.userId });
  await next();
});

const requireVerifiedEmail = createMiddleware<AppEnv>(async (c, next) => {
  const { userId } = c.get("auth");
  if (!await db("user_by_email").where({ user_id: userId }).first()) {
    return goTo(c, "/verify-email");
  }
  await next();
});

/** What every logged-in route uses, apart from verification itself. */
export const requireUser = [requireSession, requireVerifiedEmail] as const;

export function parseId(value: string | undefined): number {
  if (!value || !/^[1-9]\d{0,8}$/.test(value)) {
    throw new AppError("Not found.", 404);
  }
  return Number(value);
}

// Forms and shared markup ========================================

/** Requires each named form field to be a single string. */
export function formFields<K extends string>(...names: K[]) {
  return validator("form", (value, c) => {
    const result = {} as Record<K, string>;
    for (const name of names) {
      const field = (value as Record<string, unknown>)[name];
      if (typeof field !== "string") {
        return c.html(`<p role="alert">The form is incomplete.</p>`, 422);
      }
      result[name] = field;
    }
    return result;
  });
}

/** A whole page, for routes which render pages instead of fragments. */
export const page = (
  title: string,
  heading: string,
  body: ReturnType<typeof html>,
) =>
  html`<!DOCTYPE html>
<html lang="en">
  <head>
    <!-- INSERT_HEAD_HTML -->
    <title>${title}</title>
  </head>
  <body>
    <div class="window">
      <div class="title-bar">
        <div class="title-bar-text">${heading}</div>
      </div>
      <div class="window-body">${body}</div>
    </div>
  </body>
</html>`;

export const notice = (message?: string) =>
  message ? html`<p role="alert">${message}</p>` : "";

export const formatDate = (date: Date) =>
  html`<time datetime="${date.toISOString()}">${date.toLocaleString()}</time>`;
