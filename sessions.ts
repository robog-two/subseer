/** Sessions, nonces, two-step login, rate limits and their errors. */
import type { Knex } from "knex";
import { toBase64 } from "./crosscompat.ts";
import {
  constantTimeEqual,
  hmac,
  normalizeCode,
  randomCode,
  sha256,
} from "./cryptography.ts";
import {
  advisoryLock,
  countRows,
  db,
  isPostgres,
  toDate,
} from "./database/knex.ts";
import { messages, queued, sendNow } from "./email.ts";

// Errors =========================================================

/** A failure whose message is safe to show to the user. */
export class AppError extends Error {
  constructor(message: string, readonly status: 403 | 404 | 422 | 429 = 422) {
    super(message);
  }
}

export class RateLimited extends AppError {
  constructor(
    readonly retryAt?: Date,
    message = "Too many attempts. Please wait a while and try again.",
  ) {
    super(message, 429);
  }

  /** Value for a Retry-After header */
  get retryAfterSeconds(): number | undefined {
    if (!this.retryAt) return undefined;
    return Math.max(Math.ceil((this.retryAt.getTime() - Date.now()) / 1000), 1);
  }
}

/** Wording shown in more than one place, so that it stays the same. */
export const copy = {
  incorrectCode: "That code is incorrect. You will need to login again.",
  loginFormExpired:
    "You'll need to try again, that login form has already expired.",
  promptExpired: "That form had expired. Please try again.",
  wrongPassword: "That password is not correct.",
  notAMember: "That user is not a member.",
  noPasswordAccess: "You do not have access to that password.",
  usernameRules:
    'Try a different username. Username must be between 3 and 128 characters, without "@".',
  passwordRules: "Password must be between 8 and 512 characters.",
  retypeEmail:
    "Confirm your email address was typed correctly, or, try another email.",
  unlockToShare:
    "Unlock this household's passwords to share them. Use your normal account password.",
  removeOthersFirst: "Remove all other members before deleting the household.",
} as const;

// Rate limits ====================================================

/**
 * Limits are enforced by counting rows which have not expired yet, so that no
 * extra tables are needed. Count and insert inside one transaction holding an
 * advisory lock.
 */
export const LIMITS = {
  /** Used or unused nonces in one login session (or logged-in session) */
  noncesPerSession: 3,
  /** Unexpired, never-logged-in sessions from one IP address */
  loginSessionsPerIp: 2,
  twostepCodesPerUser: 3,
  verifyCodesPerUser: 3,
  verifyCodesPerAddress: 3,
  /** An invite closed more recently than this blocks another one */
  inviteCooldownMs: 10 * 60 * 1000,
  activeInvitesPerHousehold: 10,
  activeInvitesPerSender: 20,
} as const;

export const LIFETIMES = {
  loginSessionMs: 5 * 60 * 1000,
  loggedInSessionMs: 24 * 60 * 60 * 1000,
  codeMs: 10 * 60 * 1000,
  inviteMs: 3 * 24 * 60 * 60 * 1000,
  trustedLocationMs: 30 * 24 * 60 * 60 * 1000,
} as const;

export const fromNow = (ms: number) => new Date(Date.now() + ms);

// Session validity ===============================================

/**
 * Decides whether a session may be used. Pure: everything it needs is passed
 * in, and it performs no database, clock or crypto calls.
 */

export const SessionState = {
  LOGIN_NONCE: 1,
  NEEDS_2FA_EMAIL: 2,
  LOGGED_IN: 3,
  LOGGED_OUT_OR_EXPIRED: 4,
  REVOKED: 5,
} as const;

export type Location = { ipAddress: string; userAgent: string };

export type SessionRecord = {
  stateId: number;
  isValid: boolean;
  expiresAt: Date;
  ipAddress: string;
  userAgent: string;
  /** The session_logged_in row. Without it, nobody is authenticated. */
  loggedIn: { userId: number; tokenHash: Uint8Array } | undefined;
};

export type Presented = Location & {
  tokenHash: Uint8Array;
  trustedLocations: Location[];
};

export type Verdict =
  | { kind: "valid"; userId: number }
  | { kind: "needs_2fa"; userId: number }
  | {
    kind: "invalid";
    reason: "no_session" | "bad_token" | "expired" | "state";
  };

export const sameLocation = (a: Location, b: Location) =>
  a.ipAddress === b.ipAddress && a.userAgent === b.userAgent;

export function evaluateSession(
  record: SessionRecord | undefined,
  presented: Presented,
  now: Date,
): Verdict {
  if (!record?.loggedIn) return { kind: "invalid", reason: "no_session" };

  const { userId, tokenHash } = record.loggedIn;
  if (!constantTimeEqual(tokenHash, presented.tokenHash)) {
    return { kind: "invalid", reason: "bad_token" };
  }
  if (now.getTime() >= record.expiresAt.getTime()) {
    return { kind: "invalid", reason: "expired" };
  }
  if (record.stateId === SessionState.NEEDS_2FA_EMAIL) {
    return { kind: "needs_2fa", userId };
  }
  if (!record.isValid) return { kind: "invalid", reason: "state" };

  const trusted = sameLocation(record, presented) ||
    presented.trustedLocations.some((l) => sameLocation(l, presented));
  return trusted ? { kind: "valid", userId } : { kind: "needs_2fa", userId };
}

// Sessions =======================================================

export type LoginSession = {
  sessionId: number;
  stateId: number;
  expiresAt: Date;
  ipAddress: string;
};

/** A session which has not been logged in and has not expired. */
export async function findLoginSession(
  sessionId: number,
): Promise<LoginSession | undefined> {
  const row = await db("session as s")
    .leftJoin("session_logged_in as l", "l.session_id", "s.session_id")
    .where("s.session_id", sessionId)
    .whereNull("l.session_id")
    .where("s.expires_at", ">", new Date())
    .first(
      "s.session_id",
      "s.session_state_id",
      "s.expires_at",
      "s.ip_address",
    );
  if (!row) return undefined;
  return {
    sessionId: row.session_id,
    stateId: row.session_state_id,
    expiresAt: toDate(row.expires_at),
    ipAddress: row.ip_address,
  };
}

export async function createLoginSession(location: Location): Promise<number> {
  return await db.transaction(async (trx) => {
    await advisoryLock(trx, `login-ip:${location.ipAddress}`);

    const outstanding = () =>
      trx("session as s")
        .leftJoin("session_logged_in as l", "l.session_id", "s.session_id")
        .whereNull("l.session_id")
        .where("s.ip_address", location.ipAddress)
        .where("s.expires_at", ">", new Date());

    if (await countRows(outstanding()) >= LIMITS.loginSessionsPerIp) {
      const next = await outstanding().orderBy("s.expires_at")
        .first("s.expires_at");
      throw new RateLimited(next && toDate(next.expires_at));
    }

    const [{ session_id }] = await trx("session").insert({
      session_state_id: SessionState.LOGIN_NONCE,
      ip_address: location.ipAddress,
      user_agent: location.userAgent,
      expires_at: fromNow(LIFETIMES.loginSessionMs),
    }).returning("session_id");
    return session_id;
  });
}

/**
 * Returns the session's unused nonce, or creates one. A session may only use up
 * a few nonces before it has to wait for a new session.
 */
export async function issueNonce(sessionId: number): Promise<number> {
  return await db.transaction(async (trx) => {
    await advisoryLock(trx, `nonce:${sessionId}`);

    const unused = await trx("session_login_nonce")
      .where({ session_id: sessionId, used: false })
      .first();
    if (unused) return unused.login_form_nonce;

    const count = await countRows(
      trx("session_login_nonce").where({ session_id: sessionId }),
    );
    if (count >= LIMITS.noncesPerSession) {
      const session = await trx("session").where({ session_id: sessionId })
        .first();
      throw new RateLimited(session && toDate(session.expires_at));
    }

    const nonce = crypto.getRandomValues(new Int32Array(1))[0];
    await trx("session_login_nonce").insert({
      session_id: sessionId,
      login_form_nonce: nonce,
      used: false,
    });
    return nonce;
  });
}

/** Atomically spends a nonce, so that each can only be used once. */
export async function consumeNonce(
  sessionId: number,
  nonce: string,
): Promise<boolean> {
  if (!/^-?\d{1,10}$/.test(nonce) || Math.abs(Number(nonce)) > 2 ** 31) {
    return false;
  }
  const changed = await db("session_login_nonce")
    .where({
      session_id: sessionId,
      login_form_nonce: Number(nonce),
      used: false,
    })
    .whereIn(
      "session_id",
      db("session").select("session_id").where("expires_at", ">", new Date()),
    )
    .update({ used: true });
  return changed === 1;
}

/** Call after a correct password: only wrong attempts count towards limits. */
export async function clearNonces(
  sessionId: number,
  trx: Knex = db,
): Promise<void> {
  await trx("session_login_nonce").where({ session_id: sessionId }).del();
}

function newToken(): string {
  return toBase64(crypto.getRandomValues(new Uint8Array(32)), {
    urlSafe: true,
    omitPadding: true,
  });
}

/**
 * Writes the session_logged_in row and marks the session valid. This is the
 * only place a session becomes authenticated.
 */
export async function authenticateSession(
  trx: Knex.Transaction,
  options: {
    sessionId: number;
    userId: number;
    userAgent: string;
    expiresAt: Date;
    loggedInAt: Date;
  },
): Promise<string> {
  const token = newToken();
  await trx("session_logged_in").insert({
    session_id: options.sessionId,
    user_id: options.userId,
    session_token_hash: await sha256(token),
    logged_in_at: options.loggedInAt,
  });
  await trx("session").where({ session_id: options.sessionId }).update({
    session_state_id: SessionState.LOGGED_IN,
    user_agent: options.userAgent,
    expires_at: options.expiresAt,
  });
  await clearNonces(options.sessionId, trx);
  return token;
}

/**
 * A location is trusted if the user recently logged in from it, and the latest
 * of those sessions was not revoked.
 */
export async function trustedLocations(userId: number): Promise<Location[]> {
  const rows = await db("session_logged_in as l")
    .join("session as s", "s.session_id", "l.session_id")
    .where("l.user_id", userId)
    .where(
      "l.logged_in_at",
      ">",
      new Date(Date.now() - LIFETIMES.trustedLocationMs),
    )
    .orderBy([
      { column: "l.logged_in_at", order: "desc" },
      { column: "l.session_id", order: "desc" },
    ])
    .select("s.ip_address", "s.user_agent", "s.session_state_id");

  const latest = new Map<string, Location & { revoked: boolean }>();
  for (const row of rows) {
    const key = JSON.stringify([row.ip_address, row.user_agent]);
    if (!latest.has(key)) {
      latest.set(key, {
        ipAddress: row.ip_address,
        userAgent: row.user_agent,
        revoked: row.session_state_id === SessionState.REVOKED,
      });
    }
  }
  return [...latest.values()].filter((l) => !l.revoked);
}

export async function loadSessionRecord(
  sessionId: number,
): Promise<SessionRecord | undefined> {
  const row = await db("session as s")
    .join(
      "session_states as st",
      "st.session_state_id",
      "s.session_state_id",
    )
    .leftJoin("session_logged_in as l", "l.session_id", "s.session_id")
    .where("s.session_id", sessionId)
    .first(
      "s.session_state_id",
      "st.is_valid",
      "s.expires_at",
      "s.ip_address",
      "s.user_agent",
      "l.user_id",
      "l.session_token_hash",
    );
  if (!row) return undefined;
  return {
    stateId: row.session_state_id,
    isValid: Boolean(row.is_valid),
    expiresAt: toDate(row.expires_at),
    ipAddress: row.ip_address,
    userAgent: row.user_agent,
    loggedIn: row.user_id === null ? undefined : {
      userId: row.user_id,
      tokenHash: new Uint8Array(row.session_token_hash),
    },
  };
}

/** Ends a session, unless it has already ended. */
export async function endSession(
  sessionId: number,
  state:
    | typeof SessionState.LOGGED_OUT_OR_EXPIRED
    | typeof SessionState.REVOKED = SessionState.LOGGED_OUT_OR_EXPIRED,
  trx: Knex = db,
): Promise<void> {
  await trx("session")
    .where({ session_id: sessionId })
    .whereNotIn("session_state_id", [
      SessionState.LOGGED_OUT_OR_EXPIRED,
      SessionState.REVOKED,
    ])
    .update({ session_state_id: state });
  await clearNonces(sessionId, trx);
}

/**
 * Moves a logged-in session which appeared somewhere new to NEEDS_2FA_EMAIL and
 * emails a code. Users who cannot receive one have to log in again.
 */
async function stepUp(
  sessionId: number,
  userId: number,
  location: Location,
): Promise<boolean> {
  if (!await db("user_by_email").where({ user_id: userId }).first()) {
    await endSession(sessionId);
    return false;
  }

  const emailId = await db.transaction(async (trx) => {
    const changed = await trx("session")
      .where({
        session_id: sessionId,
        session_state_id: SessionState.LOGGED_IN,
      })
      .update({ session_state_id: SessionState.NEEDS_2FA_EMAIL });
    // Another request got here first and has already sent the code
    if (changed !== 1) return undefined;

    try {
      return (await createTwostepRequest(trx, sessionId, userId, location))
        .emailId;
    } catch (e) {
      if (e instanceof RateLimited) return undefined;
      throw e;
    }
  });

  if (emailId !== undefined) await sendNow(emailId);
  return true;
}

/**
 * Evaluates the presented cookie and changes nothing. Pages which only ask
 * "is this person already logged in?" (the login and signup forms) use this,
 * so that being somewhere new cannot email a code before a password is typed.
 */
export async function readVerdict(
  sessionId: number,
  token: string,
  location: Location,
): Promise<{ record: SessionRecord | undefined; verdict: Verdict }> {
  const record = await loadSessionRecord(sessionId);
  const verdict = evaluateSession(record, {
    ...location,
    tokenHash: await sha256(token),
    trustedLocations: record?.loggedIn
      ? await trustedLocations(record.loggedIn.userId)
      : [],
  }, new Date());
  return { record, verdict };
}

/** Evaluates the presented cookie and applies any resulting state change. */
export async function checkSession(
  sessionId: number,
  token: string,
  location: Location,
): Promise<Verdict> {
  const { record, verdict } = await readVerdict(sessionId, token, location);

  if (verdict.kind === "invalid" && verdict.reason === "expired") {
    await endSession(sessionId);
  }
  if (
    verdict.kind === "needs_2fa" &&
    record?.stateId === SessionState.LOGGED_IN &&
    !await stepUp(sessionId, verdict.userId, location)
  ) {
    return { kind: "invalid", reason: "state" };
  }
  return verdict;
}

export async function loginHistory(userId: number) {
  const rows = await db("session_logged_in as l")
    .join("session as s", "s.session_id", "l.session_id")
    .where("l.user_id", userId)
    .orderBy("l.session_id", "desc")
    .limit(50)
    .select(
      "l.session_id",
      "l.logged_in_at",
      "s.ip_address",
      "s.user_agent",
      "s.session_state_id",
      "s.expires_at",
    );
  return rows.map((row) => ({
    sessionId: row.session_id as number,
    loggedInAt: toDate(row.logged_in_at),
    ipAddress: row.ip_address as string,
    userAgent: row.user_agent as string,
    active: toDate(row.expires_at) > new Date() &&
      (row.session_state_id === SessionState.LOGGED_IN ||
        row.session_state_id === SessionState.NEEDS_2FA_EMAIL),
  }));
}

export async function revokeSession(
  userId: number,
  sessionId: number,
): Promise<boolean> {
  return await db.transaction(async (trx) => {
    const query = trx("session_logged_in")
      .where({ user_id: userId, session_id: sessionId });
    if (isPostgres) query.forUpdate();
    if (!await query.first()) return false;

    // Revoking an ended session still removes trust in its location
    await trx("session").where({ session_id: sessionId })
      .update({ session_state_id: SessionState.REVOKED });
    await clearNonces(sessionId, trx);
    return true;
  });
}

// Two-step login =================================================

const codeHash = (sessionId: number, code: string) =>
  hmac(`twostep|${sessionId}|${code}`);

/** Creates the one two-step request a session may have, and queues its code. */
export async function createTwostepRequest(
  trx: Knex.Transaction,
  sessionId: number,
  userId: number,
  location: Location,
): Promise<{ emailId: number; expiresAt: Date }> {
  await advisoryLock(trx, `twostep:${userId}`);

  const outstanding = () =>
    trx("session_twostep_request as t")
      .join("email as e", "e.email_id", "t.email_id")
      .where("e.recipient_user_id", userId)
      .where("t.expires_at", ">", new Date());

  if (await countRows(outstanding()) >= LIMITS.twostepCodesPerUser) {
    const next = await outstanding().orderBy("t.expires_at")
      .first("t.expires_at");
    throw new RateLimited(next && toDate(next.expires_at));
  }

  const code = randomCode();
  const expiresAt = fromNow(LIFETIMES.codeMs);
  const [{ email_id }] = await trx("email").insert({
    message_content: queued(messages.suspiciousLogin({
      code,
      userAgent: location.userAgent || "an unknown browser",
      ipAddress: location.ipAddress,
    })),
    sender_user_id: null,
    recipient_user_id: userId,
  }).returning("email_id");
  await trx("session_twostep_request").insert({
    approval_code_hash: await codeHash(sessionId, code),
    session_id: sessionId,
    expires_at: expiresAt,
    email_id,
  });
  return { emailId: email_id, expiresAt };
}

/**
 * Finishes a two-step login. A first login authenticates the waiting session.
 * A mid-session check issues a new session, so that history keeps the original
 * location of the old one.
 */
export async function completeTwostep(
  sessionId: number,
  input: string,
  location: Location,
): Promise<{ sessionId: number; token: string }> {
  return await db.transaction(async (trx) => {
    const sessionQuery = trx("session").where({ session_id: sessionId });
    if (isPostgres) sessionQuery.forUpdate();
    const session = await sessionQuery.first();
    const request = await trx("session_twostep_request as t")
      .join("email as e", "e.email_id", "t.email_id")
      .where("t.session_id", sessionId)
      .where("t.expires_at", ">", new Date())
      .first(
        "t.twostep_request_id",
        "t.approval_code_hash",
        "e.recipient_user_id",
      );

    if (
      !session || !request ||
      session.session_state_id !== SessionState.NEEDS_2FA_EMAIL ||
      toDate(session.expires_at) <= new Date()
    ) {
      throw new AppError(
        copy.incorrectCode,
      );
    }

    const matches = constantTimeEqual(
      new Uint8Array(request.approval_code_hash),
      await codeHash(sessionId, normalizeCode(input)),
    );
    if (!matches) throw new AppError(copy.incorrectCode);

    await trx("session_twostep_request")
      .where({ twostep_request_id: request.twostep_request_id })
      .update({ expires_at: new Date() });

    const history = await trx("session_logged_in")
      .where({ session_id: sessionId }).first();

    if (!history) {
      if (session.ip_address !== location.ipAddress) {
        throw new AppError(copy.incorrectCode);
      }
      const token = await authenticateSession(trx, {
        sessionId,
        userId: request.recipient_user_id,
        userAgent: location.userAgent,
        expiresAt: fromNow(LIFETIMES.loggedInSessionMs),
        loggedInAt: new Date(),
      });
      return { sessionId, token };
    }

    const [{ session_id }] = await trx("session").insert({
      // Not valid until authenticateSession has written the login row
      session_state_id: SessionState.NEEDS_2FA_EMAIL,
      ip_address: location.ipAddress,
      user_agent: location.userAgent,
      expires_at: session.expires_at,
    }).returning("session_id");
    const token = await authenticateSession(trx, {
      sessionId: session_id,
      userId: history.user_id,
      userAgent: location.userAgent,
      expiresAt: toDate(session.expires_at),
      loggedInAt: toDate(history.logged_in_at),
    });
    await endSession(sessionId, SessionState.LOGGED_OUT_OR_EXPIRED, trx);
    return { sessionId: session_id, token };
  });
}
