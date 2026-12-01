import { Hono } from "@hono/hono";
import { html } from "@hono/hono/html";
import type { Knex } from "knex";
import {
  constantTimeEqual,
  derivedCode,
  generateAccountSecrets,
  loginAs,
  LoginFailed,
  normalizeCode,
  normalizeEmail,
  reencryptPrivateKey,
} from "../cryptography.ts";
import {
  advisoryLock,
  countRows,
  db,
  type EmailVerifyRequestRow,
  toDate,
} from "../database/knex.ts";
import { maskAddress, messages, queued, sendNow } from "../email.ts";
import {
  type AppEnv,
  clearLoginCookie,
  clearSessionCookie,
  confirmationNonce,
  currentLoginSession,
  formatDate,
  formFields,
  getLocation,
  goTo,
  heldSession,
  loginFormNonce,
  notice,
  page,
  parseId,
  requireSession,
  requireUser,
  sessionVerdict,
  setSessionCookie,
  twostepSessionId,
} from "../middlewares.ts";
import {
  AppError,
  authenticateSession,
  clearNonces,
  completeTwostep,
  consumeNonce,
  copy,
  createTwostepRequest,
  endSession,
  fromNow,
  LIFETIMES,
  LIMITS,
  type Location,
  loginHistory,
  RateLimited,
  revokeSession,
  sameLocation,
  SessionState,
  trustedLocations,
} from "../sessions.ts";

// Password login =================================================

export type LoginOutcome =
  | { kind: "logged_in"; token: string; verified: boolean }
  | { kind: "needs_2fa" };

/**
 * Checks a password for a login session whose nonce has already been spent.
 * Throws when the password is wrong.
 */
export async function passwordLogin(
  sessionId: number,
  identifier: string,
  password: string,
  location: Location,
): Promise<LoginOutcome> {
  const { userId } = await loginAs({ identifier, password });

  const verified = Boolean(
    await db("user_by_email").where({ user_id: userId }).first(),
  );
  // Without a verified address there is nowhere to send a code, so these
  // users go straight to the verification page
  const trusted = !verified ||
    (await trustedLocations(userId)).some((l) => sameLocation(l, location));

  if (trusted) {
    const token = await db.transaction((trx) =>
      authenticateSession(trx, {
        sessionId,
        userId,
        userAgent: location.userAgent,
        expiresAt: fromNow(LIFETIMES.loggedInSessionMs),
        loggedInAt: new Date(),
      })
    );
    return { kind: "logged_in", token, verified };
  }

  const emailId = await db.transaction(async (trx) => {
    const request = await createTwostepRequest(
      trx,
      sessionId,
      userId,
      location,
    );
    await trx("session").where({ session_id: sessionId }).update({
      session_state_id: SessionState.NEEDS_2FA_EMAIL,
      user_agent: location.userAgent,
      expires_at: request.expiresAt,
    });
    await clearNonces(sessionId, trx);
    return request.emailId;
  });
  await sendNow(emailId);
  return { kind: "needs_2fa" };
}

// Email verification =============================================

export function isEmailAddress(value: string): boolean {
  return value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

/** The code is derived from the request, so it does not need to be stored. */
const codeFor = (r: Omit<EmailVerifyRequestRow, "email_id">) =>
  derivedCode(
    [
      "verify",
      r.verify_request_id,
      r.user_id,
      r.email_address,
      toDate(r.expires_at).getTime(),
    ].join("|"),
  );

/** Queues a code for `address`, which must already be normalized. */
export async function createVerifyRequest(
  trx: Knex.Transaction,
  userId: number,
  address: string,
): Promise<number> {
  await advisoryLock(trx, `verify-user:${userId}`);
  await advisoryLock(trx, `verify-address:${address}`);

  for (
    const [column, value, limit] of [
      ["user_id", userId, LIMITS.verifyCodesPerUser],
      ["email_address", address, LIMITS.verifyCodesPerAddress],
    ] as const
  ) {
    const outstanding = () =>
      trx("email_verify_request")
        .where(column, value)
        .where("expires_at", ">", new Date());
    if (await countRows(outstanding()) >= limit) {
      const next = await outstanding().orderBy("expires_at").first();
      throw new RateLimited(next && toDate(next.expires_at));
    }
  }

  const [{ email_id }] = await trx("email").insert({
    message_content: "",
    sender_user_id: null,
    recipient_user_id: userId,
  }).returning("email_id");
  const request = {
    user_id: userId,
    email_address: address,
    expires_at: fromNow(LIFETIMES.codeMs),
  };
  const [{ verify_request_id }] = await trx("email_verify_request")
    .insert({ ...request, email_id }).returning("verify_request_id");
  const code = await codeFor({ ...request, verify_request_id });
  await trx("email").where({ email_id }).update({
    message_content: queued(
      messages.verifyEmail({
        username: (await trx("user_by_username").where({ user_id: userId })
          .first())?.username ?? "",
        code,
      }),
    ),
  });
  return email_id;
}

export async function startVerification(
  userId: number,
  address: string,
): Promise<void> {
  const emailId = await db.transaction((trx) =>
    createVerifyRequest(trx, userId, address)
  );
  await sendNow(emailId);
}

/** The newest unexpired request, which is the only one whose code works. */
export async function pendingVerification(
  userId: number,
  trx: Knex = db,
): Promise<EmailVerifyRequestRow | undefined> {
  return await trx("email_verify_request")
    .where("user_id", userId)
    .where("expires_at", ">", new Date())
    .orderBy("verify_request_id", "desc")
    .first();
}

export async function confirmVerification(
  userId: number,
  input: string,
): Promise<void> {
  await db.transaction(async (trx) => {
    await advisoryLock(trx, `verify-user:${userId}`);
    const request = await pendingVerification(userId, trx);
    if (!request) {
      throw new AppError(copy.incorrectCode);
    }

    const encoder = new TextEncoder();
    if (
      !constantTimeEqual(
        encoder.encode(await codeFor(request)),
        encoder.encode(normalizeCode(input)),
      )
    ) {
      throw new AppError(copy.incorrectCode);
    }

    await advisoryLock(trx, `verify-address:${request.email_address}`);
    const owner = await trx("user_by_email")
      .where({ email_address: request.email_address }).first();
    if (owner && owner.user_id !== userId) {
      throw new AppError(
        "That email address cannot be used. Please try a different one.",
      );
    }

    await trx("user_by_email").where({ user_id: userId }).del();
    await trx("user_by_email").insert({
      user_id: userId,
      email_address: request.email_address,
    });
    await trx("email_verify_request")
      .where("user_id", userId)
      .where("expires_at", ">", new Date())
      .update({ expires_at: new Date() });
  });
}

// Markup =========================================================

export const loginForm = (nonce: number, message?: string) =>
  html`
    <form class="login-form" hx-post="/api/account/login" hx-swap="outerHTML">
      ${notice(message)}
      <label for="username">Username or email</label>
      <input type="text" id="username" name="username" autocomplete="username"
        required>
      <label for="password">Password</label>
      <input type="password" id="password" name="password"
        autocomplete="current-password" required>
      <input type="hidden" name="nonce" value="${nonce}">
      <button type="submit">Login</button>
    </form>
  `;

export const signupForm = (
  nonce: number,
  message?: string,
  values: { username?: string; email?: string } = {},
) =>
  html`
    <form class="login-form" hx-put="/api/account/signup" hx-swap="outerHTML">
      ${notice(message)}
      <label for="username">Username</label>
      <input type="text" id="username" name="username" minlength="3"
        maxlength="128" autocomplete="username" value="${values.username ?? ""}"
        required>
      <label for="email">Email</label>
      <input type="email" id="email" name="email" maxlength="254"
        autocomplete="email" value="${values.email ?? ""}" required>
      <label for="password">Password</label>
      <input type="password" id="password" name="password" minlength="8"
        maxlength="512" autocomplete="new-password" required>
      <input type="hidden" name="nonce" value="${nonce}">
      <button type="submit">Create Account</button>
    </form>
  `;

// Account routes, mounted at /api/account ========================

const app = new Hono<AppEnv>();

/** Spends the nonce submitted with a login or signup form. */
async function spendLoginNonce(
  c: Parameters<typeof currentLoginSession>[0],
  nonce: string,
): Promise<number | undefined> {
  const session = await currentLoginSession(c);
  return session?.stateId === SessionState.LOGIN_NONCE &&
      await consumeNonce(session.sessionId, nonce)
    ? session.sessionId
    : undefined;
}

app.get("/signup", async (c) => {
  if ((await sessionVerdict(c))?.kind === "valid") {
    return goTo(c, "/homepage");
  }
  return c.html(signupForm(await loginFormNonce(c)));
});

app.put(
  "/signup",
  formFields("username", "email", "password", "nonce"),
  async (c) => {
    const { username, password, nonce, ...rest } = c.req.valid("form");
    const email = normalizeEmail(rest.email);
    const retry = async (message: string) =>
      c.html(
        signupForm(await loginFormNonce(c), message, { username, email }),
        422,
      );

    if (await spendLoginNonce(c, nonce) === undefined) {
      return retry(copy.loginFormExpired);
    }
    if (
      username.length < 3 || username.length > 128 || username.includes("@")
    ) {
      return retry(
        copy.usernameRules,
      );
    }
    if (password.length < 8 || password.length > 512) {
      return retry(copy.passwordRules);
    }
    if (!isEmailAddress(email)) {
      return retry(
        copy.retypeEmail,
      );
    }

    const secrets = await generateAccountSecrets(password);
    let emailId: number | undefined;
    try {
      emailId = await db.transaction(async (trx) => {
        const [{ user_id }] = await trx("user").insert(secrets)
          .returning("user_id");
        await trx("user_by_username").insert({ username, user_id });
        try {
          return await createVerifyRequest(trx, user_id, email);
        } catch (e) {
          // The account still works; a code can be requested after login
          if (e instanceof RateLimited) return undefined;
          throw e;
        }
      });
    } catch (e) {
      console.log(e);
      return retry(
        copy.usernameRules,
      );
    }
    if (emailId !== undefined) await sendNow(emailId);

    return c.html(html`
      <p>
        Signup success! Next, you'll need to <a href="/login">login</a> with
        those same credentials.
      </p>
    `);
  },
);

// "GET" returns the login form
app.get("/login", async (c) => {
  // Coming back here is how a login waiting for a code is given up on
  const waiting = await twostepSessionId(c);
  if (waiting !== undefined) {
    await endSession(waiting);
    clearSessionCookie(c);
    clearLoginCookie(c);
  }

  const verdict = await sessionVerdict(c);
  if (verdict?.kind === "valid") return goTo(c, "/homepage");
  return c.html(loginForm(await loginFormNonce(c)));
});

app.post(
  "/login",
  formFields("username", "password", "nonce"),
  async (c) => {
    const { username, password, nonce } = c.req.valid("form");
    const retry = async (message: string) =>
      c.html(loginForm(await loginFormNonce(c), message), 422);

    // Checked first, so that replayed requests cost nothing
    const sessionId = await spendLoginNonce(c, nonce);
    if (sessionId === undefined) {
      return retry(copy.loginFormExpired);
    }

    let outcome;
    try {
      outcome = await passwordLogin(
        sessionId,
        username,
        password,
        getLocation(c),
      );
    } catch (e) {
      if (!(e instanceof LoginFailed)) throw e;
      return retry("Unable to login. Please double check your details.");
    }

    if (outcome.kind === "needs_2fa") {
      clearSessionCookie(c);
      return goTo(c, await twostepUrl(sessionId));
    }
    setSessionCookie(c, sessionId, outcome.token);
    clearLoginCookie(c);
    return goTo(c, outcome.verified ? "/homepage" : "/verify-email");
  },
);

app.get("/logout", async (c) => {
  // Only a holder of the session's token may end it
  const held = await heldSession(c);
  if (held) await endSession(held.sessionId);
  const pending = await currentLoginSession(c);
  if (pending) await endSession(pending.sessionId);

  clearSessionCookie(c);
  clearLoginCookie(c);
  return c.html(html`
    <p>You have been logged out and may <a href="/login">login again.</a></p>
  `);
});

app.get("/details", ...requireUser, async (c) => {
  const { userId, sessionId } = c.get("auth");
  const email = await db("user_by_email").where({ user_id: userId }).first();
  const history = await loginHistory(userId);

  return c.html(html`
    <fieldset>
      <legend>Email</legend>
      <p>${email?.email_address}</p>
      <a href="/verify-email?change=1">Change email</a>
    </fieldset>
    <fieldset>
      <legend>Password</legend>
      <a href="/password">Change password</a>
    </fieldset>
    <fieldset>
      <legend>Login history</legend>
      <table class="data-table">
        <thead>
          <tr>
            <th>When</th>
            <th>IP address</th>
            <th>Browser</th>
            <th>Session</th>
          </tr>
        </thead>
        <tbody>
          ${history.map((entry) =>
            html`
              <tr>
                <td>${formatDate(entry.loggedInAt)}</td>
                <td>${entry.ipAddress}</td>
                <td>${entry.userAgent}</td>
                <td>
                  ${entry.sessionId === sessionId ? "This one" : ""}
                  ${entry.active ? "" : "Ended"}
                  <button type="button"
                    hx-post="/api/account/sessions/${entry.sessionId}/revoke"
                    hx-target="#account-details"
                    hx-confirm="Revoke session? You will need to login again on that device.">
                    Revoke
                  </button>
                </td>
              </tr>
            `
          )}
        </tbody>
      </table>
    </fieldset>
  `);
});

async function changePasswordForm(sessionId: number, message?: string) {
  return html`
    <form class="login-form" hx-post="/api/account/password"
      hx-target="#password-container">
      ${notice(message)}
      <label for="current">Current password</label>
      <input type="password" id="current" name="current"
        autocomplete="current-password" required>
      <label for="next">New password</label>
      <input type="password" id="next" name="next" minlength="8"
        maxlength="512" autocomplete="new-password" required>
      <label for="confirm">Confirm new password</label>
      <input type="password" id="confirm" name="confirm" minlength="8"
        maxlength="512" autocomplete="new-password" required>
      <input type="hidden" name="nonce"
        value="${await confirmationNonce(sessionId)}">
      <button type="submit">Change password</button>
    </form>
  `;
}

app.post(
  "/password",
  ...requireUser,
  formFields("current", "next", "confirm", "nonce"),
  async (c) => {
    const { userId, sessionId } = c.get("auth");
    const { current, next, confirm, nonce } = c.req.valid("form");
    const retry = async (message: string) =>
      c.html(await changePasswordForm(sessionId, message), 422);

    // Before the nonce is spent, so that typing mistakes do not count
    if (next.length < 8 || next.length > 512) return retry(copy.passwordRules);
    if (next !== confirm) return retry("The new passwords do not match.");

    if (!await consumeNonce(sessionId, nonce)) {
      return retry(copy.promptExpired);
    }
    let privateKey: CryptoKey;
    try {
      ({ privateKey } = await loginAs({ userId, password: current }));
    } catch (e) {
      if (!(e instanceof LoginFailed)) throw e;
      return retry(copy.wrongPassword);
    }

    const secrets = await reencryptPrivateKey(privateKey, next);
    await db.transaction(async (trx) => {
      await trx("user").where({ user_id: userId }).update(secrets);
      // Anyone else using this account, including a thief, is logged out
      await trx("session")
        .whereIn(
          "session_id",
          trx("session_logged_in").select("session_id")
            .where({ user_id: userId }),
        )
        .whereNot({ session_id: sessionId })
        .whereIn("session_state_id", [
          SessionState.LOGGED_IN,
          SessionState.NEEDS_2FA_EMAIL,
        ])
        .update({ session_state_id: SessionState.LOGGED_OUT_OR_EXPIRED });
    });
    await clearNonces(sessionId);

    return c.html(html`
      <p>Your password has been changed. Other devices have been logged out.</p>
    `);
  },
);

app.post("/sessions/:sessionId/revoke", ...requireUser, async (c) => {
  const { userId, sessionId } = c.get("auth");
  const target = parseId(c.req.param("sessionId"));
  if (!await revokeSession(userId, target)) return c.notFound();
  if (target === sessionId) {
    clearSessionCookie(c);
    return goTo(c, "/login");
  }
  c.header("HX-Trigger", "sessionsChanged");
  return c.html(`<p>Session revoked.</p>`);
});

// Pages which are redirected to, with what they show in the URL ==========

export const pageRoutes = new Hono<AppEnv>();

async function twostepAddress(sessionId: number): Promise<string> {
  const row = await db("user_by_email as u")
    .join("email as e", "e.recipient_user_id", "u.user_id")
    .join("session_twostep_request as t", "t.email_id", "e.email_id")
    .where("t.session_id", sessionId)
    .first("u.email_address");
  return row?.email_address ?? "";
}

/** Where to send someone whose login is waiting for a code. */
async function twostepUrl(sessionId: number): Promise<string> {
  const address = await twostepAddress(sessionId);
  return address
    ? `/two-step?to=${encodeURIComponent(maskAddress(address))}`
    : "/two-step";
}

async function twostepForm(sessionId: number, message?: string) {
  const request = await db("session_twostep_request")
    .where({ session_id: sessionId })
    .where("expires_at", ">", new Date())
    .first();
  const address = await twostepAddress(sessionId);

  return html`
    ${notice(message)} ${request
      ? html`
        <form class="login-form" hx-post="/api/two-step"
          hx-target="#two-step-container">
          <p>Please enter the code sent to ${maskAddress(address)}.</p>
          <label for="code">Code</label>
          <input type="text" id="code" name="code" autocomplete="one-time-code"
            required>
          <button type="submit">Continue</button>
        </form>
      `
      : html`
        <p>${copy.incorrectCode}</p>
      `}
    <a href="/login">Cancel</a>
  `;
}

pageRoutes.get("/two-step", async (c) => {
  const sessionId = await twostepSessionId(c);
  if (sessionId === undefined) return c.redirect("/login");

  // The address in the URL is only ever the real one
  const address = await twostepAddress(sessionId);
  if (c.req.query("to") !== (address ? maskAddress(address) : undefined)) {
    return c.redirect(await twostepUrl(sessionId));
  }
  return c.html(page(
    "SubSeer - Confirm Login",
    "Confirm Login",
    html`<div id="two-step-container">${await twostepForm(sessionId)}</div>`,
  ));
});

const addressForm = (address: string, message?: string) =>
  html`
    <form class="login-form" hx-post="/api/verify-email/start"
      hx-target="#verify-container">
      ${notice(message)}
      <p>
        Please enter an email to receive notifications about your account, such
        as household invitations or security notices. There will be no
        marketing or newsletters.
      </p>
      <label for="email">Email</label>
      <input type="email" id="email" name="email" maxlength="254"
        autocomplete="email" value="${address}" required>
      <button type="submit">Send code to my email</button>
    </form>
  `;

const codeForm = (address: string, message?: string) =>
  html`
    <form class="login-form" hx-post="/api/verify-email/confirm"
      hx-target="#verify-container">
      ${notice(message)}
      <p>Please enter the code sent to ${maskAddress(address)}.</p>
      <label for="code">Code</label>
      <input type="text" id="code" name="code" autocomplete="one-time-code"
        required>
      <button type="submit">Check</button>
    </form>
    <a href="/verify-email?change=1">Change email</a>
  `;

const verifyCodeUrl = (address: string) =>
  `/verify-email/code?to=${encodeURIComponent(maskAddress(address))}`;

pageRoutes.get("/verify-email", requireSession, async (c) => {
  const { userId } = c.get("auth");
  const pending = await pendingVerification(userId);
  if (pending && !c.req.query("change")) {
    return c.redirect(verifyCodeUrl(pending.email_address));
  }
  const verified = await db("user_by_email").where({ user_id: userId }).first();
  return c.html(page(
    "SubSeer - Verify Email",
    "Verify Email",
    html`
      <div id="verify-container">${addressForm(
        pending?.email_address ?? verified?.email_address ?? "",
      )}</div>
      <p><a href="/logout">Log out</a></p>
    `,
  ));
});

pageRoutes.get("/verify-email/code", requireSession, async (c) => {
  const pending = await pendingVerification(c.get("auth").userId);
  if (!pending) return c.redirect("/verify-email");

  // The address in the URL is only ever the real one
  if (c.req.query("to") !== maskAddress(pending.email_address)) {
    return c.redirect(verifyCodeUrl(pending.email_address));
  }
  return c.html(page(
    "SubSeer - Verify Email",
    "Verify Email",
    html`
      <div id="verify-container">${codeForm(pending.email_address)}</div>
      <p><a href="/logout">Log out</a></p>
    `,
  ));
});

pageRoutes.get("/password", ...requireUser, async (c) =>
  c.html(page(
    "SubSeer - Change Password",
    "Change Password",
    html`
      <p><a href="/account">Back to account page</a></p>
      <div id="password-container">${await changePasswordForm(
        c.get("auth").sessionId,
      )}</div>
    `,
  )));

// Mounted at /api/two-step =======================================

export const twoStepRoutes = new Hono<AppEnv>();

twoStepRoutes.post("/", formFields("code"), async (c) => {
  const sessionId = await twostepSessionId(c);
  if (sessionId === undefined) return goTo(c, "/login");

  try {
    const result = await completeTwostep(
      sessionId,
      c.req.valid("form").code,
      getLocation(c),
    );
    setSessionCookie(c, result.sessionId, result.token);
    clearLoginCookie(c);
    return goTo(c, "/homepage");
  } catch (e) {
    if (!(e instanceof AppError)) throw e;
    return c.html(await twostepForm(sessionId, e.message), 422);
  }
});

// Mounted at /api/verify-email ===================================

export const verifyEmailRoutes = new Hono<AppEnv>();
verifyEmailRoutes.use(requireSession);

verifyEmailRoutes.post("/start", formFields("email"), async (c) => {
  const { userId } = c.get("auth");
  const address = normalizeEmail(c.req.valid("form").email);
  if (!isEmailAddress(address)) {
    return c.html(addressForm(address, copy.retypeEmail), 422);
  }
  try {
    await startVerification(userId, address);
  } catch (e) {
    if (!(e instanceof AppError)) throw e;
    if (e instanceof RateLimited && e.retryAfterSeconds) {
      c.header("Retry-After", String(e.retryAfterSeconds));
    }
    const pending = await pendingVerification(userId);
    return c.html(
      pending
        ? codeForm(pending.email_address, e.message)
        : addressForm(address, e.message),
      e.status,
    );
  }
  return goTo(c, verifyCodeUrl(address));
});

verifyEmailRoutes.post("/confirm", formFields("code"), async (c) => {
  const { userId } = c.get("auth");
  try {
    await confirmVerification(userId, c.req.valid("form").code);
  } catch (e) {
    if (!(e instanceof AppError)) throw e;
    const pending = await pendingVerification(userId);
    return c.html(
      pending
        ? codeForm(pending.email_address, e.message)
        : addressForm("", e.message),
      e.status,
    );
  }
  return goTo(c, "/homepage");
});

export default app;
