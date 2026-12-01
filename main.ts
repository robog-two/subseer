import { Hono } from "@hono/hono";
import { csrf } from "@hono/hono/csrf";
import { serveStatic } from "@hono/hono/deno";
import { showRoutes } from "@hono/hono/dev";
import { HTTPException } from "@hono/hono/http-exception";
import { logger } from "@hono/hono/logger";
import { secureHeaders } from "@hono/hono/secure-headers";
import { trimTrailingSlash } from "@hono/hono/trailing-slash";
import { sessionSecret } from "./cryptography.ts";
import { db, runMigrations } from "./database/knex.ts";
import { getTransport, sendPending } from "./email.ts";
import {
  addHeadHTML,
  type AppEnv,
  notice,
  upgradeHTTPS,
} from "./middlewares.ts";
import accountRoutes, {
  pageRoutes,
  twoStepRoutes,
  verifyEmailRoutes,
} from "./routes/account.ts";
import homepageRoutes from "./routes/homepage.ts";
import householdRoutes, { removeUnclaimedAccess } from "./routes/household.ts";
import householdStaticRoutes from "./routes/household_static.ts";
import keychainRoutes from "./routes/keychain.ts";
import { AppError, RateLimited, SessionState } from "./sessions.ts";

/** Hourly housekeeping. Invites, emails and login history are kept. */
export async function cleanup(): Promise<void> {
  const now = new Date();

  await db.transaction(async (trx) => {
    // Copies made for invites which expired without an answer
    await removeUnclaimedAccess(trx);

    for (
      const table of [
        "email_verify_request",
        "session_twostep_request",
      ] as const
    ) {
      const expired = () =>
        trx(table).select("email_id").where("expires_at", "<=", now);
      // Without its request an unsent code would look like any other message
      await trx("email").whereNull("sent_at").whereIn("email_id", expired())
        .update({ message_content: "" });
      await trx(table).where("expires_at", "<=", now).del();
    }

    const expiredSessions = () =>
      trx("session").select("session_id").where("expires_at", "<=", now);
    const logins = () => trx("session_logged_in").select("session_id");

    await trx("session")
      .whereIn("session_id", logins())
      .where("expires_at", "<=", now)
      .whereIn("session_state_id", [
        SessionState.LOGGED_IN,
        SessionState.NEEDS_2FA_EMAIL,
      ])
      .update({ session_state_id: SessionState.LOGGED_OUT_OR_EXPIRED });
    await trx("session_login_nonce")
      .whereIn("session_id", expiredSessions())
      .del();
    // Expired sessions which never logged in (cascades to their requests)
    await trx("session")
      .where("expires_at", "<=", now)
      .whereNotIn("session_id", logins())
      .del();
  });
}

const app = new Hono<AppEnv>();

// Various browser security/logging middleware
app.use(secureHeaders({
  contentSecurityPolicy: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    styleSrc: ["'self'"],
  },
}));

app.use(trimTrailingSlash());

app.use(logger());

// Upgrade to HTTPS (unless on localhost)
app.use(upgradeHTTPS(["0.0.0.0", "127.0.0.1", "localhost"]));

app.use(csrf());

// Very basic template that adds some default <head> tags to all pages
app.use(addHeadHTML());

// Static file serving
app.use(
  "*",
  serveStatic({
    root: "static/",
    rewriteRequestPath: (
      path,
    ) =>
      path.includes(".")
        ? path
        : (path == "/" ? "/index.html" : `${path}.html`),
  }),
);

// All routes go here =============================================

app.route("/api/account", accountRoutes);
app.route("/api/two-step", twoStepRoutes);
app.route("/api/verify-email", verifyEmailRoutes);
app.route("/", pageRoutes);
app.route("/api/homepage", homepageRoutes);
app.route("/api/household", householdRoutes);
app.route("/api/keychain", keychainRoutes);
app.route("/household", householdStaticRoutes);

// End API routes =================================================

app.notFound((c) => c.html(notice("Page not found."), 404));

app.onError((error, c) => {
  if (error instanceof AppError) {
    if (error instanceof RateLimited && error.retryAfterSeconds) {
      c.header("Retry-After", String(error.retryAfterSeconds));
    }
    return c.html(notice(error.message), error.status);
  }
  if (error instanceof HTTPException) return error.getResponse();
  console.error(error);
  return c.html(notice("Something went wrong. Please try again."), 500);
});

export default app;

// Only when run directly, so that tests can import the app
if (import.meta.main) {
  // Fail at startup, not at the first login, if settings are missing
  sessionSecret();
  getTransport();

  // Run db migrations if not already applied
  await runMigrations();

  Deno.cron("send-queued-email", "* * * * *", async () => {
    try {
      await sendPending();
    } catch (error) {
      console.error("Failed to send queued email:", error);
    }
  });

  // Clean up expired sessions and requests every hour
  Deno.cron("cleanup-expired", "0 * * * *", async () => {
    try {
      await cleanup();
    } catch (error) {
      console.error("Failed to clean up expired rows:", error);
    }
  });

  showRoutes(app, {
    verbose: true,
  });

  // Serve the app!
  Deno.serve(app.fetch);
}
