import { getBinding, getEnv, isTest, isWorkers } from "./crosscompat.ts";
import { db, isPostgres } from "./database/knex.ts";

/**
 * Chosen by EMAIL_TRANSPORT when set: "ses", "cloudflare" or "console" (which
 * prints mail instead of sending it, and is always used for IS_TEST=1).
 * Otherwise SES is used if AWS_ACCESS_KEY_ID is set, then the Cloudflare Email
 * Service binding on Workers. Anywhere else SES is assumed, and fails at
 * startup if it is not configured.
 */
const emailTransportName = () =>
  isTest ? "console" : getEnv("EMAIL_TRANSPORT") ||
    (getEnv("AWS_ACCESS_KEY_ID") ? "ses" : isWorkers ? "cloudflare" : "ses");
const emailFrom = () => getEnv("EMAIL_FROM") || undefined;

/** Used for links in messages. */
export const appBaseUrl = () =>
  getEnv("APP_BASE_URL") || "http://localhost:8000";

export type Message = {
  to: string;
  subject: string;
  text: string;
  html: string;
};
export interface EmailTransport {
  send(message: Message): Promise<void>;
}

/**
 * What is stored in `email.message_content`. The template may use **bold**,
 * [links](url) and {placeholders}. Values are filled in afterwards and are
 * never read as markup, so a username cannot add formatting or links.
 */
export type Template = {
  subject: string;
  template: string;
  values: Record<string, string>;
};

export const queued = (message: Template) => JSON.stringify(message);

const escapeHtml = (text: string) =>
  text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const fill = (text: string, values: Record<string, string>, safe: boolean) =>
  text.replace(/\{(\w+)\}/g, (whole, name) => {
    const value = values[name];
    if (value === undefined) return whole;
    return safe ? escapeHtml(value) : value;
  });

export function render(stored: string): Omit<Message, "to"> {
  let message: Template;
  try {
    message = JSON.parse(stored);
  } catch (_) {
    return {
      subject: "SubSeer",
      text: stored,
      html: escapeHtml(stored).replace(/\n/g, "<br>"),
    };
  }
  const { subject, template, values } = message;

  const text = fill(
    template
      .replace(/\*\*(.+?)\*\*/g, "$1")
      .replace(/\[([^\]]+)\]\(([^)]+)\)/g, "$1: $2"),
    values,
    false,
  );
  const html = fill(
    escapeHtml(template)
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/\[([^\]]+)\]\(([^)]+)\)/g, '<a href="$2">$1</a>')
      .replace(/^( +)/gm, (spaces) => "&nbsp;".repeat(spaces.length))
      .replace(/\n/g, "<br>\n"),
    values,
    true,
  );
  return { subject: fill(subject, values, false), text, html };
}

/** "abc...@example.com": enough to recognize an address, not to learn it. */
export function maskAddress(address: string): string {
  const [local, domain] = address.split("@");
  return `${local.slice(0, 3)}...@${domain}`;
}

const SIGNATURE = `Very best,
  Sam Knight
  sam@robog.net`;

export const messages = {
  verifyEmail: (v: { username: string; code: string }): Template => ({
    subject: "SubSeer / Email Verification",
    template: `Hi {username}!

Thank you for checking out my project. To create an account, you'll need to verify your email with this code: 
**{code}**
You have 10 minutes before it expires.

If you need any help or have any questions, don't hesitate to reach out.

Thanks,
  Sam Knight
  sam@robog.net`,
    values: v,
  }),
  suspiciousLogin: (
    v: { code: string; userAgent: string; ipAddress: string },
  ): Template => ({
    subject: "SubSeer / Confirm Suspicious Login",
    template: `Hello there!

You may be getting this email because you tried to access your passwords in SubSeer from a new location, device, or browser.

If this is you, please log in with this code:
**{code}**
You have 10 minutes before it expires.

We saw this request from:
{userAgent}
{ipAddress}

If that seems suspicious and you did not request it, please change your password as soon as possible.
If you need further assistance, don't hesitate to reach out.

${SIGNATURE}`,
    values: v,
  }),
  invite: (
    v: { username: string; sender: string; household: string },
  ): Template => ({
    subject: "SubSeer / Passwords Shared With You",
    template: `Hi {username},

{sender} invited you to join {household} on SubSeer. If you accept this invite, you will be given access to the household and all of the accounts within it. If you do not wish to accept, simply ignore the invitation and it will expire within 3 days.
[Accept invitation.]({appBaseUrl}/homepage)

If you have any further questions, don't hesitate to reach out.

${SIGNATURE}`,
    values: { ...v, appBaseUrl: appBaseUrl() },
  }),
};
const BATCH_SIZE = 25;

/** Amazon SES. Credentials and region are read from the AWS_* variables, or else the SDK's usual sources. */
function sesTransport(): EmailTransport {
  const from = emailFrom();
  if (!from) throw new Error("EMAIL_FROM must be set to send email");
  // Loaded on first use, so that other transports do not pay for the SDK
  const loaded = import("@aws-sdk/client-sesv2").then((ses) => ({
    ...ses,
    client: new ses.SESv2Client({
      region: getEnv("AWS_REGION"),
      // Without these the SDK looks in process.env, which Workers do not have
      credentials: getEnv("AWS_ACCESS_KEY_ID")
        ? {
          accessKeyId: getEnv("AWS_ACCESS_KEY_ID")!,
          secretAccessKey: getEnv("AWS_SECRET_ACCESS_KEY") ?? "",
          sessionToken: getEnv("AWS_SESSION_TOKEN"),
        }
        : undefined,
    }),
  }));
  return {
    async send({ to, subject, text, html }) {
      const { client, SendEmailCommand } = await loaded;
      await client.send(
        new SendEmailCommand({
          FromEmailAddress: from,
          Destination: { ToAddresses: [to] },
          Content: {
            Simple: {
              Subject: { Data: subject },
              Body: { Text: { Data: text }, Html: { Data: html } },
            },
          },
        }),
      );
    },
  };
}

/**
 * Cloudflare Email Service, through a `send_email` binding named EMAIL.
 * https://developers.cloudflare.com/email-service/get-started/send-emails/
 */
function cloudflareTransport(): EmailTransport {
  const from = emailFrom();
  if (!from) throw new Error("EMAIL_FROM must be set to send email");
  const binding = getBinding<
    { send(message: Record<string, string>): Promise<unknown> }
  >("EMAIL");
  if (!binding) throw new Error('The email binding "EMAIL" is not configured');
  return {
    async send({ to, subject, text, html }) {
      await binding.send({ to, from, subject, text, html });
    },
  };
}

/** For local development only: prints codes where anyone can read them. */
const consoleTransport: EmailTransport = {
  send({ to, subject, text }) {
    console.log(`[email] to=${to} subject=${subject}\n${text}`);
    return Promise.resolve();
  },
};

let transport: EmailTransport | undefined;

export function getTransport(): EmailTransport {
  const name = emailTransportName();
  transport ??= name === "console"
    ? consoleTransport
    : name === "cloudflare"
    ? cloudflareTransport()
    : sesTransport();
  return transport;
}

export function setTransport(replacement: EmailTransport) {
  transport = replacement;
}

/**
 * Sends queued messages. Delivery is at least once: `sent_at` is set only after
 * the transport accepts a message.
 */
export async function sendPending(onlyEmailId?: number): Promise<number> {
  const sender = getTransport();

  return await db.transaction(async (trx) => {
    const now = new Date();
    const query = trx("email as e")
      .leftJoin("email_verify_request as v", "v.email_id", "e.email_id")
      .leftJoin("session_twostep_request as t", "t.email_id", "e.email_id")
      .leftJoin("household_join_request as j", "j.email_id", "e.email_id")
      .leftJoin("user_by_email as u", "u.user_id", "e.recipient_user_id")
      .whereNull("e.sent_at")
      .whereNot("e.message_content", "")
      // Never send codes or invites which can no longer be used
      .where((q) =>
        q.whereNull("v.expires_at").orWhere("v.expires_at", ">", now)
      )
      .where((q) =>
        q.whereNull("t.expires_at").orWhere("t.expires_at", ">", now)
      )
      .where((q) =>
        q.whereNull("j.expires_at").orWhere("j.expires_at", ">", now)
      )
      // Users with no verified address only see invites in the app
      .where((q) =>
        q.whereNotNull("v.email_address").orWhereNotNull("u.email_address")
      )
      // Random order, so that undeliverable messages cannot block the queue
      .orderByRaw("random()")
      .limit(BATCH_SIZE)
      .select(
        "e.email_id",
        "e.message_content",
        "v.email_address as pending_address",
        "u.email_address as verified_address",
        "v.verify_request_id",
        "t.twostep_request_id",
      );
    if (onlyEmailId !== undefined) query.where("e.email_id", onlyEmailId);
    // Overlapping sweeps skip messages which are already being sent
    if (isPostgres) query.forUpdate("e").skipLocked();

    let sent = 0;
    for (const row of await query) {
      try {
        await sender.send({
          to: row.pending_address ?? row.verified_address,
          ...render(row.message_content),
        });
      } catch (e) {
        console.error(`Failed to send email ${row.email_id}:`, e);
        continue;
      }
      const isCode = row.verify_request_id !== null ||
        row.twostep_request_id !== null;
      await trx("email").where({ email_id: row.email_id }).update({
        sent_at: new Date(),
        // Codes should not linger in the database
        ...(isCode ? { message_content: "" } : {}),
      });
      sent++;
    }
    return sent;
  });
}

/** Sends one message right away. The periodic sweep retries on failure. */
export async function sendNow(emailId: number): Promise<void> {
  try {
    await sendPending(emailId);
  } catch (e) {
    console.error(`Failed to send email ${emailId}:`, e);
  }
}
