import { Hono } from "hono";
import { html } from "hono/html";
import { createMiddleware } from "hono/factory";
import type { Knex } from "knex";
import {
  encryptFor,
  findUserId,
  loginAs,
  LoginFailed,
  userKeyOpts,
} from "../cryptography.ts";
import {
  advisoryLock,
  countRows,
  db,
  type HouseholdMembershipRow,
  isPostgres,
  type Role,
  toDate,
} from "../database/knex.ts";
import { messages, queued } from "../email.ts";
import {
  type AppEnv,
  confirmationNonce,
  formatDate,
  formFields,
  goTo,
  notice,
  parseId,
  requireUser,
} from "../middlewares.ts";
import {
  AppError,
  clearNonces,
  consumeNonce,
  copy,
  fromNow,
  LIFETIMES,
  LIMITS,
  RateLimited,
} from "../sessions.ts";

// Membership rules, shared with the other routes ===================

export function validHouseholdName(value: string): string {
  const name = value.trim();
  if (!/^[a-zA-Z0-9]{1,32}$/.test(name)) {
    throw new AppError(
      "Household Name must be letters and numbers, at most 32 characters long.",
    );
  }
  return name;
}

/**
 * Locks a household row so that changes to its membership happen one at a time.
 * Every such change must call this first.
 */
export async function lockHousehold(
  trx: Knex.Transaction,
  householdId: number,
) {
  const query = trx("household").where({ household_id: householdId });
  if (isPostgres) query.forUpdate();
  const household = await query.first();
  if (!household) throw new AppError("Household not found.", 404);
  return household;
}

export async function membershipOf(
  userId: number,
  householdId: number,
  trx: Knex = db,
): Promise<HouseholdMembershipRow | undefined> {
  return await trx("household_membership")
    .where({ user_id: userId, household_id: householdId })
    .first();
}

export async function requireRole(
  trx: Knex,
  userId: number,
  householdId: number,
  role?: Role,
): Promise<HouseholdMembershipRow> {
  const membership = await membershipOf(userId, householdId, trx);
  if (!membership) {
    throw new AppError("You are not a member of this household.", 403);
  }
  if (role && membership.role !== role) {
    throw new AppError("Only managers can do that.", 403);
  }
  return membership;
}

/** Removes a membership along with everything it gave access to. */
export async function endMembership(
  trx: Knex.Transaction,
  userId: number,
  householdId: number,
) {
  await trx("user_vault_access")
    .where({ user_id: userId })
    .whereIn(
      "item_id",
      trx("shared_account").select("item_id")
        .where({ household_id: householdId }),
    )
    .del();
  await trx("household_join_request")
    .where({ user_id: userId, household_id: householdId })
    .where("expires_at", ">", new Date())
    .update({ expires_at: new Date() });
  await trx("household_membership")
    .where({ user_id: userId, household_id: householdId })
    .del();
}

export const managerCount = (trx: Knex, householdId: number) =>
  countRows(
    trx("household_membership")
      .where({ household_id: householdId, role: "Manager" }),
  );

export const memberCount = (trx: Knex, householdId: number) =>
  countRows(
    trx("household_membership").where({ household_id: householdId }),
  );

/** Guards routes with a :householdId parameter. */
export const requireHouseholdRole = (role?: Role) =>
  createMiddleware<AppEnv>(async (c, next) => {
    const householdId = parseId(c.req.param("householdId"));
    await requireRole(db, c.get("auth").userId, householdId, role);
    await next();
  });

export async function renameHousehold(
  managerId: number,
  householdId: number,
  rawName: string,
): Promise<string> {
  const name = validHouseholdName(rawName);
  await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");
    await trx("household").where({ household_id: householdId })
      .update({ household_name: name });
  });
  return name;
}

export async function setMemberRole(
  managerId: number,
  householdId: number,
  userId: number,
  role: Role,
): Promise<void> {
  await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");
    const target = await membershipOf(userId, householdId, trx);
    if (!target) throw new AppError(copy.notAMember, 404);
    if (
      target.role === "Manager" && role !== "Manager" &&
      await managerCount(trx, householdId) === 1
    ) {
      throw new AppError("A household needs at least one manager.");
    }
    await trx("household_membership")
      .where({ user_id: userId, household_id: householdId })
      .update({ role });
  });
}

export async function removeMember(
  managerId: number,
  householdId: number,
  userId: number,
): Promise<void> {
  await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");
    if (userId === managerId) {
      throw new AppError("To remove yourself, leave the household instead.");
    }
    if (!await membershipOf(userId, householdId, trx)) {
      throw new AppError(copy.notAMember, 404);
    }
    await endMembership(trx, userId, householdId);
  });
}

export async function deleteHousehold(
  managerId: number,
  householdId: number,
): Promise<void> {
  await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");
    if (await memberCount(trx, householdId) > 1) {
      throw new AppError(
        copy.removeOthersFirst,
      );
    }
    // Cascades to memberships, shared accounts, vault rows and invites
    await trx("household").where({ household_id: householdId }).del();
  });
}

export async function membersOf(householdId: number) {
  return await db("household_membership as hm")
    .join("user_by_username as u", "u.user_id", "hm.user_id")
    .where("hm.household_id", householdId)
    .orderBy("hm.user_id")
    .select("hm.user_id", "u.username", "hm.role") as {
      user_id: number;
      username: string;
      role: Role;
    }[];
}

// Sharing passwords =================================================

/** How many of the household's passwords each member cannot read. */
export async function missingAccess(householdId: number) {
  const rows = await db("household_membership as hm")
    .join("shared_account as sa", "sa.household_id", "hm.household_id")
    .leftJoin("user_vault_access as uva", function () {
      this.on("uva.item_id", "sa.item_id").andOn("uva.user_id", "hm.user_id");
    })
    .where("hm.household_id", householdId)
    .whereNull("uva.user_id")
    .groupBy("hm.user_id")
    .select("hm.user_id")
    .count({ missing: "*" }) as unknown as {
      user_id: number;
      missing: number | string;
    }[];
  return new Map(
    rows.map((r) => [Number(r.user_id), Number(r.missing)] as const),
  );
}

/**
 * Gives a user every password in the household which `fromUserId` can read and
 * they cannot, using the private key unlocked by the first user's password.
 */
async function shareAccounts(
  trx: Knex.Transaction,
  fromUserId: number,
  toUserId: number,
  householdId: number,
  privateKey: CryptoKey,
): Promise<number> {
  const recipient = await trx("user").where({ user_id: toUserId }).first();

  const rows = await trx("user_vault_access as mine")
    .join("shared_account as sa", "sa.item_id", "mine.item_id")
    .where("mine.user_id", fromUserId)
    .where("sa.household_id", householdId)
    .whereNotIn(
      "mine.item_id",
      trx("user_vault_access").select("item_id")
        .where({ user_id: toUserId }),
    )
    .select("mine.item_id", "mine.encrypted_service_password");

  for (const row of rows) {
    const secret = await crypto.subtle.decrypt(
      userKeyOpts,
      privateKey,
      new Uint8Array(row.encrypted_service_password),
    );
    await trx("user_vault_access").insert({
      user_id: toUserId,
      item_id: row.item_id,
      encrypted_service_password: await encryptFor(
        recipient!.public_key,
        secret,
      ),
    }).onConflict(["user_id", "item_id"]).ignore();
  }
  return rows.length;
}

/**
 * Deletes copies of passwords held by someone who is neither a member of the
 * household nor invited to it: after an invite is declined, cancelled or left
 * to expire.
 */
export async function removeUnclaimedAccess(
  trx: Knex.Transaction,
  userId?: number,
): Promise<void> {
  const query = trx("user_vault_access as uva")
    .whereNotExists(function () {
      this.select("sa.item_id")
        .from("shared_account as sa")
        .join(
          "household_membership as hm",
          "hm.household_id",
          "sa.household_id",
        )
        .whereRaw("?? = ??", ["sa.item_id", "uva.item_id"])
        .whereRaw("?? = ??", ["hm.user_id", "uva.user_id"]);
    })
    .whereNotExists(function () {
      this.select("sa.item_id")
        .from("shared_account as sa")
        .join(
          "household_join_request as j",
          "j.household_id",
          "sa.household_id",
        )
        .whereRaw("?? = ??", ["sa.item_id", "uva.item_id"])
        .whereRaw("?? = ??", ["j.user_id", "uva.user_id"])
        .where("j.expires_at", ">", new Date());
    });
  if (userId !== undefined) query.where("uva.user_id", userId);
  await query.del();
}

export async function grantAccess(
  managerId: number,
  householdId: number,
  memberId: number,
  managerPassword: string,
): Promise<number> {
  // Done first: key derivation is slow and must not hold a transaction open
  const { privateKey } = await loginAs({
    userId: managerId,
    password: managerPassword,
  });

  return await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");
    if (!await membershipOf(memberId, householdId, trx)) {
      throw new AppError(copy.notAMember, 404);
    }
    return await shareAccounts(
      trx,
      managerId,
      memberId,
      householdId,
      privateKey,
    );
  });
}

// Invites ===========================================================

/**
 * Invites a user, and encrypts the household's passwords for them so that they
 * can read them as soon as they accept. Says nothing about whether the user
 * exists, is already a member, or was invited a moment ago. The periodic sweep
 * sends the email.
 */
export async function createInvite(
  managerId: number,
  householdId: number,
  identifier: string,
  privateKey: CryptoKey,
): Promise<void> {
  const recipient = await findUserId(identifier);

  await db.transaction(async (trx) => {
    await advisoryLock(trx, `invite-sender:${managerId}`);
    const household = await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");

    const active = () =>
      trx("household_join_request as j").where(
        "j.expires_at",
        ">",
        new Date(),
      );
    const inHousehold = () => active().where("j.household_id", householdId);
    const bySender = () =>
      active().join("email as e", "e.email_id", "j.email_id")
        .where("e.sender_user_id", managerId);

    if (
      await countRows(inHousehold()) >= LIMITS.activeInvitesPerHousehold ||
      await countRows(bySender()) >= LIMITS.activeInvitesPerSender
    ) {
      throw new RateLimited(
        undefined,
        "There are too many invites waiting. Cancel some or try again later.",
      );
    }

    if (recipient === undefined) return;
    if (await membershipOf(recipient, householdId, trx)) return;
    const recent = await trx("household_join_request")
      .where({ user_id: recipient, household_id: householdId })
      .where(
        "expires_at",
        ">",
        new Date(Date.now() - LIMITS.inviteCooldownMs),
      )
      .first();
    if (recent) return;

    const sender = await trx("user_by_username")
      .where({ user_id: managerId }).first();
    const [{ email_id }] = await trx("email").insert({
      message_content: queued(messages.invite({
        username: (await trx("user_by_username")
          .where({ user_id: recipient }).first())?.username ?? "",
        sender: sender?.username ?? "",
        household: household.household_name,
      })),
      sender_user_id: managerId,
      recipient_user_id: recipient,
    }).returning("email_id");
    await trx("household_join_request").insert({
      user_id: recipient,
      household_id: householdId,
      expires_at: fromNow(LIFETIMES.inviteMs),
      email_id,
    });
    await shareAccounts(trx, managerId, recipient, householdId, privateKey);
  });
}

export async function cancelInvite(
  managerId: number,
  householdId: number,
  requestId: number,
): Promise<void> {
  await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, managerId, householdId, "Manager");
    await trx("household_join_request")
      .where({ join_request_id: requestId, household_id: householdId })
      .where("expires_at", ">", new Date())
      .update({ expires_at: new Date() });
    await removeUnclaimedAccess(trx);
  });
}

/** Every invite a household has ever sent, newest first. */
export async function invitesForHousehold(householdId: number) {
  const rows = await db("household_join_request as j")
    .join("email as e", "e.email_id", "j.email_id")
    .join("user_by_username as u", "u.user_id", "j.user_id")
    .where("j.household_id", householdId)
    .orderBy("j.join_request_id", "desc")
    .limit(100)
    .select("j.join_request_id", "u.username", "e.sent_at", "j.expires_at");
  return rows.map((row) => ({
    requestId: row.join_request_id as number,
    invitee: row.username as string,
    sentAt: row.sent_at === null ? null : toDate(row.sent_at),
    expiresAt: toDate(row.expires_at),
    active: toDate(row.expires_at) > new Date(),
  }));
}

// Markup ============================================================

type PasswordPrompt = {
  prompt: string;
  action: string;
  nonce: number;
  fields?: Record<string, string | number>;
  message?: string;
};

/** Replaces itself with the response, including a retry after a failure. */
export const passwordForm = (options: PasswordPrompt) =>
  html`
    <form class="login-form" hx-post="${options.action}" hx-target="this"
      hx-swap="outerHTML">
      ${notice(options.message)}
      <p>${options.prompt}</p>
      <label for="confirm-password">Password</label>
      <input type="password" id="confirm-password" name="password"
        autocomplete="current-password" required>
      <input type="hidden" name="nonce" value="${options.nonce}">
      ${Object.entries(options.fields ?? {}).map(([name, value]) =>
        html`<input type="hidden" name="${name}" value="${value}">`
      )}
      <button type="submit">Confirm</button>
    </form>
  `;

/** A password prompt shown over the page. */
export const passwordModal = (
  options: PasswordPrompt & { title: string; doneHref: string },
) =>
  html`
    <div class="password-modal-overlay">
      <div class="window password-modal-window" role="dialog" aria-modal="true"
        aria-labelledby="password-modal-title">
        <div class="title-bar">
          <div id="password-modal-title" class="title-bar-text">${options
            .title}</div>
        </div>
        <div class="window-body">
          ${passwordForm(options)}
          <div class="password-modal-actions">
            <a class="full-width" href="${options.doneHref}">
              <button type="button" class="full-width">Done</button>
            </a>
          </div>
        </div>
      </div>
    </div>
  `;

// Routes ============================================================

const app = new Hono<AppEnv>();
app.use(...requireUser);

const member = requireHouseholdRole();
const manager = requireHouseholdRole("Manager");

export async function membersFragment(householdId: number, viewerId: number) {
  const members = await membersOf(householdId);
  const isManager = members.some((m) =>
    m.user_id === viewerId && m.role === "Manager"
  );
  const missing = isManager ? await missingAccess(householdId) : new Map();
  const base = `/api/household/${householdId}`;

  return html`
    <ul id="members-output">
      ${members.map((m) =>
        html`
          <li>
            <div class="member-row">
              <span><strong>${m.username}</strong> - ${m.role}</span>
              ${isManager
                ? html`
                  <span class="member-actions">
                    ${missing.has(m.user_id)
                      ? html`
                        <span>Missing access: ${missing.get(m.user_id)}</span>
                        <button type="button" hx-target="#modal-container"
                          hx-get="${base}/members/${m.user_id}/grant">
                          Grant
                        </button>
                      `
                      : ""}
                    <button type="button" hx-target="#member-status"
                      hx-patch="${base}/members/${m.user_id}/role"
                      hx-vals='{"role": "${m.role === "Manager"
                        ? "Member"
                        : "Manager"}"}'>
                      ${m.role === "Manager" ? "Demote" : "Promote"}
                    </button>
                    ${m.user_id === viewerId ? "" : html`
                      <button type="button" hx-target="#member-status"
                        hx-delete="${base}/members/${m.user_id}"
                        hx-confirm="Remove ${m.username} from this household?">
                        Remove
                      </button>
                    `}
                  </span>
                `
                : ""}
            </div>
          </li>
        `
      )}
    </ul>
    ${isManager
      ? html`
        <button type="button" hx-delete="${base}" hx-target="#member-status"
          hx-confirm="Delete this household and all of its accounts?"
          ${members.length > 1 ? "disabled" : ""}>
          Delete household
        </button>
        ${members.length > 1 ? html`<p>${copy.removeOthersFirst}</p>` : ""}
      `
      : ""}
  `;
}

export async function invitesFragment(householdId: number) {
  const invites = await invitesForHousehold(householdId);
  const active = invites.filter((i) => i.active);
  const past = invites.filter((i) => !i.active);
  const row = (invite: (typeof invites)[number]) =>
    html`
      <tr>
        <td data-label="Invitee">${invite.invitee}</td>
        <td data-label="Sent">${invite.sentAt ? formatDate(invite.sentAt) : "Email pending"}</td>
        <td data-label="Expires">${formatDate(invite.expiresAt)}</td>
        <td>
          ${invite.active
            ? html`
              <button type="button" hx-target="#invite-status"
                hx-post="/api/household/${householdId}/invites/${invite
                  .requestId}/cancel">
                Cancel
              </button>
            `
            : ""}
        </td>
      </tr>
    `;
  const table = (title: string, rows: typeof invites) =>
    html`
      <h4>${title}</h4>
      ${rows.length === 0 ? html`<p>None.</p>` : html`
        <table class="data-table">
          <thead>
            <tr>
              <th>Invitee</th>
              <th>Sent</th>
              <th>Expires</th>
              <th></th>
            </tr>
          </thead>
          <tbody>${rows.map(row)}</tbody>
        </table>
      `}
    `;

  return html`${table("Active invites", active)} ${
    table("Past invites", past)
  }`;
}

app.get("/:householdId/members", member, async (c) =>
  c.html(
    await membersFragment(
      parseId(c.req.param("householdId")),
      c.get("auth").userId,
    ),
  ));

app.patch(
  "/:householdId",
  manager,
  formFields("householdName"),
  async (c) => {
    const householdId = parseId(c.req.param("householdId"));
    await renameHousehold(
      c.get("auth").userId,
      householdId,
      c.req.valid("form").householdName,
    );
    return goTo(c, `/household?householdId=${householdId}`);
  },
);

app.delete("/:householdId", manager, async (c) => {
  await deleteHousehold(
    c.get("auth").userId,
    parseId(c.req.param("householdId")),
  );
  return goTo(c, "/homepage");
});

app.patch(
  "/:householdId/members/:userId/role",
  manager,
  formFields("role"),
  async (c) => {
    const householdId = parseId(c.req.param("householdId"));
    const userId = parseId(c.req.param("userId"));
    const { role } = c.req.valid("form");
    if (role !== "Manager" && role !== "Member") {
      return c.html(`<p role="alert">Unknown role.</p>`, 422);
    }
    await setMemberRole(c.get("auth").userId, householdId, userId, role);

    // The whole page depends on the viewer's own role
    if (userId === c.get("auth").userId) {
      return goTo(c, `/household?householdId=${householdId}`);
    }
    c.header("HX-Trigger", "membersChanged");
    return c.html(html`Role updated.`);
  },
);

app.delete("/:householdId/members/:userId", manager, async (c) => {
  await removeMember(
    c.get("auth").userId,
    parseId(c.req.param("householdId")),
    parseId(c.req.param("userId")),
  );
  c.header("HX-Trigger", "membersChanged, invitesChanged");
  return c.html(
    html`Member removed. Please change the passwords they have accessed if you wish to lock them out of those accounts.`,
  );
});

app.get(
  "/:householdId/invites",
  manager,
  async (c) =>
    c.html(await invitesFragment(parseId(c.req.param("householdId")))),
);

async function invitePrompt(
  householdId: number,
  invitee: string,
  sessionId: number,
  message?: string,
) {
  return {
    prompt: copy.unlockToShare,
    action: `/api/household/${householdId}/invites`,
    nonce: await confirmationNonce(sessionId),
    fields: { invitee },
    message,
  };
}

// Asks for the password needed to share passwords with the invitee. A POST, so
// that addresses do not appear in logged URLs.
app.post(
  "/:householdId/invites/prompt",
  manager,
  formFields("invitee"),
  async (c) => {
    const householdId = parseId(c.req.param("householdId"));
    return c.html(passwordModal({
      ...await invitePrompt(
        householdId,
        c.req.valid("form").invitee.trim(),
        c.get("auth").sessionId,
      ),
      title: "Send Invite",
      doneHref: `/household?householdId=${householdId}`,
    }));
  },
);

app.post(
  "/:householdId/invites",
  manager,
  formFields("invitee", "password", "nonce"),
  async (c) => {
    const householdId = parseId(c.req.param("householdId"));
    const { sessionId, userId } = c.get("auth");
    const { invitee, password, nonce } = c.req.valid("form");
    const retry = async (message: string) =>
      c.html(
        passwordForm(
          await invitePrompt(householdId, invitee, sessionId, message),
        ),
        422,
      );

    if (!await consumeNonce(sessionId, nonce)) {
      return retry(copy.promptExpired);
    }
    // Checked whether or not the invitee exists, so the answer is the same
    let privateKey: CryptoKey;
    try {
      ({ privateKey } = await loginAs({ userId, password }));
    } catch (e) {
      if (!(e instanceof LoginFailed)) throw e;
      return retry(copy.wrongPassword);
    }
    await clearNonces(sessionId);
    await createInvite(userId, householdId, invitee, privateKey);

    c.header("HX-Trigger", "invitesChanged");
    return c.html(
      html`<p>An invite is on its way! If it does not arrive, please check the details you entered.</p>`,
    );
  },
);

app.post("/:householdId/invites/:requestId/cancel", manager, async (c) => {
  await cancelInvite(
    c.get("auth").userId,
    parseId(c.req.param("householdId")),
    parseId(c.req.param("requestId")),
  );
  c.header("HX-Trigger", "invitesChanged");
  return c.html(html`Invite cancelled.`);
});

async function grantPrompt(
  householdId: number,
  userId: number,
  sessionId: number,
  message?: string,
) {
  return {
    prompt: copy.unlockToShare,
    action: `/api/household/${householdId}/members/${userId}/grant`,
    nonce: await confirmationNonce(sessionId),
    message,
  };
}

app.get("/:householdId/members/:userId/grant", manager, async (c) => {
  const householdId = parseId(c.req.param("householdId"));
  const userId = parseId(c.req.param("userId"));
  return c.html(passwordModal({
    ...await grantPrompt(householdId, userId, c.get("auth").sessionId),
    title: "Grant Access",
    doneHref: `/household?householdId=${householdId}`,
  }));
});

app.post(
  "/:householdId/members/:userId/grant",
  manager,
  formFields("password", "nonce"),
  async (c) => {
    const householdId = parseId(c.req.param("householdId"));
    const userId = parseId(c.req.param("userId"));
    const { sessionId, userId: managerId } = c.get("auth");
    const { password, nonce } = c.req.valid("form");
    const retry = async (message: string) =>
      c.html(
        passwordForm(
          await grantPrompt(householdId, userId, sessionId, message),
        ),
        422,
      );

    if (!await consumeNonce(sessionId, nonce)) {
      return retry(copy.promptExpired);
    }
    let shared: number;
    try {
      shared = await grantAccess(managerId, householdId, userId, password);
    } catch (e) {
      if (!(e instanceof LoginFailed)) throw e;
      return retry(copy.wrongPassword);
    }
    await clearNonces(sessionId);
    c.header("HX-Trigger", "membersChanged");
    return c.html(html`<p>Shared ${shared} password(s).</p>`);
  },
);

export default app;
