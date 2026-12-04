// Assisted-by: GitHub Copilot:GPT-5.3-Codex [apply_patch] [get_errors]
// and claude opus 4.7 to fix the mess :)

import { Context, Hono } from "hono";
import { html } from "hono/html";
import { db, type HouseholdRow, toDate } from "../database/knex.ts";
import { type AppEnv, formatDate, requireUser } from "../middlewares.ts";
import {
  invitesFragment,
  membersFragment,
  membershipOf,
  membersOf,
} from "./household.ts";

const app = new Hono<AppEnv>();

type AccountRow = {
  item_id: number;
  service_name: string;
  service_username: string | null;
};

function parsePositiveInteger(value: string | null | undefined): number | null {
  if (value === null || value === undefined || value === "") return null;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed <= 0) return null;
  return parsed;
}

function readQueryParam(c: Context, keys: string[]): string | null {
  for (const key of keys) {
    const value = c.req.query(key);
    if (value !== undefined && value !== "") return value;
  }
  return null;
}

/** Who read which of the household's passwords. Deleted ones are not shown. */
export async function accessHistory(householdId: number) {
  const rows = await db("password_access_log as p")
    .join("shared_account as sa", "sa.item_id", "p.item_id")
    .join("session_logged_in as l", "l.session_id", "p.session_id")
    .join("user_by_username as u", "u.user_id", "l.user_id")
    .where("sa.household_id", householdId)
    .orderBy("p.accessed_id", "desc")
    .limit(100)
    .select("u.username", "sa.service_name", "p.accessed_at");
  return rows.map((r) => ({
    username: r.username as string,
    serviceName: r.service_name as string,
    accessedAt: toDate(r.accessed_at),
  }));
}

app.get("/", ...requireUser, async (c) => {
  const { userId } = c.get("auth");
  const householdIdRaw = readQueryParam(c, [
    "householdId",
    "householdID",
    "household_id",
    "household_Id",
    "househildId",
    "househild_id",
  ]);
  const householdId = parsePositiveInteger(householdIdRaw);

  if (householdId === null) {
    return c.html(
      renderErrorPage("Missing required query param: householdId."),
      404,
    );
  }

  const household = await db("household")
    .where({ household_id: householdId })
    .first();
  const membership = await membershipOf(userId, householdId);
  // The same answer for both, so that household IDs cannot be probed
  if (!household || !membership) {
    return c.html(
      renderErrorPage("User is not a member of this household."),
      403,
    );
  }

  const viewer = await db("user_by_username").where({ user_id: userId })
    .first();
  const accounts = await db("shared_account")
    .select("item_id", "service_name", "service_username")
    .where({ household_id: householdId })
    .orderBy("item_id") as AccountRow[];
  const isManager = membership.role === "Manager";

  return c.html(renderPage({
    household,
    viewer: { username: viewer?.username ?? "", isManager },
    memberCount: (await membersOf(householdId)).length,
    members: await membersFragment(householdId, userId),
    accounts,
    managerSections: isManager
      ? await renderManagerSections(householdId, household.household_name)
      : "",
  }));
});

async function renderManagerSections(householdId: number, name: string) {
  const base = `/api/household/${householdId}`;
  const history = await accessHistory(householdId);

  return html`
    <section class="section-panel" aria-label="Household settings">
      <h3 class="section-title">Rename Household</h3>
      <form class="accounts-form" hx-patch="${base}"
        hx-target="#rename-status">
        <label for="household-new-name">Name</label>
        <input id="household-new-name" name="householdName" type="text"
          maxlength="32" value="${name}" required>
        <button type="submit">Rename</button>
      </form>
      <p id="rename-status" class="status" role="status" aria-live="polite"></p>
    </section>

    <section class="section-panel" aria-label="Invites">
      <h3 class="section-title">Invites</h3>
      <form class="accounts-form" hx-post="${base}/invites/prompt"
        hx-target="#modal-container">
        <label for="invitee">Username or email</label>
        <input id="invitee" name="invitee" type="text" required>
        <button type="submit">Send invite</button>
      </form>
      <p id="invite-status" class="status" role="status" aria-live="polite"></p>
      <div hx-get="${base}/invites" hx-trigger="invitesChanged from:body">
        ${await invitesFragment(householdId)}
      </div>
    </section>

    <section class="section-panel" aria-label="Access history">
      <h3 class="section-title">Password Access History</h3>
      ${history.length === 0
        ? html`<p>No passwords have been unlocked yet.</p>`
        : html`
          <table class="data-table">
            <thead>
              <tr>
                <th>Who</th>
                <th>Account</th>
                <th>When</th>
              </tr>
            </thead>
            <tbody>
              ${history.map((entry) =>
                html`
                  <tr>
                    <td data-label="Who">${entry.username}</td>
                    <td data-label="Account">${entry.serviceName}</td>
                    <td data-label="When">${formatDate(entry.accessedAt)}</td>
                  </tr>
                `
              )}
            </tbody>
          </table>
        `}
    </section>
  `;
}

function renderAccountsTable(accounts: AccountRow[], isManager: boolean) {
  if (accounts.length === 0) {
    return html`<p>No streaming accounts have been added yet.</p>`;
  }

  return html`
    <table class="account-table" aria-label="Stored streaming accounts">
      <thead>
        <tr>
          <th>Service</th>
          <th>Email Address</th>
          <th>Password</th>
          ${isManager ? html`<th>Action</th>` : ""}
        </tr>
      </thead>
      <tbody>
        ${accounts.map((account) =>
          html`
            <tr>
              <td data-label="Service">${account.service_name}</td>
              <td data-label="Email Address">${account.service_username ?? ""}</td>
              <td class="password-cell" data-label="Password">
                <button class="unlock-password-btn" type="button"
                  hx-get="/api/keychain/unlock?credentialId=${account.item_id}"
                  hx-target="#modal-container"
                  aria-label="Unlock password">
                  Unlock
                </button>
              </td>
              ${isManager
                ? html`
                  <td>
                    <button type="button" class="account-delete-btn"
                      hx-delete="/api/keychain/delete?accountId=${account
                        .item_id}"
                      hx-target="#account-status"
                      hx-confirm="Are you sure you want to delete this account?">
                      Delete
                    </button>
                  </td>
                `
                : ""}
            </tr>
          `
        )}
      </tbody>
    </table>
  `;
}

const pageHeader = html`
  <div class="title-bar">
    <div class="title-bar-text">SubSeer Household View</div>
    <div class="title-bar-controls title-actions">
      <a href="/homepage"><button type="button">Back</button></a>
    </div>
  </div>
`;

function renderErrorPage(message: string) {
  return html`
    <!DOCTYPE html>
    <html lang="en">
      <head>
        <!-- INSERT_HEAD_HTML -->
        <title>Household Not Found</title>
      </head>
      <body>
        <div class="window">
          ${pageHeader}
          <div class="window-body">
            <p role="alert">${message}</p>
          </div>
        </div>
      </body>
    </html>
  `;
}

type Fragment = ReturnType<typeof html> | "";

function renderPage(args: {
  household: HouseholdRow;
  viewer: { username: string; isManager: boolean };
  memberCount: number;
  members: Fragment;
  accounts: AccountRow[];
  managerSections: Fragment;
}) {
  const { household, viewer, accounts } = args;
  const { isManager } = viewer;
  const role = isManager ? "Manager" : "Member";

  return html`
    <!-- Assisted-by: GitHub Copilot:GPT-5.3-Codex [apply_patch] [get_errors] -->

    <!DOCTYPE html>
    <html lang="en">
      <head>
        <!-- INSERT_HEAD_HTML -->
        <title>Household: ${household.household_name}</title>
      </head>
      <body class="wide-window">
        <div class="window">
          ${pageHeader}
          <div class="window-body">
            <article class="household-card" aria-label="Household">
              <h2 id="household-name" class="section-title">${household
                .household_name}</h2>
              <p class="viewer-context ${role.toLowerCase()}" role="status">
                Viewing as ${viewer.username} - ${role}
              </p>
              <div class="top-grid">
                <section aria-label="Household overview"
                  class="section-panel overview">
                  <h3 class="section-title">Household Overview</h3>
                  <dl class="meta-row">
                    <dt>Household ID:</dt>
                    <dd>${household.household_id}</dd>
                    <dt>Created:</dt>
                    <dd>${formatDate(toDate(household.created_at))}</dd>
                    <dt>Updated:</dt>
                    <dd>${formatDate(toDate(household.updated_at))}</dd>
                    <dt>Member Count:</dt>
                    <dd>${args.memberCount}</dd>
                  </dl>
                </section>

                <section class="members section-panel"
                  aria-label="Household members">
                  <h3 class="section-title">Household Members</h3>
                  <div
                    hx-get="/api/household/${household.household_id}/members"
                    hx-trigger="membersChanged from:body">
                    ${args.members}
                  </div>
                  <p id="member-status" class="status" role="status"
                    aria-live="polite"></p>
                </section>
              </div>

              <section class="accounts section-panel" aria-label="Accounts">
                <h3 class="section-title">Shared Vault Passwords</h3>
                <form class="accounts-form" aria-label="Add streaming account"
                  hx-put="/api/keychain/store" hx-target="#account-status">
                  <label for="service-name">Service</label>
                  <input id="service-name" name="serviceName" type="text"
                    placeholder="Netflix" maxlength="255" required
                    autocomplete="off">
                  <label for="account-identifier">Email Address</label>
                  <input id="account-identifier" name="serviceUsername"
                    type="email" placeholder="account@domain.com" required
                    autocomplete="off">
                  <label for="account-password">Service Password</label>
                  <input id="account-password" name="servicePassword"
                    type="text" placeholder="Password" maxlength="190" required
                    autocomplete="off">
                  <input type="hidden" name="householdId"
                    value="${household.household_id}">
                  <button type="submit">Add account</button>
                </form>
                <p class="manager-only-note">${isManager
                  ? "Manager tools are enabled."
                  : "Member view: you can add accounts, but only managers can delete them."}</p>
                <p id="account-status" class="status" role="status"
                  aria-live="polite"></p>
                ${renderAccountsTable(accounts, isManager)}
              </section>

              ${args.managerSections}
            </article>
          </div>
        </div>

        <div id="modal-container"></div>
      </body>
    </html>
  `;
}

export default app;
