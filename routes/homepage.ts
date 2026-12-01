import { Hono } from "@hono/hono";
import { html } from "@hono/hono/html";
import { db, type Role } from "../database/knex.ts";
import {
  type AppEnv,
  formFields,
  parseId,
  requireUser,
} from "../middlewares.ts";
import { AppError } from "../sessions.ts";
import {
  endMembership,
  lockHousehold,
  managerCount,
  memberCount,
  removeUnclaimedAccess,
  requireRole,
  validHouseholdName,
} from "./household.ts";

export async function createHousehold(
  userId: number,
  rawName: string,
): Promise<{ householdId: number; name: string }> {
  const name = validHouseholdName(rawName);
  return await db.transaction(async (trx) => {
    const [{ household_id }] = await trx("household")
      .insert({ household_name: name }).returning("household_id");
    await trx("household_membership")
      .insert({ user_id: userId, household_id, role: "Manager" });
    return { householdId: household_id, name };
  });
}

export async function leaveHousehold(
  userId: number,
  householdId: number,
): Promise<{ deleted: boolean }> {
  return await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    const membership = await requireRole(trx, userId, householdId);
    const members = await memberCount(trx, householdId);

    if (
      membership.role === "Manager" && members > 1 &&
      await managerCount(trx, householdId) === 1
    ) {
      throw new AppError(
        "Cannot leave a household with existing members and no manager. " +
          "Promote another member to manage the household, or remove all members if you wish to delete the household.",
      );
    }

    await endMembership(trx, userId, householdId);
    if (members === 1) {
      await trx("household").where({ household_id: householdId }).del();
    }
    return { deleted: members === 1 };
  });
}

export async function householdsFor(userId: number, role?: Role) {
  const query = db("household_membership as hm")
    .join("household as h", "h.household_id", "hm.household_id")
    .where("hm.user_id", userId)
    .orderBy("h.household_id")
    .select(
      "h.household_id",
      "h.household_name",
      db("household_membership").count("*")
        .whereRaw("?? = ??", [
          "household_membership.household_id",
          "h.household_id",
        ])
        .as("members"),
      db("shared_account").count("*")
        .whereRaw("?? = ??", ["shared_account.household_id", "h.household_id"])
        .as("accounts"),
    );
  if (role) query.where("hm.role", role);
  const rows = await query as unknown as {
    household_id: number;
    household_name: string;
    members: number | string;
    accounts: number | string;
  }[];
  return rows.map((r) => ({
    householdId: r.household_id,
    name: r.household_name,
    members: Number(r.members),
    accounts: Number(r.accounts),
  }));
}

/** Closes an active invite owned by the user, joining them if accepted. */
export async function answerInvite(
  userId: number,
  requestId: number,
  accept: boolean,
): Promise<void> {
  await db.transaction(async (trx) => {
    const request = await trx("household_join_request")
      .where({ join_request_id: requestId, user_id: userId })
      .first();
    const gone = new AppError("That invite has expired.");
    if (!request) throw gone;
    await lockHousehold(trx, request.household_id);

    const closed = await trx("household_join_request")
      .where({ join_request_id: requestId, user_id: userId })
      .where("expires_at", ">", new Date())
      .update({ expires_at: new Date() });
    if (closed !== 1) throw gone;

    if (accept) {
      await trx("household_membership")
        .insert({
          user_id: userId,
          household_id: request.household_id,
          role: "Member",
        })
        .onConflict(["user_id", "household_id"])
        .ignore();
    } else {
      await removeUnclaimedAccess(trx, userId);
    }
  });
}

export async function invitesForUser(userId: number) {
  return await db("household_join_request as j")
    .join("household as h", "h.household_id", "j.household_id")
    .join("email as e", "e.email_id", "j.email_id")
    .leftJoin("user_by_username as u", "u.user_id", "e.sender_user_id")
    .where("j.user_id", userId)
    .where("j.expires_at", ">", new Date())
    .orderBy("j.join_request_id")
    .select(
      "j.join_request_id",
      "h.household_name",
      "u.username as sender",
    ) as {
      join_request_id: number;
      household_name: string;
      sender: string | null;
    }[];
}

const app = new Hono<AppEnv>();
app.use(...requireUser);

// Route to return username of currently logged in user
app.get("/get-username", async (c) => {
  const user = await db("user_by_username")
    .where({ user_id: c.get("auth").userId })
    .first();
  return c.html(html`Currently logged in as: ${user?.username}`);
});

async function householdCards(userId: number, role: Role) {
  const households = await householdsFor(userId, role);
  if (households.length === 0) {
    return html`You are not a ${role.toLowerCase()} of any households.`;
  }
  return html`
    ${households.map((h) =>
      html`
        <div class="household-card">
          <h3>${h.name} (ID: ${h.householdId})</h3>
          Members: ${h.members} | Accounts: ${h.accounts} |
          <a href="/household?householdId=${h.householdId}" class="btn">View
            Household Details</a>
        </div>
      `
    )}
  `;
}

// Route to return manager household information
// Assisted by Gemini 3.1 Pro
app.get(
  "/manager-households",
  async (c) => c.html(await householdCards(c.get("auth").userId, "Manager")),
);

// Route to return member household information
// Assisted by Gemini 3.1 Pro
app.get(
  "/member-households",
  async (c) => c.html(await householdCards(c.get("auth").userId, "Member")),
);

app.get("/leave-dropdown", async (c) => {
  const households = await householdsFor(c.get("auth").userId);
  if (households.length === 0) {
    return c.html(
      html`<option value="" disabled selected>Not part of any households</option>`,
    );
  }
  return c.html(html`
    <option value="" disabled selected>Select a household...</option>
    ${households.map((h) =>
      html`<option value="${h.householdId}">${h.name} (#${h.householdId})</option>`
    )}
  `);
});

// Route to create a household
app.post("/create-household", formFields("householdName"), async (c) => {
  const { name } = await createHousehold(
    c.get("auth").userId,
    c.req.valid("form").householdName,
  );
  c.header("HX-Trigger", "updateDropdown");
  return c.html(html`Successfully created household: '${name}'.`);
});

// Route to attempt to leave a household
app.post("/leave-household", formFields("householdID"), async (c) => {
  const { deleted } = await leaveHousehold(
    c.get("auth").userId,
    parseId(c.req.valid("form").householdID),
  );
  c.header("HX-Trigger", "updateDropdown");
  return c.html(
    deleted
      ? html`Household successfully left with no users, deleting household.`
      : html`You've left that household.`,
  );
});

app.get("/invites", async (c) => {
  const invites = await invitesForUser(c.get("auth").userId);
  if (invites.length === 0) return c.html(html`You have no pending invites.`);
  return c.html(html`
    ${invites.map((invite) =>
      html`
        <div class="invite-row">
          <span>${invite.sender ?? "Someone"} invited you to
            <strong>${invite.household_name}</strong></span>
          <button type="button" hx-target="#responseInvite"
            hx-post="/api/homepage/invites/${invite.join_request_id}/accept">
            Accept
          </button>
          <button type="button" hx-target="#responseInvite"
            hx-post="/api/homepage/invites/${invite.join_request_id}/decline">
            Decline
          </button>
        </div>
      `
    )}
  `);
});

for (const answer of ["accept", "decline"] as const) {
  app.post(`/invites/:requestId/${answer}`, async (c) => {
    await answerInvite(
      c.get("auth").userId,
      parseId(c.req.param("requestId")),
      answer === "accept",
    );
    c.header("HX-Trigger", "updateDropdown, invitesChanged");
    return c.html(
      answer === "accept"
        ? html`Household added to your account.`
        : html`Invitation declined.`,
    );
  });
}

// DEPRECATED
// Route to view household information (members, managers, etc.)
// app.get("/household-view", async (c: Context) => {
//   const households = await db<Household>("household").select("*");

//   const memberships = await db("household_membership")
//     .join("user_account", "household_membership.user_id", "user_account.user_id")
//     .select(
//       "household_membership.household_id",
//       "household_membership.role",
//       "user_account.user_id",
//       "user_account.username",
//     );

//   return c.html(
//     html`
//       <html>
//         <head>
//           <!-- INSERT_HEAD_HTML -->
//           <title>Household View</title>
//         </head>
//         <body>
//           <div class="container">
//             <h1>Household View</h1>
//             <p class="subtitle">View your households, members, and managers in one place</p>

//             ${
//       households.length > 0
//         ? html`
//               ${households.map((household) => {
//           const householdMembers = memberships.filter((m: {
//             household_id: number;
//             role: string;
//             user_id: number;
//             username: string;
//           }) => m.household_id === household.household_id);

//           const managers = householdMembers.filter((m: { role: string }) =>
//             m.role.toLowerCase() === "manager"
//           );

//           const members = householdMembers.filter((m: { role: string }) =>
//             m.role.toLowerCase() === "member"
//           );

//           return html`
//                 <div class="card">
//                   <h2>${household.household_name}</h2>
//                   <div class="join-code">Join Code: ${household.join_code}</div>

//                   <div class="section-label">
//                     <h3>Managers</h3>
//                     ${
//             managers.length > 0
//               ? html`
//                           <ul>
//                             ${
//                 managers.map((manager: { username: string }) =>
//                   html`<li>${manager.username}</li>`
//                 )
//               }
//                           </ul>
//                         `
//               : html`<p>No managers found.</p>`
//           }
//                   </div>

//                   <div class="section-label">
//                     <h3>Members</h3>
//                     ${
//             members.length > 0
//               ? html`
//                           <ul>
//                             ${
//                 members.map((member: { username: string }) =>
//                   html`<li>${member.username}</li>`
//                 )
//               }
//                           </ul>
//                         `
//               : html`<p>No members found.</p>`
//           }
//                   </div>
//                 </div>
//               `;
//         })}
//             `
//         : html`
//               <div class="empty">
//                 <h2>No households found</h2>
//                 <p>Create a household to see it appear here.</p>
//               </div>
//             `
//     }

//             <a class="back-link" href="/">Back to homepage</a>
//           </div>
//         </body>
//       </html>
//     `,
//   );
// });

// DEPRECATED
// test for household view route
// app.get("/seed-test", async (c: Context) => {
//   // create a user
//   const [user] = await db("user_account")
//     .insert({
//       username: "test_user",
//       public_key: new Uint8Array([1]),
//       password_salt: new Uint8Array([1]),
//       encrypted_private_key: new Uint8Array([1]),
//     })
//     .returning("user_id");

//   const userId = user.user_id;

//   // create a household
//   const [household] = await db("household")
//     .insert({
//       household_name: "Test Household",
//       join_code: 123456,
//     })
//     .returning("household_id");

//   const householdId = household.household_id;

//   // create membership
//   await db("household_membership").insert({
//     user_id: userId,
//     household_id: householdId,
//     role: "Manager",
//   });

//   return c.html(html`
//     <p>Test data created!</p>
//     <a href="/api/homepage/household-view">Go to Household View</a>
//   `);
// });

export default app;
