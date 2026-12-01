// Assisted-by: Google Gemini:Gemini-3.1-Pro
// (the original suite, since rewritten for invites and sessions)

import { assert, assertEquals, assertStringIncludes } from "@std/assert";
import { db } from "../database/knex.ts";
import { sendPending } from "../email.ts";
import { cleanup } from "../main.ts";
import {
  captureMail,
  databaseTest,
  newUser,
  nonceIn,
  PASSWORD,
} from "./helpers.ts";

type User = Awaited<ReturnType<typeof newUser>>;

const past = () => new Date(Date.now() - 60 * 60 * 1000);

databaseTest("households", async (t) => {
  const mail = captureMail();
  const alice = await newUser(mail, "alice");
  const bob = await newUser(mail, "bob");
  const carol = await newUser(mail, "carol");
  let home = 0;
  let netflix = 0;

  const invite = async (by: User, invitee: string, password = PASSWORD) => {
    const base = `/api/household/${home}/invites`;
    const modal = await by.client.post(`${base}/prompt`, { invitee });
    if (modal.status !== 200) return modal;
    return await by.client.post(base, {
      invitee,
      password,
      nonce: nonceIn(modal.text),
    });
  };
  const copiesFor = async (user: User) =>
    (await db("user_vault_access").where({ user_id: user.userId })).length;
  const store = (serviceName: string, servicePassword: string) =>
    alice.client.request("PUT", "/api/keychain/store", {
      householdId: String(home),
      serviceName,
      serviceUsername: "",
      servicePassword,
    });
  const pendingFor = async (user: User) =>
    (await db("household_join_request")
      .where({ user_id: user.userId })
      .where("expires_at", ">", new Date())
      .first())?.join_request_id;
  const roleOf = async (user: User) =>
    (await db("household_membership")
      .where({ user_id: user.userId, household_id: home }).first())?.role;
  const unlock = async (user: User, item: number, password = PASSWORD) => {
    const modal = await user.client.get(
      `/api/keychain/unlock?credentialId=${item}`,
    );
    if (modal.status !== 200) return modal;
    return await user.client.post("/api/keychain/unlock", {
      credentialId: String(item),
      password,
      nonce: nonceIn(modal.text),
    });
  };
  const join = async (user: User) => {
    // Skip the cooldown left by earlier invites
    await db("household_join_request")
      .where({ user_id: user.userId })
      .update({ expires_at: past() });
    await invite(alice, user.username);
    await user.client.post(
      `/api/homepage/invites/${await pendingFor(user)}/accept`,
    );
  };

  await t.step("create", async () => {
    const bad = await alice.client.post("/api/homepage/create-household", {
      householdName: "Not <ok>",
    });
    assertEquals(bad.status, 422);
    await alice.client.post("/api/homepage/create-household", {
      householdName: " Home ",
    });
    const row = await db("household").first();
    home = row!.household_id;
    assertEquals(row!.household_name, "Home");
    assertStringIncludes(
      (await alice.client.get("/api/homepage/manager-households")).text,
      "Home",
    );
  });

  await t.step("store a password", async () => {
    const result = await alice.client.request("PUT", "/api/keychain/store", {
      householdId: String(home),
      serviceName: "<Netflix>",
      serviceUsername: "a@example.test",
      servicePassword: "hunter2",
    });
    assertEquals(result.redirect, `/household?householdId=${home}`);
    netflix = (await db("shared_account").first())!.item_id;

    const tooLong = await alice.client.request("PUT", "/api/keychain/store", {
      householdId: String(home),
      serviceName: "Long",
      serviceUsername: "",
      servicePassword: "é".repeat(96),
    });
    assertEquals(tooLong.status, 422);
    const outsider = await bob.client.request("PUT", "/api/keychain/store", {
      householdId: String(home),
      serviceName: "Mine",
      serviceUsername: "",
      servicePassword: "x",
    });
    assertEquals(outsider.status, 403);
  });

  await t.step("invites need the manager's password", async () => {
    const wrong = await invite(alice, "bob", "wrong password");
    assertEquals(wrong.status, 422);
    assertStringIncludes(wrong.text, "That password is not correct.");
    assertStringIncludes(wrong.text, 'name="invitee" value="bob"');
    // The same for an account which does not exist
    const ghost = await invite(alice, "nobody", "wrong password");
    assertStringIncludes(ghost.text, "That password is not correct.");
    assertEquals(await db("household_join_request"), []);
    assertEquals(await copiesFor(bob), 0);
  });

  await t.step("invites", async () => {
    const real = await invite(alice, bob.address);
    const fake = await invite(alice, "nobody@example.test");
    assertEquals(real.text, fake.text);
    // Repeats are silently ignored during the cooldown
    await invite(alice, "bob");
    assertEquals((await db("household_join_request")).length, 1);

    await sendPending();
    const message = mail.sent.findLast((m) => m.to === bob.address)!;
    assertStringIncludes(message.text, "invited you to join Home on SubSeer");
    assertStringIncludes(message.text, "Hi bob,");
    assertStringIncludes(
      (await bob.client.get("/api/homepage/invites")).text,
      "Home",
    );

    // Prepared, but unreadable until accepted
    assertEquals(await copiesFor(bob), 1);
    assertEquals((await unlock(bob, netflix)).status, 403);

    // Passwords added while the invite is open are prepared as well
    await store("Later", "second secret");
    assertEquals(await copiesFor(bob), 2);

    const id = (await pendingFor(bob))!;
    const theft = await carol.client.post(
      `/api/homepage/invites/${id}/accept`,
    );
    assertEquals(theft.status, 422);
    await bob.client.post(`/api/homepage/invites/${id}/accept`);
    assertEquals(await roleOf(bob), "Member");
    // Readable straight away
    assertStringIncludes((await unlock(bob, netflix)).text, "hunter2");
    const later = (await db("shared_account")
      .where({ service_name: "Later" }).first())!.item_id;
    assertStringIncludes((await unlock(bob, later)).text, "second secret");
    // Closed, but kept
    assertEquals(await pendingFor(bob), undefined);
    assertEquals((await db("household_join_request")).length, 1);
    const replay = await bob.client.post(
      `/api/homepage/invites/${id}/accept`,
    );
    assertEquals(replay.status, 422);
  });

  await t.step("decline, cancel and expiry", async () => {
    await invite(alice, "carol");
    assertEquals(await copiesFor(carol), 2);
    await carol.client.post(
      `/api/homepage/invites/${await pendingFor(carol)}/decline`,
    );
    assertEquals(await copiesFor(carol), 0);
    await invite(alice, "carol"); // cooldown after declining
    assertEquals(await pendingFor(carol), undefined);

    await db("household_join_request").update({ expires_at: past() });
    await invite(alice, "carol");
    const cancelled = (await pendingFor(carol))!;
    assertEquals(await copiesFor(carol), 2);
    await alice.client.post(
      `/api/household/${home}/invites/${cancelled}/cancel`,
    );
    assertEquals(await copiesFor(carol), 0);
    const late = await carol.client.post(
      `/api/homepage/invites/${cancelled}/accept`,
    );
    assertEquals(late.status, 422);
    assertEquals(await roleOf(carol), undefined);
    // Cancelled invites are never emailed
    const sent = mail.sent.length;
    await sendPending();
    assertEquals(mail.sent.length, sent);

    const history = await alice.client.get(
      `/api/household/${home}/invites`,
    );
    assertStringIncludes(history.text, "Past invites");
    assertStringIncludes(history.text, "carol");
    assertEquals((await db("household_join_request")).length, 3);
  });

  await t.step("cleanup removes copies for expired invites", async () => {
    await db("household_join_request").update({ expires_at: past() });
    await invite(alice, "carol");
    await cleanup();
    assertEquals(await copiesFor(carol), 2); // still open
    await db("household_join_request").update({ expires_at: past() });
    await cleanup();
    assertEquals(await copiesFor(carol), 0);
    assertEquals(await copiesFor(bob), 2); // members keep theirs
    assertEquals((await db("household_join_request")).length, 4);
  });

  await t.step("invite volume limit", async () => {
    // SQLite returns binary columns in a form it will not accept back
    const public_key = new Uint8Array(
      (await db("user").where({ user_id: alice.userId }).first())!.public_key,
    );
    for (let i = 0; i < 10; i++) {
      const [{ user_id }] = await db("user").insert({
        public_key,
        password_salt: new Uint8Array([1]),
        encrypted_private_key: new Uint8Array([1]),
      }).returning("user_id");
      await db("user_by_username").insert({ username: `extra${i}`, user_id });
      assertEquals((await invite(alice, `extra${i}`)).status, 200);
    }
    assertEquals((await invite(alice, "carol")).status, 429);
    await db("household_join_request").update({ expires_at: past() });
  });

  await t.step("Grant fills gaps in access", async () => {
    // Like a member who joined by code before invites existed
    await db("user_vault_access").where({ user_id: bob.userId }).del();
    assertEquals((await unlock(bob, netflix)).status, 403);
    const members = await alice.client.get(`/api/household/${home}/members`);
    assertStringIncludes(members.text, "Missing access: 2");

    const path = `/api/household/${home}/members/${bob.userId}/grant`;
    const modal = await alice.client.get(path);
    const wrong = await alice.client.post(path, {
      password: "wrong password",
      nonce: nonceIn(modal.text),
    });
    assertEquals(wrong.status, 422);
    assert(!wrong.text.includes("password-modal-overlay"));
    const granted = await alice.client.post(path, {
      password: PASSWORD,
      nonce: nonceIn(wrong.text),
    });
    assertStringIncludes(granted.text, "Shared 2");
    assertStringIncludes((await unlock(bob, netflix)).text, "hunter2");
  });

  await t.step("access history is for managers", async () => {
    const mine = await alice.client.get(`/household?householdId=${home}`);
    assertStringIncludes(mine.text, "Password Access History");
    assertStringIncludes(mine.text, "&lt;Netflix&gt;");
    assertStringIncludes(mine.text, "<td>bob</td>");
    const theirs = await bob.client.get(`/household?householdId=${home}`);
    assertStringIncludes(theirs.text, "Viewing as bob - Member");
    for (const secret of ["Access History", "Invites", "Delete"]) {
      assert(!theirs.text.includes(secret), secret);
    }
    const outsider = await carol.client.get(`/household?householdId=${home}`);
    assertEquals(outsider.status, 403);
  });

  await t.step("members cannot manage", async () => {
    const base = `/api/household/${home}`;
    for (
      const [method, path, form] of [
        ["PATCH", base, { householdName: "Taken" }],
        ["DELETE", base],
        ["PATCH", `${base}/members/${bob.userId}/role`, { role: "Manager" }],
        ["DELETE", `${base}/members/${alice.userId}`],
        ["POST", `${base}/invites/prompt`, { invitee: "carol" }],
        [
          "POST",
          `${base}/invites`,
          { invitee: "carol", password: PASSWORD, nonce: "1" },
        ],
        ["GET", `${base}/invites`],
        ["GET", `${base}/members/${bob.userId}/grant`],
        ["DELETE", `/api/keychain/delete?accountId=${netflix}`],
      ] as [string, string, Record<string, string>?][]
    ) {
      const result = await bob.client.request(method, path, form);
      assertEquals(result.status, 403, `${method} ${path}`);
    }
  });

  await t.step("rename", async () => {
    const path = `/api/household/${home}`;
    const bad = await alice.client.request("PATCH", path, {
      householdName: "no spaces",
    });
    assertEquals(bad.status, 422);
    await alice.client.request("PATCH", path, { householdName: "Flat" });
    assertEquals((await db("household").first())!.household_name, "Flat");
  });

  await t.step("a household keeps at least one manager", async () => {
    const role = (user: User, value: string) =>
      alice.client.request(
        "PATCH",
        `/api/household/${home}/members/${user.userId}/role`,
        { role: value },
      );
    assertEquals((await role(alice, "Member")).status, 422);
    const leave = await alice.client.post("/api/homepage/leave-household", {
      householdID: String(home),
    });
    assertEquals(leave.status, 422);

    await role(bob, "Manager");
    assertEquals(await roleOf(bob), "Manager");
    await role(bob, "Member");
    assertEquals(await roleOf(bob), "Member");
  });

  await t.step("deleting requires being alone", async () => {
    const path = `/api/household/${home}`;
    assertEquals((await alice.client.request("DELETE", path)).status, 422);
    const self = await alice.client.request(
      "DELETE",
      `${path}/members/${alice.userId}`,
    );
    assertEquals(self.status, 422);
  });

  await t.step("removed members lose access", async () => {
    await alice.client.request(
      "DELETE",
      `/api/household/${home}/members/${bob.userId}`,
    );
    assertEquals(await roleOf(bob), undefined);
    assertEquals(
      await db("user_vault_access").where({ user_id: bob.userId }),
      [],
    );
    assertEquals((await unlock(bob, netflix)).status, 403);
  });

  await t.step("leaving removes access", async () => {
    await join(carol);
    assertEquals(await copiesFor(carol), 2);
    await carol.client.post("/api/homepage/leave-household", {
      householdID: String(home),
    });
    assertEquals(
      await db("user_vault_access").where({ user_id: carol.userId }),
      [],
    );
  });

  await t.step("repeated wrong passwords stop confirmations", async () => {
    for (let i = 0; i < 2; i++) {
      assertEquals((await unlock(alice, netflix, "wrong")).status, 422);
    }
    assertEquals((await unlock(alice, netflix, "wrong")).status, 429);
    assertEquals((await unlock(alice, netflix)).status, 429);
    await db("session_login_nonce").del(); // stands in for logging in again
  });

  await t.step("a new password keeps stored passwords readable", async () => {
    const page = await alice.client.get("/password");
    const changed = await alice.client.post("/api/account/password", {
      current: PASSWORD,
      next: "another passphrase",
      confirm: "another passphrase",
      nonce: nonceIn(page.text),
    });
    assertStringIncludes(changed.text, "Your password has been changed.");
    assertEquals((await unlock(alice, netflix, PASSWORD)).status, 422);
    await db("session_login_nonce").del();
    assertStringIncludes(
      (await unlock(alice, netflix, "another passphrase")).text,
      "hunter2",
    );
  });

  await t.step("delete household", async () => {
    const accesses = (await db("password_access_log")).length;
    const result = await alice.client.request(
      "DELETE",
      `/api/household/${home}`,
    );
    assertEquals(result.redirect, "/homepage");
    for (
      const table of [
        "household",
        "household_membership",
        "shared_account",
        "user_vault_access",
        "household_join_request",
      ] as const
    ) {
      assertEquals(await db(table), [], table);
    }
    assertEquals((await db("password_access_log")).length, accesses);
  });

  await t.step("leaving as the last member deletes", async () => {
    await bob.client.post("/api/homepage/create-household", {
      householdName: "Solo",
    });
    const row = await db("household").first();
    const result = await bob.client.post("/api/homepage/leave-household", {
      householdID: String(row!.household_id),
    });
    assertStringIncludes(result.text, "deleting household");
    assertStringIncludes(
      (await bob.client.get("/api/homepage/leave-dropdown")).text,
      "Not part of any households",
    );
  });
});
