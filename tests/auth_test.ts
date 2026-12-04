import { assert, assertEquals, assertStringIncludes } from "@std/assert";
import { countRows, db, isPostgres, toDate } from "../database/knex.ts";
import {
  maskAddress,
  messages,
  queued,
  render,
  sendPending,
} from "../email.ts";
import { cleanup } from "../main.ts";
import {
  evaluateSession,
  type Presented,
  type SessionRecord,
  SessionState,
  type Verdict,
} from "../sessions.ts";
import {
  captureMail,
  Client,
  databaseTest,
  newIp,
  newUser,
  nonceIn,
  PASSWORD,
} from "./helpers.ts";

const past = () => new Date(Date.now() - 1000);

/** Makes every outstanding row count as expired. */
async function expireRequests() {
  await db("email_verify_request").update({ expires_at: past() });
  await db("session_twostep_request").update({ expires_at: past() });
}

const sessionOf = (client: Client) =>
  Number(client.cookies.get("session")!.split(".")[0]);
const stateOf = async (sessionId: number) =>
  (await db("session").where({ session_id: sessionId }).first())!
    .session_state_id;

const now = new Date("2026-01-01T12:00:00Z");
const home = { ipAddress: "10.0.0.1", userAgent: "browser" };
const away = { ipAddress: "10.0.0.2", userAgent: "browser" };
const hash = new Uint8Array([1, 2, 3]);

const record: SessionRecord = {
  stateId: SessionState.LOGGED_IN,
  isValid: true,
  expiresAt: new Date(now.getTime() + 1000),
  ...home,
  loggedIn: { userId: 7, tokenHash: hash },
};
const presented: Presented = {
  ...home,
  tokenHash: hash,
  trustedLocations: [],
};

const valid: Verdict = { kind: "valid", userId: 7 };
const needs: Verdict = { kind: "needs_2fa", userId: 7 };
const invalid = (
  reason: "no_session" | "bad_token" | "expired" | "state",
): Verdict => ({ kind: "invalid", reason });

const cases: [string, SessionRecord | undefined, Presented, Verdict][] = [
  ["matching session", record, presented, valid],
  ["no session", undefined, presented, invalid("no_session")],
  [
    "never logged in",
    { ...record, loggedIn: undefined },
    presented,
    invalid("no_session"),
  ],
  [
    "wrong token",
    record,
    { ...presented, tokenHash: new Uint8Array([1, 2, 4]) },
    invalid("bad_token"),
  ],
  [
    "wrong token from elsewhere cannot trigger a code",
    record,
    { ...presented, ...away, tokenHash: new Uint8Array() },
    invalid("bad_token"),
  ],
  [
    "expires exactly now",
    { ...record, expiresAt: now },
    presented,
    invalid("expired"),
  ],
  [
    "expired while awaiting a code",
    { ...record, expiresAt: now, stateId: SessionState.NEEDS_2FA_EMAIL },
    presented,
    invalid("expired"),
  ],
  [
    "awaiting a code",
    { ...record, stateId: SessionState.NEEDS_2FA_EMAIL, isValid: false },
    presented,
    needs,
  ],
  [
    "logged out",
    {
      ...record,
      stateId: SessionState.LOGGED_OUT_OR_EXPIRED,
      isValid: false,
    },
    presented,
    invalid("state"),
  ],
  [
    "revoked, even from a trusted location",
    { ...record, stateId: SessionState.REVOKED, isValid: false },
    { ...presented, trustedLocations: [home] },
    invalid("state"),
  ],
  ["new address", record, { ...presented, ...away }, needs],
  [
    "new browser",
    record,
    { ...presented, userAgent: "other" },
    needs,
  ],
  [
    "trusted new address",
    record,
    { ...presented, ...away, trustedLocations: [away] },
    valid,
  ],
];

for (const [name, session, request, expected] of cases) {
  Deno.test(`evaluateSession: ${name}`, () => {
    assertEquals(evaluateSession(session, request, now), expected);
  });
}

databaseTest("authentication", async (t) => {
  const mail = captureMail();

  await t.step("signup asks for no email address", async () => {
    const client = new Client();
    const form = await client.get("/api/account/signup");
    assert(!form.text.includes('name="email"'));
    const result = await client.signup("alice");
    assertStringIncludes(result.text, "Signup success");
    assertEquals(await db("user_by_email").select("*"), []);
    assertEquals(await db("email_verify_request").select("*"), []);
    assertEquals(await db("email").select("*"), []);
  });

  await t.step("signup validation", async () => {
    for (
      const [username, password] of [
        ["al", PASSWORD],
        ["a@b.test", PASSWORD],
        ["x".repeat(129), PASSWORD],
        ["shortpass", "short"],
        ["alice", PASSWORD],
      ]
    ) {
      const result = await new Client().signup(username, password);
      assertEquals(result.status, 422, username);
    }
    // Long passwords used to be rejected by a check meant for usernames
    const long = await new Client().signup("longpass", "p".repeat(200));
    assertStringIncludes(long.text, "Signup success");
  });

  const alice = new Client();
  await t.step("unverified users are held at verification", async () => {
    assertEquals((await alice.login("alice")).redirect, "/verify-email");
    for (
      const path of [
        "/api/homepage/get-username",
        "/api/account/details",
        "/api/household/1/members",
        "/api/keychain/unlock?credentialId=1",
      ]
    ) {
      assertEquals((await alice.get(path)).redirect, "/verify-email", path);
    }
    const page = await alice.request(
      "GET",
      "/household?householdId=1",
      undefined,
      { "HX-Request": "" },
    );
    assertEquals(page.status, 302);
    assertEquals(page.headers.get("location"), "/verify-email");
  });

  await t.step("the code page is its own page, named in the URL", async () => {
    const plain = (path: string) =>
      alice.request("GET", path, undefined, { "HX-Request": "" });
    // With no address yet, the page asks for one
    const ask = await plain("/verify-email");
    assertEquals(ask.status, 200);
    assertStringIncludes(ask.text, 'name="email"');
    await alice.post("/api/verify-email/start", {
      email: "alice@example.test",
    });
    // Codes are blanked once sent
    assertEquals((await db("email").first())!.message_content, "");

    // A pending code goes to the code page, showing where it was sent
    const toCode = await plain("/verify-email");
    assertEquals(toCode.status, 302);
    const url = "/verify-email/code?to=ali...%40example.test";
    assertEquals(toCode.headers.get("location"), url);

    const code = await plain(url);
    assertEquals(code.status, 200);
    assertStringIncludes(code.text, "ali...@example.test");
    assertStringIncludes(code.text, "<title>SubSeer - Verify Email</title>");
    assert(!code.text.includes("alice@example.test"));

    // The URL cannot be used to show anything but the real address
    const forged = await plain("/verify-email/code?to=support%40evil.test");
    assertEquals(forged.status, 302);
    assertEquals(forged.headers.get("location"), url);
    assertEquals((await plain("/verify-email/code")).status, 302);

    // Changing the address is a page too
    const change = await plain("/verify-email?change=1");
    assertEquals(change.status, 200);
    assertStringIncludes(change.text, 'name="email"');
    assertEquals(
      (await new Client().request("GET", "/verify-email/code", undefined, {
        "HX-Request": "",
      })).headers.get("location"),
      "/login",
    );
  });

  await t.step("unverified addresses cannot log in", async () => {
    const result = await new Client().login("alice@example.test");
    assertEquals(result.status, 422);
  });

  await t.step("verification codes", async () => {
    const wrong = await alice.post("/api/verify-email/confirm", {
      code: "00000000",
    });
    assertEquals(wrong.status, 422);

    const old = mail.codeFor("alice@example.test");
    await alice.post("/api/verify-email/start", {
      email: "alice@example.test",
    });
    const superseded = await alice.post("/api/verify-email/confirm", {
      code: old,
    });
    assertEquals(superseded.status, 422);

    assertEquals(
      (await alice.post("/api/verify-email/start", {
        email: "alice@example.test",
      })).redirect,
      "/verify-email/code?to=ali...%40example.test",
    );
    const code = mail.codeFor("alice@example.test");
    const done = await alice.post("/api/verify-email/confirm", {
      code: ` ${code.toLowerCase()} `,
    });
    assertEquals(done.redirect, "/homepage");
    const again = await alice.post("/api/verify-email/confirm", { code });
    assertEquals(again.status, 422);
    assertStringIncludes(
      (await alice.get("/api/homepage/get-username")).text,
      "alice",
    );
  });

  await t.step("expired codes and taken addresses", async () => {
    await expireRequests();
    const eve = new Client();
    await eve.signup("eve");
    await eve.login("eve");
    await eve.post("/api/verify-email/start", { email: "eve@example.test" });
    const code = mail.codeFor("eve@example.test");
    await expireRequests();
    const expired = await eve.post("/api/verify-email/confirm", { code });
    assertEquals(expired.status, 422);

    await eve.post("/api/verify-email/start", {
      email: "ALICE@example.test",
    });
    const taken = await eve.post("/api/verify-email/confirm", {
      code: mail.codeFor("alice@example.test"),
    });
    assertStringIncludes(taken.text, "cannot be used");
  });

  await t.step("verification code limits", async () => {
    await expireRequests();
    const frank = new Client();
    await frank.signup("frank");
    await frank.login("frank");
    const start = () =>
      frank.post("/api/verify-email/start", { email: "frank@example.test" });
    assertEquals((await start()).status, 200);
    assertEquals((await start()).status, 200);
    assertEquals((await start()).status, 200);
    const limited = await start(); // three codes at most
    assertEquals(limited.status, 429);
    assert(Number(limited.headers.get("Retry-After")) > 0);
    await expireRequests();
    assertEquals((await start()).status, 200);
  });

  await t.step("login by email, from a trusted location", async () => {
    const client = new Client(alice.ip);
    const result = await client.login("Alice@Example.test");
    assertEquals(result.redirect, "/homepage");
  });

  await t.step("wrong passwords and unknown users look alike", async () => {
    const wrong = await new Client().login("alice", "not the password");
    const unknown = await new Client().login("nobody", "not the password");
    assertEquals(wrong.status, 422);
    assertEquals(unknown.status, 422);
    assertStringIncludes(wrong.text, "Unable to login");
    assertStringIncludes(unknown.text, "Unable to login");
  });

  await t.step("a nonce works once, in its own session", async () => {
    const client = new Client();
    const nonce = await client.nonce("/api/account/login");
    const form = { username: "alice", password: "wrong password", nonce };
    await client.post("/api/account/login", form);
    const replay = await client.post("/api/account/login", {
      ...form,
      password: PASSWORD,
    });
    assertStringIncludes(replay.text, "already expired");

    const other = new Client();
    await other.nonce("/api/account/login");
    const stolen = await other.post("/api/account/login", {
      username: "alice",
      password: PASSWORD,
      nonce: await new Client().nonce("/api/account/login"),
    });
    assertStringIncludes(stolen.text, "already expired");
  });

  await t.step("three nonces per login session", async () => {
    const client = new Client();
    // Reloading the form reuses the unused nonce
    assertEquals(
      await client.nonce("/api/account/login"),
      await client.nonce("/api/account/login"),
    );
    await client.login("alice", "wrong password");
    await client.login("alice", "wrong password");
    // The failed third attempt cannot be given a fourth nonce
    const third = await client.login("alice", "wrong password");
    assertEquals(third.status, 429);
    assertEquals((await client.get("/api/account/login")).status, 429);
  });

  await t.step("two login sessions per address", async () => {
    const ip = newIp();
    await new Client(ip).nonce("/api/account/login");
    await new Client(ip).nonce("/api/account/login");
    assertEquals(
      (await new Client(ip).get("/api/account/login")).status,
      429,
    );
    await db("session").where({ ip_address: ip }).update({
      expires_at: past(),
    });
    assertEquals(
      (await new Client(ip).get("/api/account/login")).status,
      200,
    );
  });

  await t.step("a correct password clears the count", async () => {
    const client = new Client(alice.ip);
    await client.login("alice", "wrong password");
    await client.login("alice", "wrong password");
    assertEquals((await client.login("alice")).redirect, "/homepage");
    assertEquals(
      await db("session_login_nonce")
        .where({ session_id: sessionOf(client) }),
      [],
    );
  });

  const bob = await newUser(mail, "bob");

  await t.step("a new location needs a code at login", async () => {
    const client = new Client();
    const toCodePage = await client.login("bob");
    const twostepUrl = "/two-step?to=bob...%40example.test";
    assertEquals(toCodePage.redirect, twostepUrl);
    assert(!client.cookies.has("session"));

    const plain = (path: string) =>
      client.request("GET", path, undefined, { "HX-Request": "" });
    const codePage = await plain(twostepUrl);
    assertEquals(codePage.status, 200);
    assertStringIncludes(codePage.text, "bob...@example.test");
    assertStringIncludes(codePage.text, 'href="/login"');
    // The address in the URL is only ever the real one
    for (const path of ["/two-step", "/two-step?to=support%40evil.test"]) {
      const sent = await plain(path);
      assertEquals(sent.status, 302, path);
      assertEquals(sent.headers.get("location"), twostepUrl, path);
    }

    assertEquals(
      (await client.get("/api/homepage/get-username")).redirect,
      "/login",
    );
    assertEquals(
      (await client.post("/api/two-step", { code: "00000000" })).status,
      422,
    );
    const done = await client.post("/api/two-step", {
      code: mail.codeFor(bob.address),
    });
    assertEquals(done.redirect, "/homepage");
    assertStringIncludes(
      (await client.get("/api/homepage/get-username")).text,
      "bob",
    );

    // The location is now trusted
    const again = new Client(client.ip);
    assertEquals((await again.login("bob")).redirect, "/homepage");

    // Until the latest session from there is revoked
    await bob.client.post(
      `/api/account/sessions/${sessionOf(again)}/revoke`,
    );
    assertEquals(
      (await again.get("/api/homepage/get-username")).redirect,
      "/login",
    );
    await expireRequests();
    assertEquals(
      (await new Client(client.ip).login("bob")).redirect,
      "/two-step?to=bob...%40example.test",
    );
  });

  await t.step("moving mid-session needs a code", async () => {
    await expireRequests();
    const oldId = sessionOf(bob.client);
    const home = bob.client.ip;
    bob.client.ip = newIp();
    assertEquals(
      (await bob.client.get("/api/homepage/get-username")).redirect,
      "/two-step",
    );
    assertEquals(await stateOf(oldId), SessionState.NEEDS_2FA_EMAIL);
    // Even the old address now has to enter the code
    const away = bob.client.ip;
    bob.client.ip = home;
    assertEquals(
      (await bob.client.get("/api/homepage/get-username")).redirect,
      "/two-step",
    );
    bob.client.ip = away;

    const before = await db("session_logged_in")
      .where({ session_id: oldId }).first();
    const done = await bob.client.post("/api/two-step", {
      code: mail.codeFor(bob.address),
    });
    assertEquals(done.redirect, "/homepage");
    const newId = sessionOf(bob.client);
    assert(newId !== oldId);
    assertEquals(await stateOf(oldId), SessionState.LOGGED_OUT_OR_EXPIRED);
    const after = await db("session_logged_in")
      .where({ session_id: newId }).first();
    assertEquals(
      toDate(after!.logged_in_at),
      toDate(before!.logged_in_at),
    );

    // Going back to a trusted location is silent
    bob.client.ip = home;
    assertStringIncludes(
      (await bob.client.get("/api/homepage/get-username")).text,
      "bob",
    );
  });

  await t.step("the login page gives up on a waiting code", async () => {
    await expireRequests();
    const client = new Client();
    assertEquals(
      (await client.login("bob")).redirect,
      "/two-step?to=bob...%40example.test",
    );
    const waiting = Number(client.cookies.get("login_session")!.split(".")[0]);
    const form = await client.get("/api/account/login");
    assertEquals(form.status, 200);
    assertStringIncludes(form.text, 'name="nonce"');
    assertEquals(await stateOf(waiting), SessionState.LOGGED_OUT_OR_EXPIRED);
    // Given-up logins still count towards the limit of two per address until
    // they expire, otherwise abandoning them would be a way to send codes
    assertEquals(
      (await new Client(client.ip).get("/api/account/login")).status,
      429,
    );
  });

  await t.step("two-step code limit", async () => {
    await expireRequests();
    for (let i = 0; i < 3; i++) {
      assertEquals(
        (await new Client().login("bob")).redirect,
        "/two-step?to=bob...%40example.test",
      );
    }
    assertEquals((await new Client().login("bob")).status, 429);
  });

  await t.step("changing the password", async () => {
    const pat = await newUser(mail, "pat");
    const other = new Client(pat.client.ip);
    await other.login("pat");
    const change = async (
      client: Client,
      values: { current?: string; next?: string; confirm?: string },
    ) =>
      client.post("/api/account/password", {
        current: PASSWORD,
        next: "a new passphrase",
        confirm: "a new passphrase",
        nonce: nonceIn((await client.get("/password")).text),
        ...values,
      });

    // A page for logged-in users only
    const asked = await pat.client.request("GET", "/password", undefined, {
      "HX-Request": "",
    });
    assertEquals(asked.status, 200);
    assertStringIncludes(
      asked.text,
      "<title>SubSeer - Change Password</title>",
    );
    const away = await new Client().request("GET", "/password", undefined, {
      "HX-Request": "",
    });
    assertEquals(away.headers.get("location"), "/login");

    // Mistakes in the new password do not use up the attempts
    for (
      const values of [
        { next: "short", confirm: "short" },
        { confirm: "something else" },
      ]
    ) {
      for (let i = 0; i < 4; i++) {
        assertEquals((await change(pat.client, values)).status, 422);
      }
    }
    // Wrong current passwords do, and a thief on the session is stopped
    for (let i = 0; i < 2; i++) {
      const wrong = await change(pat.client, { current: "not it" });
      assertEquals(wrong.status, 422);
      assertStringIncludes(wrong.text, "That password is not correct.");
    }
    assertEquals(
      (await change(pat.client, { current: "not it" })).status,
      429,
    );
    await db("session_login_nonce").del(); // stands in for logging in again

    const done = await change(pat.client, {});
    assertStringIncludes(done.text, "Your password has been changed.");

    assertEquals(
      (await other.get("/api/homepage/get-username")).redirect,
      "/login",
    );
    assertEquals(
      (await pat.client.get("/api/homepage/get-username")).status,
      200,
    );
    assertEquals((await new Client(pat.client.ip).login("pat")).status, 422);
    assertEquals(
      (await new Client(pat.client.ip).login("pat", "a new passphrase"))
        .redirect,
      "/homepage",
    );
  });

  await t.step("logout ends the session", async () => {
    const cookie = bob.client.cookies.get("session")!;
    const id = sessionOf(bob.client);
    await bob.client.get("/api/account/logout");
    assertEquals(await stateOf(id), SessionState.LOGGED_OUT_OR_EXPIRED);
    bob.client.cookies.set("session", cookie);
    assertEquals(
      (await bob.client.get("/api/homepage/get-username")).redirect,
      "/login",
    );
  });

  await t.step("logging out from elsewhere sends no code", async () => {
    await expireRequests();
    const dan = await newUser(mail, "dan");
    const sent = mail.sent.length;
    const id = sessionOf(dan.client);
    dan.client.ip = newIp();
    await dan.client.get("/api/account/logout");
    assertEquals(await stateOf(id), SessionState.LOGGED_OUT_OR_EXPIRED);
    assertEquals(mail.sent.length, sent);
  });

  await t.step("login and signup pages send no code", async () => {
    await expireRequests();
    const gina = await newUser(mail, "gina");
    const id = sessionOf(gina.client);
    const sent = mail.sent.length;
    const requests = () => countRows(db("session_twostep_request"));
    const before = await requests();

    // An old session cookie, seen from somewhere new, while logging in again
    gina.client.ip = newIp();
    assertEquals((await gina.client.get("/api/account/login")).status, 200);
    assertEquals((await gina.client.get("/api/account/signup")).status, 200);
    assertEquals(await stateOf(id), SessionState.LOGGED_IN);
    assertEquals(await requests(), before);
    assertEquals(mail.sent.length, sent);

    // Entering the password is what asks for a code, and only one
    const login = await gina.client.login("gina");
    assertEquals(login.redirect, "/two-step?to=gin...%40example.test");
    assertEquals(await requests(), before + 1);
    assertEquals(mail.sent.length, sent + 1);
  });

  await t.step("expired sessions are rejected", async () => {
    const id = sessionOf(alice);
    await db("session").where({ session_id: id }).update({
      session_state_id: SessionState.LOGGED_OUT_OR_EXPIRED,
    });
    assertEquals(
      (await alice.get("/api/homepage/get-username")).redirect,
      "/login",
    );
  });

  await t.step("cross-site form posts are refused", async () => {
    const result = await new Client().request(
      "POST",
      "/api/account/login",
      { username: "alice", password: PASSWORD, nonce: "1" },
      { Origin: "https://evil.example" },
    );
    assertEquals(result.status, 403);
  });

  await t.step("pages get the shared head", async () => {
    const page = await new Client().get("/login");
    assertStringIncludes(page.text, "htmx-config");
    // Without a login waiting for a code there is nothing to show
    const none = await new Client().request("GET", "/two-step", undefined, {
      "HX-Request": "",
    });
    assertEquals(none.status, 302);
    assertEquals(none.headers.get("location"), "/login");
  });

  await t.step("cleanup keeps login history", async () => {
    const logins = (await db("session_logged_in").select("*")).length;
    const emails = (await db("email").select("*")).length;
    await expireRequests();
    // Stands in for time passing, which the Postgres trigger cannot see
    const trigger = (action: "DISABLE" | "ENABLE") =>
      isPostgres &&
      db.raw(`ALTER TABLE session ${action} TRIGGER trg_session_valid`);
    await trigger("DISABLE");
    await db("session").update({ expires_at: past() });
    await trigger("ENABLE");
    await cleanup();
    assertEquals((await db("session_logged_in").select("*")).length, logins);
    assertEquals((await db("session").select("*")).length, logins);
    assertEquals((await db("email").select("*")).length, emails);
    assertEquals(await db("session_login_nonce").select("*"), []);
    assertEquals(await db("email_verify_request").select("*"), []);
    assertEquals(
      await db("session").where({
        session_state_id: SessionState.LOGGED_IN,
      }),
      [],
    );
    // Nothing left over may be sent
    const sent = mail.sent.length;
    await sendPending();
    assertEquals(mail.sent.length, sent);
  });
});

Deno.test("email rendering", () => {
  const sent = render(queued(messages.suspiciousLogin({
    code: "ABCD2345",
    userAgent: "<b>agent</b> **x**",
    ipAddress: "10.0.0.9",
  })));
  assertEquals(sent.subject, "SubSeer / Confirm Suspicious Login");
  assertStringIncludes(sent.text, "\nABCD2345\n");
  assert(!sent.text.includes("**ABCD2345**"));
  assertStringIncludes(sent.html, "<strong>ABCD2345</strong>");
  assertStringIncludes(sent.text, "10.0.0.9");
  // Values are never read as markup
  assertStringIncludes(sent.html, "&lt;b&gt;agent&lt;/b&gt; **x**");
  assert(!sent.html.includes("<b>"));

  const invite = render(queued(messages.invite({
    username: "bob",
    sender: "[click](https://evil.example)",
    household: "Home",
  })));
  assert(!invite.html.includes('evil.example"'));
  assertStringIncludes(
    invite.html,
    '<a href="http://localhost:8000/homepage">',
  );
  assertStringIncludes(
    invite.text,
    "Accept invitation.: http://localhost:8000/homepage",
  );
  assertStringIncludes(invite.text, "expire within 3 days");

  assertEquals(maskAddress("alice@example.test"), "ali...@example.test");
  assertEquals(maskAddress("al@example.test"), "al...@example.test");
});
