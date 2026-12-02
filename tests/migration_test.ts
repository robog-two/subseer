import { assert, assertEquals, assertRejects } from "@std/assert";
import {
  generateAccountSecrets,
  importPublicKey,
  unlockKey,
  userKeyOpts,
} from "../cryptography.ts";
import { db, isTest, migrationConfig } from "../database/knex.ts";
import { sendPending } from "../email.ts";
import { createLoginSession, issueNonce, SessionState } from "../sessions.ts";
import {
  captureMail,
  databaseTest,
  newUser,
  resetDatabase,
} from "./helpers.ts";

const OLD_MIGRATIONS = 3;

Deno.test({
  name: "migrating a populated database keeps users and passwords",
  // SQLite rebuilds tables to drop columns, which cascades to referencing rows.
  // It is only used for empty in-memory test databases, so run this on Postgres.
  ignore: isTest,
  sanitizeOps: false,
  sanitizeResources: false,
  async fn(t) {
    await resetDatabase();
    for (let i = 0; i < OLD_MIGRATIONS; i++) {
      await db.migrate.up(migrationConfig);
    }

    const password = "correct horse battery";
    const secrets = await generateAccountSecrets(password);
    const insert = async (table: string, row: object, id: string) =>
      (await db(table).insert(row).returning(id))[0][id] as number;

    const alice = await insert(
      "user_account",
      { username: "alice", ...secrets },
      "user_id",
    );
    const bob = await insert(
      "user_account",
      { username: "bob@old", ...secrets },
      "user_id",
    );
    const home = await insert(
      "household",
      { household_name: "Home", join_code: 123456 },
      "household_id",
    );
    // Old code compared roles without regard to case in places
    await db("household_membership").insert({
      user_id: alice,
      household_id: home,
      role: "manager" as "Manager",
    });
    const item = await insert(
      "shared_vault_password",
      { group_id: home, service_name: "Netflix", service_username: "a@x.test" },
      "item_id",
    );
    const publicKey = await importPublicKey(
      new Uint8Array(secrets.public_key),
    );
    const encrypted = new Uint8Array(
      await crypto.subtle.encrypt(
        userKeyOpts,
        publicKey,
        new TextEncoder().encode("hunter2"),
      ),
    );
    // Bob left the household earlier but still has a copy of the password
    await db("user_vault_access").insert([
      { user_id: alice, item_id: item, encrypted_service_password: encrypted },
      { user_id: bob, item_id: item, encrypted_service_password: encrypted },
    ]);

    const decryptAsAlice = async () => {
      const user = await db("user").where({ user_id: alice }).first();
      const row = await db("user_vault_access")
        .where({ user_id: alice, item_id: item }).first();
      const privateKey = await unlockKey(
        password,
        new Uint8Array(user!.password_salt),
        new Uint8Array(user!.encrypted_private_key),
      );
      return new TextDecoder().decode(
        await crypto.subtle.decrypt(
          userKeyOpts,
          privateKey,
          new Uint8Array(row!.encrypted_service_password),
        ),
      );
    };

    await t.step("migrate forward", async () => {
      await db.migrate.latest(migrationConfig);

      assertEquals(
        await db("user_by_username").select("*").orderBy("user_id"),
        [
          { username: "alice", user_id: alice },
          { username: "bob@old", user_id: bob },
        ],
      );
      assertEquals(await db("user_by_email").select("*"), []);
      assertEquals(
        (await db("household_membership").first())!.role,
        "Manager",
      );
      assertEquals(
        (await db("shared_account").first())!.household_id,
        home,
      );
      assertEquals(
        (await db("user_vault_access").select("user_id")).map((r) => r.user_id),
        [alice],
      );
      assert(!await db.schema.hasColumn("household", "join_code"));
      assert(!await db.schema.hasTable("jwt"));
      assertEquals(await decryptAsAlice(), "hunter2");
    });

    await t.step("new IDs do not collide with old ones", async () => {
      const next = await insert(
        "user",
        await generateAccountSecrets(password),
        "user_id",
      );
      assert(next > bob);
      await db("user").where({ user_id: next }).del();
    });

    await t.step("roll back", async () => {
      await db.migrate.rollback(migrationConfig);
      assertEquals(
        (await db("user_account").select("username").orderBy("user_id")).map(
          (r) => r.username,
        ),
        ["alice", "bob@old"],
      );
      assert((await db("household").first("join_code"))!.join_code >= 100000);
      assertEquals((await db("shared_vault_password").first())!.group_id, home);
      await assertRejects(async () =>
        await db("user_account").insert({ username: "alice", ...secrets })
      );
    });

    await t.step("migrate forward again", async () => {
      await db.migrate.latest(migrationConfig);
      assertEquals(await decryptAsAlice(), "hunter2");
    });
  },
});

/** Behavior which only Postgres has: triggers and locks. */

if (!isTest) {
  databaseTest("postgres", async (t) => {
    const mail = captureMail();
    const alice = await newUser(mail, "alice");
    const location = { ipAddress: "192.0.2.1", userAgent: "test" };

    await t.step("valid sessions need a login row", async () => {
      const id = await createLoginSession(location);
      await assertRejects(
        async () =>
          await db("session").where({ session_id: id })
            .update({ session_state_id: SessionState.LOGGED_IN }),
        Error,
        "cannot be in a valid state",
      );
    });

    await t.step("valid sessions cannot be expired", async () => {
      await assertRejects(
        async () =>
          await db("session")
            .where({ session_state_id: SessionState.LOGGED_IN })
            .update({ expires_at: new Date(Date.now() - 1000) }),
        Error,
        "cannot be in a valid state",
      );
    });

    await t.step("login history cannot be deleted", async () => {
      await assertRejects(
        async () => await db("session_logged_in").del(),
        Error,
        "never deleted",
      );
      await assertRejects(
        async () => await db("user").where({ user_id: alice.userId }).del(),
      );
    });

    await t.step("parallel requests cannot pass limits", async () => {
      const ip = { ...location, ipAddress: "192.0.2.2" };
      const results = await Promise.allSettled(
        Array.from({ length: 8 }, () => createLoginSession(ip)),
      );
      assertEquals(results.filter((r) => r.status === "fulfilled").length, 2);

      const id = (results.find((r) =>
        r.status === "fulfilled"
      ) as PromiseFulfilledResult<number>).value;
      for (let i = 0; i < 2; i++) {
        await issueNonce(id);
        await db("session_login_nonce").where({ session_id: id })
          .update({ used: true });
      }
      const nonces = await Promise.all(
        Array.from({ length: 8 }, () =>
          issueNonce(id)),
      );
      assertEquals(new Set(nonces).size, 1);
    });

    await t.step("overlapping sweeps send each message once", async () => {
      await db("email").insert(
        Array.from({ length: 5 }, (_, i) => ({
          message_content: `message ${i}`,
          recipient_user_id: alice.userId,
        })),
      );
      const before = mail.sent.length;
      await Promise.all([sendPending(), sendPending(), sendPending()]);
      assertEquals(mail.sent.length - before, 5);
    });

    await t.step("down migrations run", async () => {
      await db.raw("TRUNCATE session CASCADE");
      await db.migrate.rollback(migrationConfig, true);
      await db.migrate.latest(migrationConfig);
      assert(await db.schema.hasTable("session_states"));
    });
  });
}
