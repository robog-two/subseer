import type { Knex } from "knex";
import { toBase64 } from "../../crosscompat.ts";

// Users =====================================================================

/**
 * `user_account` becomes `user`, with login identifiers in their own tables.
 *
 * Data is only preserved on Postgres: SQLite drops a column by rebuilding the
 * table, which cascades to referencing rows. SQLite databases here are always
 * empty in-memory ones.
 */
async function splitUserUp(knex: Knex) {
  await knex.schema.renameTable("user_account", "user");

  await knex.schema.createTable("user_by_username", (t) => {
    t.string("username", 255).notNullable().primary();
    t.integer("user_id").notNullable().unique()
      .references("user_id").inTable("user").onDelete("CASCADE");
  });

  const users: { user_id: number; username: string }[] = await knex("user")
    .select("user_id", "username");

  // Email addresses may now be used to log in, so these are worth reviewing
  const ambiguous = users.filter((u) => u.username.includes("@"));
  if (ambiguous.length > 0) {
    console.warn(
      `${ambiguous.length} existing username(s) contain "@". A verified email ` +
        "address equal to one of them will take priority at login. user_id: " +
        ambiguous.map((u) => u.user_id).join(", "),
    );
  }

  await knex.batchInsert("user_by_username", users, 100);

  await knex.schema.alterTable("user", (t) => {
    t.dropUnique(["username"], "user_account_username_unique");
  });
  await knex.schema.alterTable("user", (t) => {
    t.dropColumn("username");
  });

  // Starts empty: rows are only written once an address has been verified
  await knex.schema.createTable("user_by_email", (t) => {
    t.string("email_address", 320).notNullable().primary();
    t.integer("user_id").notNullable().unique()
      .references("user_id").inTable("user").onDelete("CASCADE");
  });
}

async function splitUserDown(knex: Knex) {
  await knex.schema.dropTableIfExists("user_by_email");

  await knex.schema.alterTable("user", (t) => {
    t.string("username", 255);
  });

  const names: { user_id: number; username: string }[] = await knex(
    "user_by_username",
  ).select("user_id", "username");
  for (const { user_id, username } of names) {
    await knex("user").where({ user_id }).update({ username });
  }

  await knex.schema.alterTable("user", (t) => {
    t.string("username", 255).notNullable().alter();
    t.unique(["username"], { indexName: "user_account_username_unique" });
  });

  await knex.schema.dropTableIfExists("user_by_username");
  await knex.schema.renameTable("user", "user_account");
}

// Households and shared accounts ============================================

async function sharedAccountUp(knex: Knex) {
  await knex.schema.renameTable("shared_vault_password", "shared_account");
  await knex.schema.alterTable("shared_account", (t) => {
    t.renameColumn("group_id", "household_id");
  });

  await knex("household_membership")
    .whereRaw("lower(trim(??)) = ?", ["role", "manager"])
    .update({ role: "Manager" });
  await knex("household_membership")
    .whereNot({ role: "Manager" })
    .update({ role: "Member" });
  if (knex.client.config.client === "pg") {
    await knex.raw("ALTER TABLE ?? ALTER COLUMN ?? SET DEFAULT 'Member'", [
      "household_membership",
      "role",
    ]);
  }

  // Leaving a household used to keep the member's copies of its passwords
  await knex("user_vault_access as uva")
    .whereNotExists(function () {
      this.select(knex.raw("1"))
        .from("shared_account as sa")
        .join(
          "household_membership as hm",
          "hm.household_id",
          "sa.household_id",
        )
        .whereRaw("?? = ??", ["sa.item_id", "uva.item_id"])
        .whereRaw("?? = ??", ["hm.user_id", "uva.user_id"]);
    })
    .del();

  await knex.schema.alterTable("household", (t) => {
    t.dropUnique(["join_code"]);
  });
  await knex.schema.alterTable("household", (t) => {
    t.dropColumn("join_code");
  });
}

async function sharedAccountDown(knex: Knex) {
  await knex.schema.alterTable("household", (t) => {
    t.integer("join_code");
  });

  // The old codes are gone, so hand out new unique ones
  const households: { household_id: number }[] = await knex("household")
    .select("household_id");
  const used = new Set<number>();
  for (const { household_id } of households) {
    let join_code: number;
    do {
      join_code = 100000 +
        (crypto.getRandomValues(new Uint32Array(1))[0] % 900000);
    } while (used.has(join_code));
    used.add(join_code);
    await knex("household").where({ household_id }).update({ join_code });
  }

  await knex.schema.alterTable("household", (t) => {
    t.integer("join_code").notNullable().alter();
    t.unique(["join_code"]);
  });

  if (knex.client.config.client === "pg") {
    await knex.raw("ALTER TABLE ?? ALTER COLUMN ?? SET DEFAULT 'member'", [
      "household_membership",
      "role",
    ]);
  }

  await knex.schema.alterTable("shared_account", (t) => {
    t.renameColumn("household_id", "group_id");
  });
  await knex.schema.renameTable("shared_account", "shared_vault_password");
}

// Sessions ==================================================================

// IDs are fixed: services/session_policy.ts refers to them
const SESSION_STATES = [
  { session_state_id: 1, friendly_name: "LOGIN_NONCE", is_valid: false },
  { session_state_id: 2, friendly_name: "NEEDS_2FA_EMAIL", is_valid: false },
  { session_state_id: 3, friendly_name: "LOGGED_IN", is_valid: true },
  {
    session_state_id: 4,
    friendly_name: "LOGGED_OUT_OR_EXPIRED",
    is_valid: false,
  },
  { session_state_id: 5, friendly_name: "REVOKED", is_valid: false },
];

async function sessionsUp(knex: Knex) {
  await knex.schema.createTable("session_states", (t) => {
    t.integer("session_state_id").notNullable().primary();
    t.string("friendly_name", 64).notNullable().unique();
    t.boolean("is_valid").notNullable();
  });
  await knex("session_states").insert(SESSION_STATES);

  await knex.schema.createTable("session", (t) => {
    t.increments("session_id").primary();
    t.integer("session_state_id").notNullable()
      .references("session_state_id").inTable("session_states");
    t.text("ip_address").notNullable();
    t.timestamp("expires_at", { useTz: true }).notNullable();
    t.text("user_agent").notNullable();
    t.index("ip_address", "idx_session_ip_address");
    t.index("expires_at", "idx_session_expires_at");
  });

  await knex.schema.createTable("session_login_nonce", (t) => {
    t.integer("session_id").notNullable()
      .references("session_id").inTable("session").onDelete("CASCADE");
    t.integer("login_form_nonce").notNullable().primary();
    t.boolean("used").notNullable().defaultTo(false);
    t.index("session_id", "idx_session_login_nonce_session");
  });

  // A permanent record of logins, so nothing here cascades
  await knex.schema.createTable("session_logged_in", (t) => {
    t.integer("session_id").notNullable().primary()
      .references("session_id").inTable("session");
    t.integer("user_id").notNullable()
      .references("user_id").inTable("user");
    t.binary("session_token_hash").notNullable();
    t.timestamp("logged_in_at", { useTz: true }).notNullable();
    t.index("user_id", "idx_session_logged_in_user");
  });

  // No foreign keys: history must survive deleted accounts
  await knex.schema.createTable("password_access_log", (t) => {
    t.increments("accessed_id").primary();
    t.integer("session_id").notNullable();
    t.integer("item_id").notNullable();
    t.timestamp("accessed_at", { useTz: true }).notNullable();
    t.index("session_id", "idx_password_access_log_session");
    t.index("item_id", "idx_password_access_log_item");
    t.index("accessed_at", "idx_password_access_log_accessed_at");
  });

  if (knex.client.config.client === "pg") {
    // A session in a valid state must be unexpired and have a login token.
    // Checked at commit, so both rows may be written in either order.
    await knex.raw(`
      CREATE OR REPLACE FUNCTION assert_valid_session()
      RETURNS TRIGGER AS $$
      BEGIN
        IF EXISTS (
          SELECT 1 FROM session s
          JOIN session_states st ON st.session_state_id = s.session_state_id
          WHERE s.session_id = NEW.session_id
            AND st.is_valid
            AND (
              s.expires_at <= now()
              OR NOT EXISTS (
                SELECT 1 FROM session_logged_in l
                WHERE l.session_id = s.session_id
                  AND length(l.session_token_hash) > 0
              )
            )
        ) THEN
          RAISE EXCEPTION 'session % cannot be in a valid state', NEW.session_id
            USING ERRCODE = 'check_violation';
        END IF;
        RETURN NULL;
      END;
      $$ LANGUAGE plpgsql;
    `);
    await knex.raw(`
      CREATE CONSTRAINT TRIGGER trg_session_valid
        AFTER INSERT OR UPDATE ON session
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION assert_valid_session();
    `);
    await knex.raw(`
      CREATE CONSTRAINT TRIGGER trg_session_logged_in_valid
        AFTER UPDATE ON session_logged_in
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION assert_valid_session();
    `);
    await knex.raw(`
      CREATE OR REPLACE FUNCTION forbid_login_history_delete()
      RETURNS TRIGGER AS $$
      BEGIN
        RAISE EXCEPTION 'session_logged_in rows are never deleted'
          USING ERRCODE = 'restrict_violation';
      END;
      $$ LANGUAGE plpgsql;
    `);
    await knex.raw(`
      CREATE TRIGGER trg_session_logged_in_no_delete
        BEFORE DELETE ON session_logged_in
        FOR EACH ROW EXECUTE FUNCTION forbid_login_history_delete();
    `);
  }

  // Replaced by the session tables. Everyone has to log in again.
  await knex.schema.dropTableIfExists("may_login_nonce");
  await knex.schema.dropTableIfExists("jwt");
}

async function sessionsDown(knex: Knex) {
  await knex.schema.dropTableIfExists("password_access_log");
  await knex.schema.dropTableIfExists("session_logged_in");
  await knex.schema.dropTableIfExists("session_login_nonce");
  await knex.schema.dropTableIfExists("session");
  await knex.schema.dropTableIfExists("session_states");

  if (knex.client.config.client === "pg") {
    await knex.raw("DROP FUNCTION IF EXISTS assert_valid_session CASCADE");
    await knex.raw(
      "DROP FUNCTION IF EXISTS forbid_login_history_delete CASCADE",
    );
  }

  await knex.schema.createTable("may_login_nonce", (t) => {
    t.integer("nonce").notNullable().primary().index();
    t.timestamp("expires_at", { useTz: true }).notNullable();
  });
  await knex.schema.createTable("jwt", (t) => {
    t.integer("id").notNullable().primary().index();
    t.string("token", 2048).notNullable();
  });
  await knex("jwt").insert({
    id: 1,
    token: toBase64(crypto.getRandomValues(new Uint8Array(512))),
  });
}

// Email and requests ========================================================

async function emailUp(knex: Knex) {
  await knex.schema.createTable("email", (t) => {
    t.increments("email_id").primary();
    t.text("message_content").notNullable();
    t.integer("sender_user_id").nullable()
      .references("user_id").inTable("user").onDelete("SET NULL");
    t.integer("recipient_user_id").notNullable()
      .references("user_id").inTable("user").onDelete("CASCADE");
    t.timestamp("sent_at", { useTz: true }).nullable();
    t.index("sent_at", "idx_email_sent_at");
    t.index("recipient_user_id", "idx_email_recipient");
  });

  const emailColumn = (t: Knex.CreateTableBuilder) =>
    t.integer("email_id").notNullable().unique()
      .references("email_id").inTable("email").onDelete("CASCADE");

  // Keeps every invite over time, so (user_id, household_id) is not unique
  await knex.schema.createTable("household_join_request", (t) => {
    t.increments("join_request_id").primary();
    t.integer("user_id").notNullable()
      .references("user_id").inTable("user").onDelete("CASCADE");
    t.integer("household_id").notNullable()
      .references("household_id").inTable("household").onDelete("CASCADE");
    t.timestamp("expires_at", { useTz: true }).notNullable();
    emailColumn(t);
    t.index(
      ["user_id", "household_id", "expires_at"],
      "idx_household_join_request_pair",
    );
    t.index("expires_at", "idx_household_join_request_expires_at");
  });

  await knex.schema.createTable("email_verify_request", (t) => {
    t.increments("verify_request_id").primary();
    t.integer("user_id").notNullable()
      .references("user_id").inTable("user").onDelete("CASCADE");
    t.string("email_address", 320).notNullable();
    t.timestamp("expires_at", { useTz: true }).notNullable();
    emailColumn(t);
    t.index("user_id", "idx_email_verify_request_user");
    t.index("email_address", "idx_email_verify_request_address");
    t.index("expires_at", "idx_email_verify_request_expires_at");
  });

  await knex.schema.createTable("session_twostep_request", (t) => {
    t.increments("twostep_request_id").primary();
    t.binary("approval_code_hash").notNullable();
    t.integer("session_id").notNullable().unique()
      .references("session_id").inTable("session").onDelete("CASCADE");
    t.timestamp("expires_at", { useTz: true }).notNullable();
    emailColumn(t);
    t.index("expires_at", "idx_session_twostep_request_expires_at");
  });
}

async function emailDown(knex: Knex) {
  await knex.schema.dropTableIfExists("session_twostep_request");
  await knex.schema.dropTableIfExists("email_verify_request");
  await knex.schema.dropTableIfExists("household_join_request");
  await knex.schema.dropTableIfExists("email");
}

// The whole change ==========================================================

export async function up(knex: Knex) {
  await splitUserUp(knex);
  await sharedAccountUp(knex);
  await sessionsUp(knex);
  await emailUp(knex);
}

export async function down(knex: Knex) {
  await emailDown(knex);
  await sessionsDown(knex);
  await sharedAccountDown(knex);
  await splitUserDown(knex);
}
