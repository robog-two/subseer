import knex from "knex";
import type { Knex } from "knex";
import { getBinding, getEnv, isTest, isWorkers } from "../crosscompat.ts";
import { type D1Database, knexConfigForD1 } from "./d1.ts";

export { isTest };

export const databaseUrl = (isTest ? undefined : getEnv("DATABASE_URL")) ??
  "postgresql://subseer:subseer@localhost:5432/subseer";

async function chooseConfig(): Promise<Knex.Config> {
  if (isWorkers) {
    // Looked up per query: while Cloudflare validates a deploy, this module
    // is loaded with no bindings at all, and must not fail then
    return knexConfigForD1({
      prepare(sql) {
        const d1 = getBinding<D1Database>("DB");
        if (!d1) throw new Error('The D1 binding "DB" is not configured');
        return d1.prepare(sql);
      },
    });
  }
  // Not a literal, so that bundling for Workers does not try to include them
  const clients = "./server_clients.ts";
  const { testConfig, postgresConfig } = await import(clients);
  return isTest ? testConfig : postgresConfig(databaseUrl);
}

export const migrationConfig: Knex.MigratorConfig = {
  directory: "./database/migrations",
  extension: "ts",
  tableName: "knex_migrations",
};

export const db = knex(await chooseConfig());

/** Postgres-only features (row locks, triggers) are skipped on SQLite and D1. */
export const isPostgres = !isTest && !isWorkers;

/**
 * Brings the schema up to date. D1 is migrated from outside with
 * `wrangler d1 migrations apply` (see database/d1/), not by the app.
 */
export async function runMigrations() {
  if (isWorkers) return;
  await db.migrate.latest(migrationConfig);
}

/**
 * Serializes transactions which count rows and then insert, so parallel
 * requests cannot slip past a limit. Released when the transaction ends.
 */
export async function advisoryLock(trx: Knex.Transaction, key: string) {
  if (isPostgres) {
    await trx.raw("SELECT pg_advisory_xact_lock(hashtext(?))", [key]);
  }
}

/** COUNT(*) as a number on both Postgres (string) and SQLite (number). */
export async function countRows(query: Knex.QueryBuilder): Promise<number> {
  const row = await query.count({ count: "*" }).first() as
    | { count: string | number }
    | undefined;
  return Number(row?.count ?? 0);
}

/**
 * Row types for the tables in diagrams/database_schema.mmd.
 *
 * Timestamps come back as a Date from Postgres and as epoch milliseconds from
 * SQLite, so always read them through `toDate`.
 */
export type Timestamp = Date | number | string;

export const toDate = (value: Timestamp): Date => new Date(value);

export type Role = "Manager" | "Member";

export interface UserRow {
  user_id: number;
  public_key: Uint8Array;
  password_salt: Uint8Array;
  encrypted_private_key: Uint8Array;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface UserByUsernameRow {
  username: string;
  user_id: number;
}

export interface UserByEmailRow {
  email_address: string;
  user_id: number;
}

export interface HouseholdRow {
  household_id: number;
  household_name: string;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface HouseholdMembershipRow {
  user_id: number;
  household_id: number;
  role: Role;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface HouseholdJoinRequestRow {
  join_request_id: number;
  user_id: number;
  household_id: number;
  expires_at: Timestamp;
  email_id: number;
}

export interface SharedAccountRow {
  item_id: number;
  household_id: number;
  service_name: string;
  service_username: string | null;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface UserVaultAccessRow {
  user_id: number;
  item_id: number;
  encrypted_service_password: Uint8Array;
  created_at: Timestamp;
  updated_at: Timestamp;
}

export interface SessionRow {
  session_id: number;
  session_state_id: number;
  ip_address: string;
  expires_at: Timestamp;
  user_agent: string;
}

export interface SessionLoginNonceRow {
  session_id: number;
  login_form_nonce: number;
  used: boolean | number;
}

export interface SessionLoggedInRow {
  session_id: number;
  user_id: number;
  session_token_hash: Uint8Array;
  logged_in_at: Timestamp;
}

export interface SessionTwostepRequestRow {
  twostep_request_id: number;
  approval_code_hash: Uint8Array;
  session_id: number;
  expires_at: Timestamp;
  email_id: number;
}

export interface EmailVerifyRequestRow {
  verify_request_id: number;
  user_id: number;
  email_address: string;
  expires_at: Timestamp;
  email_id: number;
}

export interface EmailRow {
  email_id: number;
  message_content: string;
  sender_user_id: number | null;
  recipient_user_id: number;
  sent_at: Timestamp | null;
}

export interface PasswordAccessLogRow {
  accessed_id: number;
  session_id: number;
  item_id: number;
  accessed_at: Timestamp;
}

declare module "knex/types/tables.js" {
  interface Tables {
    user: UserRow;
    user_by_username: UserByUsernameRow;
    user_by_email: UserByEmailRow;
    household: HouseholdRow;
    household_membership: HouseholdMembershipRow;
    household_join_request: HouseholdJoinRequestRow;
    shared_account: SharedAccountRow;
    user_vault_access: UserVaultAccessRow;
    session: SessionRow;
    session_login_nonce: SessionLoginNonceRow;
    session_logged_in: SessionLoggedInRow;
    session_twostep_request: SessionTwostepRequestRow;
    email_verify_request: EmailVerifyRequestRow;
    email: EmailRow;
    password_access_log: PasswordAccessLogRow;
  }
}
