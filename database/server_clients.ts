/**
 * Database clients for Deno: Postgres, and in-memory SQLite for tests. Kept
 * apart from knex.ts, which is also bundled for Workers, where neither
 * `libsql` (native code) nor `pg` can be used.
 */
import type { Knex } from "knex";
import Database from "libsql";

// @ts-ignore - internal knex dialect
const Client_BetterSQLite3 =
  (await import("knex/lib/dialects/better-sqlite3/index.js")).default;

class Client_LibSQL extends Client_BetterSQLite3 {
  _driver() {
    return Database;
  }
}

export const testConfig: Knex.Config = {
  // deno-lint-ignore no-explicit-any
  client: Client_LibSQL as any,
  connection: {
    filename: ":memory:",
  },
  useNullAsDefault: true,
};

export const postgresConfig = (url: string): Knex.Config => ({
  client: "pg",
  connection: url,
  pool: {
    min: 2,
    max: 10,
  },
});
