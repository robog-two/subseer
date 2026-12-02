/**
 * A Knex client for Cloudflare D1, built on Knex's own SQLite dialect so that
 * queries compile exactly as they do for the in-memory SQLite used by tests.
 *
 * D1 differs from a normal SQLite driver in ways handled here:
 *  - Values: `Date` and `undefined` cannot be bound, and BLOBs come back as
 *    arrays of numbers (https://developers.cloudflare.com/d1/worker-api/).
 *  - Transactions: D1 rejects BEGIN, COMMIT, ROLLBACK and SAVEPOINT from a
 *    Worker. Only `batch()` is atomic, and it cannot hold a read in the middle.
 *    The statements of a Knex transaction are therefore run one at a time,
 *    **without** atomicity or rollback. See README "Cloudflare Workers".
 */
import type { Knex } from "knex";

// @ts-ignore - internal knex dialect
const Client_SQLite3 = (await import("knex/lib/dialects/sqlite3/index.js"))
  .default;

export interface D1Result {
  results?: Record<string, unknown>[];
  meta: { last_row_id: number; changes: number };
}

export interface D1Statement {
  bind(...values: unknown[]): D1Statement;
  all(): Promise<D1Result>;
}

export interface D1Database {
  prepare(sql: string): D1Statement;
}

const TRANSACTION_CONTROL =
  /^\s*(BEGIN|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE)\b/i;

function bindable(value: unknown): unknown {
  if (value === undefined) return null;
  if (value instanceof Date) return value.valueOf();
  if (typeof value === "boolean") return Number(value);
  return value;
}

/** D1 returns a BLOB as number[]; the rest of the app expects bytes. */
function fromD1(row: Record<string, unknown>): Record<string, unknown> {
  for (const key in row) {
    if (Array.isArray(row[key])) {
      row[key] = new Uint8Array(row[key] as number[]);
    }
  }
  return row;
}

class Client_D1 extends Client_SQLite3 {
  // Set by knexConfigForD1. It cannot travel in the connection settings, which
  // Knex deep-copies, and a copy of a binding does not work.
  d1?: D1Database;

  _driver() {
    return {};
  }

  // There is nothing to open, close or share: every query is one call to the
  // binding. Skipping Knex's pool also keeps promises inside the request which
  // made them, as Workers require.
  acquireConnection() {
    // Not the binding itself: Knex tags connections with extra properties
    return Promise.resolve({ d1: this.d1 as D1Database });
  }

  releaseConnection() {
    return Promise.resolve();
  }

  async _query(
    connection: { d1: D1Database },
    obj: {
      sql: string;
      bindings?: unknown[];
      response?: unknown;
      context?: unknown;
    },
  ) {
    if (!obj.sql) throw new Error("The query is empty");

    if (TRANSACTION_CONTROL.test(obj.sql)) {
      obj.response = [];
      obj.context = { lastID: 0, changes: 0 };
      return obj;
    }

    const statement = connection.d1.prepare(obj.sql);
    const bindings = (obj.bindings ?? []).map(bindable);
    const { results, meta } =
      await (bindings.length ? statement.bind(...bindings) : statement).all();

    obj.response = (results ?? []).map(fromD1);
    obj.context = { lastID: meta.last_row_id, changes: meta.changes };
    return obj;
  }

  _stream() {
    throw new Error("Streaming queries are not supported on D1");
  }
}

export function knexConfigForD1(database: D1Database): Knex.Config {
  class BoundClient extends Client_D1 {
    override d1 = database;
  }
  return {
    // deno-lint-ignore no-explicit-any
    client: BoundClient as any,
    connection: { filename: "d1" },
    useNullAsDefault: true,
  };
}
