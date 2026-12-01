/**
 * Must be the first import of worker.ts: it hands the Workers `env` (variables,
 * secrets and bindings) to crosscompat.ts before modules which read settings
 * while they load, such as database/knex.ts.
 */
import { env } from "cloudflare:workers";
import { setPlatformEnv } from "./crosscompat.ts";

setPlatformEnv(env as unknown as Record<string, unknown>);
