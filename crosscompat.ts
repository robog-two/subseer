/**
 * Everything which has to be done differently depending on where the app runs:
 * Deno (local development, Deno Deploy, tests) or Cloudflare Workers.
 *
 * Nothing else in the project should touch `Deno.*`, `process.*` or
 * `cloudflare:workers`. Add a function here instead.
 */
import type { Context, MiddlewareHandler } from "hono";

// deno-lint-ignore no-explicit-any
type Any = any;

// Environment ====================================================

/**
 * True inside the Workers runtime. Uses `navigator.userAgent`, which Cloudflare
 * documents for this purpose.
 * https://developers.cloudflare.com/workers/runtime-apis/web-standards/#navigator
 */
export const isWorkers: boolean =
  (globalThis as Any).navigator?.userAgent === "Cloudflare-Workers";

/**
 * Workers have no process-wide environment. Variables, secrets and bindings are
 * all properties of one `env` object, which worker_env.ts registers here before
 * any other module is evaluated.
 */
let platformEnv: Record<string, unknown> | undefined;

export function setPlatformEnv(env: Record<string, unknown>) {
  platformEnv = env;
}

/** A plain-text variable or secret. Unset (or not text) is `undefined`. */
export function getEnv(name: string): string | undefined {
  if (isWorkers) {
    const value = platformEnv?.[name];
    return typeof value === "string" ? value : undefined;
  }
  try {
    if (typeof Deno !== "undefined") return Deno.env.get(name);
    return (globalThis as Any).process?.env?.[name];
  } catch (_) {
    // Deno without --allow-env
    return undefined;
  }
}

/** A Workers binding, such as the D1 database `DB` or the `ASSETS` fetcher. */
export function getBinding<T>(name: string): T | undefined {
  const value = platformEnv?.[name];
  return value === undefined || typeof value === "string"
    ? undefined
    : value as T;
}

/** Tests use an in-memory SQLite database and print mail instead of sending. */
export const isTest: boolean = !isWorkers && getEnv("IS_TEST") === "1";

// Encoding =======================================================

/**
 * Base64 of some bytes. Replaces `Uint8Array.prototype.toBase64`, which not
 * every runtime has yet.
 */
export function toBase64(
  bytes: Uint8Array,
  options: { urlSafe?: boolean; omitPadding?: boolean } = {},
): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  let out = btoa(binary);
  if (options.urlSafe) out = out.replace(/\+/g, "-").replace(/\//g, "_");
  if (options.omitPadding) out = out.replace(/=+$/, "");
  return out;
}

// Requests =======================================================

/**
 * The address of whoever made the request.
 *
 * On Workers the connection belongs to Cloudflare, who put the real address in
 * `CF-Connecting-IP` (and strip any copy sent by the client). On Deno that
 * header is the client's to forge, so it is never read; the socket address is
 * used instead.
 */
export function getClientIp(c: Context): string | undefined {
  if (isWorkers) return c.req.header("cf-connecting-ip") || undefined;
  // Deno.serve passes its connection info as `env`
  return (c.env as Any)?.remoteAddr?.hostname;
}

// Static files ===================================================

/**
 * Serves files from a directory. Locally they are read from disk. On Workers
 * they belong to the static assets binding, which is asked for them from
 * inside the app (`assets.run_worker_first` in wrangler.jsonc), so that every
 * page still passes through the app's middleware.
 */
export function staticFiles(
  options: { root: string; rewrite: (path: string) => string },
): MiddlewareHandler {
  if (!isWorkers) {
    // Loaded on first use: the module expects Deno's globals as it loads
    let serveFromDisk: MiddlewareHandler | undefined;
    return async (c, next) => {
      serveFromDisk ??= (await import("hono/deno")).serveStatic({
        root: options.root,
        rewriteRequestPath: options.rewrite,
      });
      return await serveFromDisk(c, next);
    };
  }

  return async (c, next) => {
    if (c.req.method !== "GET" && c.req.method !== "HEAD") return await next();
    const assets = getBinding<Fetcher>("ASSETS");
    if (!assets) throw new Error("The ASSETS binding is not configured");

    const url = new URL(c.req.url);
    url.pathname = options.rewrite(url.pathname);
    const response = await assets.fetch(new Request(url, c.req.raw));
    if (response.status === 404) return await next();
    // Responses from a fetcher have immutable headers, which middleware edits
    return new Response(response.body, response);
  };
}

/** A file from the same directory as `staticFiles`. */
export async function readStaticText(path: string): Promise<string> {
  if (!isWorkers) return await Deno.readTextFile(`static/${path}`);

  const assets = getBinding<Fetcher>("ASSETS");
  if (!assets) throw new Error("The ASSETS binding is not configured");
  const response = await assets.fetch(`https://assets.invalid/${path}`);
  if (!response.ok) throw new Error(`Missing static file ${path}`);
  return await response.text();
}

type Fetcher = { fetch(input: Request | string): Promise<Response> };

// Scheduled jobs =================================================

type Job = { name: string; schedule: string; run: () => Promise<void> };
const jobs: Job[] = [];

/**
 * Declares a job. Nothing runs until `startJobs` (Deno) or `runJobs` (Workers).
 * `schedule` is a cron expression and must also be listed in
 * `triggers.crons` in wrangler.jsonc.
 */
export function defineJob(
  name: string,
  schedule: string,
  run: () => Promise<void>,
) {
  jobs.push({
    name,
    schedule,
    run: async () => {
      try {
        await run();
      } catch (error) {
        console.error(`Job ${name} failed:`, error);
      }
    },
  });
}

/** Deno: registers every job with the runtime's own scheduler. */
export function startJobs() {
  for (const job of jobs) (Deno as Any).cron(job.name, job.schedule, job.run);
}

/** Workers: called from the `scheduled` handler with the cron which fired. */
export async function runJobs(schedule: string) {
  await Promise.all(
    jobs.filter((job) => job.schedule === schedule).map((job) => job.run()),
  );
}

// Serving ========================================================

/** Deno: listens for requests. On Workers the default export is the server. */
export function serve(
  handler: (request: Request, info: Any) => Response | Promise<Response>,
) {
  if (isWorkers) return;
  Deno.serve(handler);
}
