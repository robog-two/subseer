/** Entry point on Cloudflare Workers. Deno runs main.ts instead. */
import "./worker_env.ts";
import { runJobs } from "./crosscompat.ts";
import app from "./main.ts";

export default {
  fetch: app.fetch,

  /** Cron Triggers: `controller.cron` is the schedule which fired. */
  scheduled(
    controller: { cron: string },
    _env: unknown,
    ctx: { waitUntil(promise: Promise<unknown>): void },
  ) {
    ctx.waitUntil(runJobs(controller.cron));
  },
};
