# SubSeer: The Household Account Manager

SubSeer is a website that allows users to create and join ‘households’, being able to add and access shared account information. Users are able to log-in/sign-in to the website to access households. There are two levels of users in each household: managers and members. Managers are able to delete the household, remove members, add/edit/remove accounts, and have access to the join code that will allow other users to join the household. Once they have joined the household, members are able to add new accounts and they can view account information for ones they have access to.
<br><br>
This website will be primarily used by families/roommates who share different accounts and want one localized place to store account information. It will streamline the communication between members of those groups by allowing everyone to see account information in one place, instead of having to ask around for different credentials. If account credentials are changed for a subscription, all the managers have to do is just update the subscription on SubSeer, then the members with valid permissions can see the new updated account credentials, instead of having to pester others to find them out.
<br><br>
We implemented this using TypeScript and HTML. For runtime, we used Deno since it supports TypeScript better than Node.js, has built in security measures, and more tools to aid our process. License is CC0 1.0 Universal License, due to the use of LLMs to write tests and assist in coding.
<br><br>
*Name is subject to change.*
<br><br>

# Roles

**Product Owner:** Andrew Kaiser <br>
**Scrum Master:** Sam Knight <br>
**Developer:** Blake Beeler <br>
**Developer:** Dena Chen <br>
**Developer:** Rhys Maryn <br> 
<br>

# Documents
[Sprint 1 Review](./documentation/post_sprint/sprint_one_review.pdf) <br>
[Sprint 1 Retrospective](./documentation/post_sprint/sprint_one_retrospective.pdf)<br>
[Sprint 2 Review](./documentation/post_sprint/sprint_two_review.pdf)


# Diagrams

## Use Case Diagram
[Use Case Diagram Image](/diagrams/use_case.png)

## State Diagrams
[General User State Diagram](/diagrams/user_state_diagram.png)

[Base User State Diagram](/diagrams/base_user_state_diagram.png)

[Household Member State Diagram](/diagrams/household_member_state_diagram.png)

[Household Manager State Diagram](/diagrams/household_manager_state_diagram.png)

## Sequence Diagrams
[User logs in and looks at account information](/diagrams/user_login_access_accounts.png)

[User registers and then joins a household](/diagrams/user_register_and_join_household.png)

[Manager creates a household and adds an account](/diagrams/manager_create_household.png)

# Running the Code
```bash
deno task start
```

Or run the tests:
```bash
deno task check
```

# Cloudflare Workers

The same app runs on Cloudflare Workers with a D1 database. Everything which
differs between Deno and Workers (environment, client IP, static files, cron,
base64) lives in [`crosscompat.ts`](./crosscompat.ts). `main.ts` is the Deno
entry point, `worker.ts` is the Workers one.

## Deploy

```bash
deno install
deno run -A wrangler login

# 1. Create the database, then put the printed id in wrangler.jsonc as "database_id"
deno run -A wrangler d1 create subseer

# 2. Secrets (never put these in wrangler.jsonc)
deno run -A wrangler secret put SESSION_SECRET   # 32+ random characters

# 3. Edit "vars" in wrangler.jsonc: APP_BASE_URL and EMAIL_FROM

# 4. Create the tables, then deploy
deno task deploy:cf
```

Other tasks: `deno task cf:dev` (local Workers runtime and local D1, secrets
from `.dev.vars`, see `.dev.vars.example`), `deno task d1:migrate:local` (create
the local tables first), `deno task cf:check` (build without deploying).

## Deploy from GitHub (Workers Builds)

Cloudflare can build and deploy on every push, with no CI of your own.

1. Do the manual deploy above once, so that the Worker, the D1 database (with
   its `database_id` committed in `wrangler.jsonc`) and `SESSION_SECRET` exist.
2. In the dashboard: Workers & Pages, open `subseer`, Settings, Builds, then
   Connect and pick this repository and branch.
3. Set the deploy command to `npm run deploy`, which applies the D1 migrations
   and then deploys. Leave the build command empty.

The Worker's name in the dashboard must match `name` in `wrangler.jsonc`.
`package.json` exists only for this build (it installs the dependencies with
npm, which Deno is not needed for). Its versions are pinned: Knex 3.3 added a
dialect which does not bundle, so check `deno task cf:check` before bumping it.
Secrets belong under the Worker's runtime variables, not the build variables.

## Things to know

- **No transactions on D1.** D1 refuses `BEGIN`/`COMMIT`, so on Workers the
  statements of a `db.transaction()` run one after another without atomicity
  or rollback (`database/d1.ts`). A request which fails halfway leaves its
  earlier writes behind, and the row-count rate limits (guarded by advisory
  locks on Postgres) can be slipped past by simultaneous requests. Use Postgres
  where that matters.
- **Schema.** D1 uses `database/d1/*.sql`, not `database/migrations/*.ts`. The
  first file was generated from the TypeScript migrations. Later schema changes
  need a new numbered `.sql` file as well as a TypeScript migration.
- **Paid plan.** Signup and login generate an RSA key and run PBKDF2, which need
  more than the 10 ms of CPU the Workers Free plan allows per request.
- **Email** is sent with Amazon SES if the `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and `AWS_REGION` secrets are set, and otherwise with
  the Cloudflare Email Service `send_email` binding (whose sender domain has to
  be onboarded first). `EMAIL_TRANSPORT` forces `ses`, `cloudflare` or
  `console`.
- **Cron.** The jobs in `main.ts` need a matching entry in `triggers.crons`.
- Not tested against a real Cloudflare account: only `wrangler dev`.

