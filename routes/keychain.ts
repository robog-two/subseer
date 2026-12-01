import { Hono } from "@hono/hono";
import { html } from "@hono/hono/html";
import {
  encryptFor,
  loginAs,
  LoginFailed,
  userKeyOpts,
} from "../cryptography.ts";
import { db } from "../database/knex.ts";
import {
  type AppEnv,
  confirmationNonce,
  formFields,
  goTo,
  parseId,
  requireUser,
} from "../middlewares.ts";
import {
  AppError,
  clearNonces,
  consumeNonce,
  copy,
} from "../sessions.ts";
import {
  lockHousehold,
  passwordForm,
  passwordModal,
  requireRole,
} from "./household.ts";

/** The most RSA-OAEP with a 2048 bit key and SHA-256 can encrypt */
export const MAX_SECRET_BYTES = 190;

export async function storeAccount(
  userId: number,
  householdId: number,
  account: {
    serviceName: string;
    serviceUsername: string;
    servicePassword: string;
  },
): Promise<number> {
  const serviceName = account.serviceName.trim();
  const secret = new TextEncoder().encode(account.servicePassword);
  if (!serviceName || secret.length === 0) {
    throw new AppError("A service name and password are required.");
  }
  if (serviceName.length > 255) {
    throw new AppError("That service name is too long.");
  }
  if (account.serviceUsername.length > 255) {
    throw new AppError("That email address is too long.");
  }
  if (secret.length > MAX_SECRET_BYTES) {
    throw new AppError(
      `Service passwords are limited to ${MAX_SECRET_BYTES} characters.`,
    );
  }

  return await db.transaction(async (trx) => {
    await lockHousehold(trx, householdId);
    await requireRole(trx, userId, householdId);
    // Members, and anyone with an invite they could still accept
    const readers = await trx("user")
      .whereIn(
        "user_id",
        trx("household_membership").select("user_id")
          .where({ household_id: householdId }),
      )
      .orWhereIn(
        "user_id",
        trx("household_join_request").select("user_id")
          .where({ household_id: householdId })
          .where("expires_at", ">", new Date()),
      )
      .select("user_id", "public_key");

    const [{ item_id }] = await trx("shared_account").insert({
      household_id: householdId,
      service_name: serviceName,
      service_username: account.serviceUsername.trim(),
    }).returning("item_id");

    const rows = await Promise.all(readers.map(async (reader) => ({
      user_id: reader.user_id as number,
      item_id,
      encrypted_service_password: await encryptFor(reader.public_key, secret),
    })));
    await trx("user_vault_access").insert(rows);
    return item_id;
  });
}

/** Whether the item is in a household the user currently belongs to. */
export async function accessibleItem(userId: number, itemId: number) {
  return await db("shared_account as sa")
    .join("household_membership as hm", "hm.household_id", "sa.household_id")
    .where({ "sa.item_id": itemId, "hm.user_id": userId })
    .first("sa.item_id", "sa.household_id", "sa.service_name");
}

/** Decrypts a password, recording the access if it succeeds. */
export async function unlockAccount(
  userId: number,
  sessionId: number,
  itemId: number,
  privateKey: CryptoKey,
): Promise<string> {
  const row = await accessibleItem(userId, itemId) &&
    await db("user_vault_access")
      .where({ user_id: userId, item_id: itemId })
      .first();
  if (!row) throw new AppError(copy.noPasswordAccess, 403);

  const decrypted = await crypto.subtle.decrypt(
    userKeyOpts,
    privateKey,
    new Uint8Array(row.encrypted_service_password),
  );
  await db("password_access_log").insert({
    session_id: sessionId,
    item_id: itemId,
    accessed_at: new Date(),
  });
  return new TextDecoder().decode(decrypted);
}

export async function deleteAccount(
  userId: number,
  itemId: number,
): Promise<number> {
  const item = await db("shared_account").where({ item_id: itemId }).first();
  if (!item) throw new AppError("Account not found.", 404);

  await db.transaction(async (trx) => {
    await lockHousehold(trx, item.household_id);
    await requireRole(trx, userId, item.household_id, "Manager");
    await trx("user_vault_access").where({ item_id: itemId }).del();
    await trx("shared_account").where({ item_id: itemId }).del();
  });
  return item.household_id;
}

const app = new Hono<AppEnv>();
app.use(...requireUser);

// asssisted with Claude Sonnet 4.7
app.put(
  "/store",
  formFields(
    "householdId",
    "serviceName",
    "serviceUsername",
    "servicePassword",
  ),
  async (c) => {
    const { householdId, ...account } = c.req.valid("form");
    const id = parseId(householdId);
    await storeAccount(c.get("auth").userId, id, account);
    return goTo(c, `/household?householdId=${id}`);
  },
);

async function unlockPrompt(
  sessionId: number,
  itemId: number,
  message?: string,
) {
  return {
    prompt: "Please confirm your account password to unlock this item.",
    action: "/api/keychain/unlock",
    nonce: await confirmationNonce(sessionId),
    fields: { credentialId: itemId },
    message,
  };
}

app.get("/unlock", async (c) => {
  const { userId, sessionId } = c.get("auth");
  const itemId = parseId(c.req.query("credentialId"));
  const item = await accessibleItem(userId, itemId);
  if (!item) {
    throw new AppError(copy.noPasswordAccess, 403);
  }
  return c.html(passwordModal({
    ...await unlockPrompt(sessionId, itemId),
    title: "Confirm Your Password",
    doneHref: `/household?householdId=${item.household_id}`,
  }));
});

app.post(
  "/unlock",
  formFields("credentialId", "password", "nonce"),
  async (c) => {
    const { userId, sessionId } = c.get("auth");
    const { credentialId, password, nonce } = c.req.valid("form");
    const itemId = parseId(credentialId);
    const retry = async (message: string) =>
      c.html(
        passwordForm(await unlockPrompt(sessionId, itemId, message)),
        422,
      );

    if (!await consumeNonce(sessionId, nonce)) {
      return retry(copy.promptExpired);
    }
    let privateKey: CryptoKey;
    try {
      ({ privateKey } = await loginAs({ userId, password }));
    } catch (e) {
      if (!(e instanceof LoginFailed)) throw e;
      return retry(copy.wrongPassword);
    }
    await clearNonces(sessionId);
    const secret = await unlockAccount(userId, sessionId, itemId, privateKey);

    return c.html(html`
      <div>
        <p>Your decrypted password:</p>
        <span class="hover-secret">${secret}</span>
      </div>
    `);
  },
);

app.delete("/delete", async (c) => {
  const householdId = await deleteAccount(
    c.get("auth").userId,
    parseId(c.req.query("accountId")),
  );
  return goTo(c, `/household?householdId=${householdId}`);
});

export default app;
