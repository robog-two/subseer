import { getEnv, isTest as isTestRun, toBase64 } from "./crosscompat.ts";
import { db } from "./database/knex.ts";

// Some helper fns from mozilla examples converted to typescript
export async function getRandomSalt(): Promise<Uint8Array> {
  return await crypto.getRandomValues(new Uint8Array(128));
}

export async function exportRSAKeyPair(
  keyPair: CryptoKeyPair,
): Promise<{ public: Uint8Array; private: Uint8Array }> {
  const publicKeyBuffer = await crypto.subtle.exportKey(
    "spki",
    keyPair.publicKey,
  );
  console.log("Public Key (SPKI) as ArrayBuffer:", publicKeyBuffer);

  const privateKeyBuffer = await crypto.subtle.exportKey(
    "pkcs8",
    keyPair.privateKey,
  );

  return {
    public: new Uint8Array(publicKeyBuffer),
    private: new Uint8Array(privateKeyBuffer),
  };
}

export const userKeyOpts: RsaHashedKeyGenParams = {
  name: "RSA-OAEP",
  modulusLength: 2048, // or 4096
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: "SHA-256",
};

export async function generateRSAKeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(
    userKeyOpts,
    true, // extractable
    ["encrypt", "decrypt"], // key usages
  );
}

export async function importPublicKey(
  publicKeyBuffer: BufferSource,
): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "spki",
    publicKeyBuffer, // The exported public key byte array
    userKeyOpts,
    true, // Whether the key is extractable (i.e., can be exported again)
    ["encrypt"], // Key usages
  );
}

export async function importPrivateKey(
  privateKeyBuffer: BufferSource,
): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "pkcs8",
    privateKeyBuffer, // The exported private key byte array
    {
      name: "RSA-OAEP",
      hash: "SHA-256",
    },
    true, // Whether the key is extractable (i.e., can be exported again)
    ["decrypt"], // Key usages
  );
}

//TODO: Real encryption
export async function getSymmKeyFromPassword(
  password: string,
  salt: BufferSource,
): Promise<CryptoKey> {
  const enc = new TextEncoder();

  // Get a key from the password
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    { name: "PBKDF2" },
    false,
    ["deriveBits", "deriveKey"],
  );

  // Derive a stronger key by adding the salt
  return await crypto.subtle.deriveKey(
    {
      "name": "PBKDF2",
      salt: salt,
      "iterations": 100000,
      "hash": "SHA-256",
    },
    keyMaterial,
    { "name": "AES-GCM", "length": 256 },
    true,
    ["encrypt", "decrypt"],
  );
}

//TODO: Real encryption
export async function unlockKey(
  password: string,
  passwordSalt: Uint8Array,
  encryptedPrivateKey: Uint8Array,
) {
  const derivedKey = await getSymmKeyFromPassword(
    password,
    new Uint8Array(passwordSalt),
  );

  return await importPrivateKey( // convert decrypted binary to key object
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: new Uint8Array(passwordSalt.slice(0, 12)),
      },
      derivedKey,
      new Uint8Array(encryptedPrivateKey),
    ),
  );
}

/**
 * Locks an already unlocked private key with a new password. The public key and
 * everything encrypted to it stay as they are.
 */
export async function reencryptPrivateKey(
  privateKey: CryptoKey,
  newPassword: string,
): Promise<{ password_salt: Uint8Array; encrypted_private_key: Uint8Array }> {
  const salt = await getRandomSalt();
  const derivedKey = await getSymmKeyFromPassword(
    newPassword,
    new Uint8Array(salt),
  );
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: salt.slice(0, 12) },
    derivedKey,
    await crypto.subtle.exportKey("pkcs8", privateKey),
  );
  return {
    password_salt: salt,
    encrypted_private_key: new Uint8Array(encrypted),
  };
}

//TODO: Real encryption
export async function generateAccountSecrets(password: string): Promise<{
  public_key: Uint8Array;
  password_salt: Uint8Array;
  encrypted_private_key: Uint8Array;
}> {
  const salt = await getRandomSalt();
  const derivedKey = await getSymmKeyFromPassword(
    password,
    new Uint8Array(salt),
  );

  const keyPair = await generateRSAKeyPair();
  const exportedKeys = await exportRSAKeyPair(keyPair);

  const encryptedPrivateKeyBuffer = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: salt.slice(0, 12),
    },
    derivedKey,
    new Uint8Array(exportedKeys.private),
  );

  return {
    public_key: exportedKeys.public,
    password_salt: salt,
    encrypted_private_key: new Uint8Array(encryptedPrivateKeyBuffer),
  };
}

/**
 * Will never be null (throws error instead)
 */
export type LoginResult = {
  userId: number;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
};

export type LoginRequest =
  & { password: string }
  & (
    | { userId: number }
    /** A username or a verified email address */
    | { identifier: string }
  );

export const normalizeEmail = (email: string) => email.trim().toLowerCase();

/**
 * Resolves what was typed into a login or invite form. Only verified addresses
 * are in user_by_email. Input containing "@" is tried as an address first, then
 * as one of the older usernames which allowed that character.
 */
export async function findUserId(
  identifier: string,
): Promise<number | undefined> {
  if (identifier.includes("@")) {
    const byEmail = await db("user_by_email")
      .where({ email_address: normalizeEmail(identifier) })
      .first();
    if (byEmail) return byEmail.user_id;
  }

  const byName = await db("user_by_username")
    .where({ username: identifier })
    .first();
  return byName?.user_id;
}

// Unknown users are checked against these, so that they cost as much as a
// wrong password for a real user
let decoy: ReturnType<typeof generateAccountSecrets> | undefined;

function decoySecrets() {
  decoy ??= generateAccountSecrets(crypto.randomUUID());
  return decoy;
}

export class LoginFailed extends Error {
  constructor() {
    super("Could not log in with those details");
  }
}

export async function loginAs(request: LoginRequest): Promise<LoginResult> {
  try {
    const userId = "userId" in request
      ? request.userId
      : await findUserId(request.identifier);
    const user = userId === undefined
      ? undefined
      : await db("user").where({ user_id: userId }).first();
    // We should run the below crypto anyways to mitigate timing attacks
    // If the user is not valid, it should have the same exact behavior
    const secrets = user ?? await decoySecrets();

    console.log(
      `user_id=${user?.user_id ?? "unknown"} is trying to be logged in`,
    );

    const publicKey = await importPublicKey(
      new Uint8Array(secrets.public_key),
    );
    const privateKey = await unlockKey(
      request.password,
      secrets.password_salt,
      secrets.encrypted_private_key,
    );

    if (!user) throw new Error("Unknown user");

    return { publicKey, privateKey, userId: user.user_id };
  } catch (_) {
    throw new LoginFailed();
  }
}

// One-time codes and signing =====================================

let secret: string | undefined;

/** Key for signed cookies and one-time code HMACs. */
export function sessionSecret(): string {
  if (secret) return secret;
  secret = getEnv("SESSION_SECRET") || undefined;
  if (!secret) {
    if (!isTestRun) {
      throw new Error("SESSION_SECRET must be set");
    }
    secret = toBase64(crypto.getRandomValues(new Uint8Array(32)));
  }
  if (!isTestRun && secret.length < 32) {
    throw new Error("SESSION_SECRET must be at least 32 characters");
  }
  return secret;
}

// Crockford base32: no I, L, O or U, which are easy to misread
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const CODE_LENGTH = 8;

const encoder = new TextEncoder();

/** Five bytes become eight characters (40 bits). */
function encode(bytes: Uint8Array): string {
  let bits = 0n;
  for (const byte of bytes.slice(0, 5)) bits = (bits << 8n) | BigInt(byte);
  let out = "";
  for (let i = CODE_LENGTH - 1; i >= 0; i--) {
    out += ALPHABET[Number((bits >> BigInt(i * 5)) & 31n)];
  }
  return out;
}

export function randomCode(): string {
  return encode(crypto.getRandomValues(new Uint8Array(5)));
}

/** Forgives the ways people usually retype a code. */
export function normalizeCode(input: string): string {
  return input.toUpperCase().replace(/[\s-]/g, "")
    .replace(/O/g, "0").replace(/[IL]/g, "1");
}

export async function hmac(message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(sessionSecret()),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(message)),
  );
}

/** A code which the server can recompute instead of storing. */
export async function derivedCode(message: string): Promise<string> {
  return encode(await hmac(message));
}

export async function sha256(value: string): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.digest("SHA-256", encoder.encode(value)),
  );
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

/** Encrypts a shared password so that only one user can read it. */
export async function encryptFor(publicKey: Uint8Array, secret: BufferSource) {
  const key = await importPublicKey(new Uint8Array(publicKey));
  return new Uint8Array(
    await crypto.subtle.encrypt(userKeyOpts, key, secret),
  );
}
