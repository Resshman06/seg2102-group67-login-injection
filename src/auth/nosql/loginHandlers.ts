import type { Db, Document } from 'mongodb';
import { COLLECTIONS } from '../../../db/nosql/config.js';
import { hashPassword, legacyHash } from './hash.js';
import { loginSchema } from './validators.js';

export const LOGIN_MODES = [
  'vulnerable',
  'safe_binding',
  'schema_validation',
  'combined',
  'collection_schema_only', // ablation: $jsonSchema collection, NO query-side defence
] as const;
export type LoginMode = (typeof LOGIN_MODES)[number];

export const isLoginMode = (m: string): m is LoginMode => (LOGIN_MODES as readonly string[]).includes(m);

/** Which collection each mode authenticates against. */
export const MODE_COLLECTION: Record<LoginMode, string> = {
  vulnerable: COLLECTIONS.unvalidated,
  safe_binding: COLLECTIONS.unvalidated,
  schema_validation: COLLECTIONS.validated,
  combined: COLLECTIONS.validated,
  collection_schema_only: COLLECTIONS.validated,
};

export interface LoginResult {
  status: 200 | 400 | 401 | 500;
  body: {
    success: boolean;
    mode: LoginMode;
    code: 'OK' | 'INVALID_INPUT' | 'INVALID_CREDENTIALS' | 'SERVER_ERROR';
    message: string;
    user?: { username: string; role: string };
  };
}

const ok = (mode: LoginMode, doc: Document): LoginResult => ({
  status: 200,
  body: { success: true, mode, code: 'OK', message: 'Authenticated', user: { username: String(doc.username), role: String(doc.role) } },
});
const badInput = (mode: LoginMode, message: string): LoginResult => ({
  status: 400,
  body: { success: false, mode, code: 'INVALID_INPUT', message },
});
const denied = (mode: LoginMode): LoginResult => ({
  status: 401,
  body: { success: false, mode, code: 'INVALID_CREDENTIALS', message: 'Invalid username or password' },
});
const serverError = (mode: LoginMode): LoginResult => ({
  status: 500,
  body: { success: false, mode, code: 'SERVER_ERROR', message: 'Internal error' }, // never leak driver errors
});

type Body = Record<string, unknown>;
const asBody = (raw: unknown): Body => (raw !== null && typeof raw === 'object' ? (raw as Body) : {});

/**
 * Mode 1 - VULNERABLE.
 * Request fields go straight into the filter. A JSON body such as
 *   {"username":"admin","password":{"$ne":null}}
 * becomes the query {username:"admin", passwordHash:{$ne:null}} and matches.
 */
async function vulnerable(db: Db, mode: LoginMode, raw: unknown): Promise<LoginResult> {
  const body = asBody(raw);
  const user = await db
    .collection(MODE_COLLECTION[mode])
    .findOne({ username: body.username, passwordHash: legacyHash(body.password) });
  return user ? ok(mode, user) : denied(mode);
}

/**
 * Mode 2 - SAFE BINDING (no schema validation).
 * Type assertion (strings only) + explicit $eq so the value is always treated as a literal.
 */
async function safeBinding(db: Db, mode: LoginMode, raw: unknown): Promise<LoginResult> {
  const { username, password } = asBody(raw);
  if (typeof username !== 'string' || typeof password !== 'string') {
    return badInput(mode, 'username and password must be strings');
  }
  const user = await db
    .collection(MODE_COLLECTION[mode])
    .findOne({ username: { $eq: username }, passwordHash: { $eq: hashPassword(password) } });
  return user ? ok(mode, user) : denied(mode);
}

/**
 * Mode 3 - SCHEMA VALIDATION.
 * Zod validates the payload (types, format, no extra keys); the collection carries $jsonSchema.
 * The filter is a plain object - it is only safe because Zod guarantees strings.
 */
async function schemaValidation(db: Db, mode: LoginMode, raw: unknown): Promise<LoginResult> {
  const parsed = loginSchema.safeParse(raw);
  if (!parsed.success) return badInput(mode, 'Payload failed schema validation');
  const { username, password } = parsed.data;
  const user = await db
    .collection(MODE_COLLECTION[mode])
    .findOne({ username, passwordHash: hashPassword(password) });
  return user ? ok(mode, user) : denied(mode);
}

/** Mode 4 - COMBINED: Zod + explicit $eq binding + $jsonSchema collection (defence in depth). */
async function combined(db: Db, mode: LoginMode, raw: unknown): Promise<LoginResult> {
  const parsed = loginSchema.safeParse(raw);
  if (!parsed.success) return badInput(mode, 'Payload failed schema validation');
  const { username, password } = parsed.data;
  const user = await db
    .collection(MODE_COLLECTION[mode])
    .findOne({ username: { $eq: username }, passwordHash: { $eq: hashPassword(password) } });
  return user ? ok(mode, user) : denied(mode);
}

const HANDLERS: Record<LoginMode, (db: Db, mode: LoginMode, raw: unknown) => Promise<LoginResult>> = {
  vulnerable,
  safe_binding: safeBinding,
  schema_validation: schemaValidation,
  combined,
  // Ablation: same raw query as `vulnerable`, but on the $jsonSchema collection.
  // Demonstrates that collection-level validation alone does not protect reads.
  collection_schema_only: vulnerable,
};

/** Transport-independent entry point (used by Express and by the simulator). */
export async function attemptLogin(db: Db, mode: LoginMode, raw: unknown): Promise<LoginResult> {
  try {
    return await HANDLERS[mode](db, mode, raw);
  } catch {
    return serverError(mode);
  }
}
