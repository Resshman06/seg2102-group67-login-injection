import { createHmac } from 'node:crypto';

/**
 * Credential digest used for every login mode.
 *
 * Design note (document in the report's methodology/limitations):
 * a keyed, deterministic digest (HMAC-SHA256 with a server-side pepper) is used instead of
 * bcrypt/argon2 so that (a) the credential can be compared inside the database filter,
 * which is the pattern that makes NoSQL operator injection possible, and (b) the
 * benchmark measures query-defence overhead rather than password-hash cost.
 */
const PEPPER = process.env.APP_PEPPER ?? 'seg2102-group67-demo-pepper';

export function hashPassword(password: string): string {
  return createHmac('sha256', PEPPER).update(password).digest('hex');
}

/**
 * INTENTIONALLY SLOPPY helper used only by the `vulnerable` handler.
 * It hashes primitives but passes any non-string value (e.g. {"$ne": null}) through untouched,
 * mimicking lenient "normalise if possible" utilities found in real code.
 */
export function legacyHash(value: unknown): unknown {
  return typeof value === 'string' ? hashPassword(value) : value;
}
