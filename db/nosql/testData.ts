import { hashPassword } from '../../src/auth/nosql/hash.js';

/** Deterministic test identities so the simulation knows valid credentials without reading the DB. */
export const ADMIN_USERNAME = 'admin';
export const ADMIN_PASSWORD = 'Adm1n#Secret!';

export const usernameFor = (i: number): string => `user_${String(i).padStart(6, '0')}`;
export const passwordFor = (i: number): string => `Pw#${i}!seg2102`;

export interface SeedUser {
  username: string;
  passwordHash: string;
  role: 'user' | 'editor' | 'admin';
  createdAt: Date;
}

/** index 0 = admin, index 1..n-1 = regular users (every 10th is an editor). */
export function buildUser(i: number, now = new Date()): SeedUser {
  if (i === 0) {
    return { username: ADMIN_USERNAME, passwordHash: hashPassword(ADMIN_PASSWORD), role: 'admin', createdAt: now };
  }
  return {
    username: usernameFor(i),
    passwordHash: hashPassword(passwordFor(i)),
    role: i % 10 === 0 ? 'editor' : 'user',
    createdAt: now,
  };
}
