import type { Db } from 'mongodb';
import { COLLECTIONS, connect, isMain } from './config.js';
import { usersJsonSchema } from './schemas.js';

/**
 * (Re)creates both collections.
 *  - users_unvalidated      : no validator (baseline)
 *  - users_schema_validated : $jsonSchema validator, strict level, error action
 * Both get a unique index on `username` (login lookups use it).
 */
export async function initCollections(db: Db, opts: { reset?: boolean } = {}): Promise<void> {
  const reset = opts.reset ?? true;
  const existing = new Set((await db.listCollections({}, { nameOnly: true }).toArray()).map((c) => c.name));

  for (const name of Object.values(COLLECTIONS)) {
    if (reset && existing.has(name)) await db.collection(name).drop();
  }
  const exists = async (n: string) => (await db.listCollections({ name: n }).toArray()).length > 0;

  if (!(await exists(COLLECTIONS.unvalidated))) {
    await db.createCollection(COLLECTIONS.unvalidated);
  }
  if (!(await exists(COLLECTIONS.validated))) {
    await db.createCollection(COLLECTIONS.validated, {
      validator: { $jsonSchema: usersJsonSchema as unknown as Record<string, unknown> },
      validationLevel: 'strict',
      validationAction: 'error',
    });
  }
  for (const name of Object.values(COLLECTIONS)) {
    await db.collection(name).createIndex({ username: 1 }, { unique: true, name: 'uniq_username' });
  }
}

if (isMain(import.meta.url)) {
  const keep = process.argv.includes('--keep');
  const { client, db } = await connect();
  await initCollections(db, { reset: !keep });
  const info = await db.listCollections({}, { nameOnly: false }).toArray();
  for (const c of info) {
    const hasValidator = !!(c.options as { validator?: unknown } | undefined)?.validator;
    console.log(`[init] ${c.name.padEnd(24)} $jsonSchema validator: ${hasValidator ? 'YES' : 'no'}`);
  }
  await client.close();
}
