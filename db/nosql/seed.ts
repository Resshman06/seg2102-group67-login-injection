import { parseArgs } from 'node:util';
import type { Db } from 'mongodb';
import { COLLECTIONS, connect, isMain } from './config.js';
import { initCollections } from './init_collection.js';
import { buildUser } from './testData.js';

/** Fills BOTH collections with the same `count` users (1 admin + count-1 regular users). */
export async function seedCollections(db: Db, count: number): Promise<{ ms: number }> {
  if (!Number.isInteger(count) || count < 2) throw new Error('count must be an integer >= 2');
  const t0 = performance.now();
  const BATCH = 5000;
  for (const name of Object.values(COLLECTIONS)) {
    const col = db.collection(name);
    await col.deleteMany({});
    const now = new Date();
    for (let start = 0; start < count; start += BATCH) {
      const end = Math.min(start + BATCH, count);
      const docs = [];
      for (let i = start; i < end; i++) docs.push(buildUser(i, now));
      await col.insertMany(docs, { ordered: false });
    }
  }
  return { ms: performance.now() - t0 };
}

if (isMain(import.meta.url)) {
  const { values } = parseArgs({ options: { count: { type: 'string', default: '1000' }, 'no-init': { type: 'boolean', default: false } } });
  const count = Number(values.count);
  const { client, db } = await connect();
  if (!values['no-init']) await initCollections(db); // ensures validator + indexes exist
  const { ms } = await seedCollections(db, count);
  for (const name of Object.values(COLLECTIONS)) {
    console.log(`[seed] ${name.padEnd(24)} -> ${await db.collection(name).countDocuments()} documents`);
  }
  console.log(`[seed] done in ${(ms / 1000).toFixed(2)} s`);
  await client.close();
}
