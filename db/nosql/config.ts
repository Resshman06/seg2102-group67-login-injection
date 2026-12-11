import { MongoClient, type Db } from 'mongodb';
import { pathToFileURL } from 'node:url';

export const MONGO_URI = process.env.MONGO_URI ?? 'mongodb://127.0.0.1:27017';
export const DB_NAME = process.env.MONGO_DB ?? 'seg2102_nosql';

/** Two collections holding identical data: one plain, one protected by $jsonSchema. */
export const COLLECTIONS = {
  unvalidated: 'users_unvalidated',
  validated: 'users_schema_validated',
} as const;

export async function connect(): Promise<{ client: MongoClient; db: Db }> {
  const client = new MongoClient(MONGO_URI, { serverSelectionTimeoutMS: 5000 });
  try {
    await client.connect();
  } catch (err) {
    console.error(`\n[error] Cannot reach MongoDB at ${MONGO_URI}.`);
    console.error('        Start it first (see db/nosql/README.md), e.g.  docker compose up -d\n');
    throw err;
  }
  return { client, db: client.db(DB_NAME) };
}

/** True when the given module is the entry point (works on Windows too). */
export function isMain(metaUrl: string): boolean {
  return !!process.argv[1] && metaUrl === pathToFileURL(process.argv[1]).href;
}
