# SEG2102 Group 67 — Login Injection: Parameterized Queries vs Schema Validation (SQL vs NoSQL)

Public repository for the final assignment. This folder currently contains the **NoSQL / MongoDB** implementation;
the SQL implementation (MySQL/PostgreSQL) is added by the SQL teammate under `db/sql/`, `src/auth/sql/`, `scripts/simulate_sql.*`.
Both sides write the **same CSV column layout** (`db_type, mode, dataset_size, ...`) so results can be merged for the comparison charts.

```
db/nosql/            collection setup ($jsonSchema), indexes, seeding, README
src/auth/nosql/      login handlers (5 modes), hashing helper, Zod validators
src/server.ts        Express API: POST /api/nosql/login/:mode
scripts/             simulate_nosql.ts  (attacks + benchmark + integrity tests)
results/             generated CSV/JSON (commit YOUR OWN run)
docs/screenshots/    execution evidence (required, see below)
```

## Quick start
```bash
docker compose up -d          # or start local MongoDB
npm install
npm run nosql:init && npm run nosql:seed -- --count 1000
npm run nosql:simulate
```
Full instructions: [`db/nosql/README.md`](db/nosql/README.md).

## Execution evidence checklist (per lecturer's announcement)
Put these in `docs/screenshots/` and make sure the numbers match the report exactly:
- [ ] `01_mongo_running` — MongoDB running (docker ps / service status / Compass)
- [ ] `02_init_seed` — output of `npm run nosql:init` and `npm run nosql:seed`
- [ ] `03_attack_demo` — curl/Postman showing `vulnerable` bypassed vs `combined` blocked
- [ ] `04_simulation_summary` — full `npm run nosql:simulate` terminal output (summary table + integrity table)
- [ ] `05_results_files` — `results/nosql_metrics.csv` opened + graphs
- [ ] (optional) demo video link: <paste link>

> Results in `results/` must come from a real run on your own machine. Do not edit numbers by hand.
