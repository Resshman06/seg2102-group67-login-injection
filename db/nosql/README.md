# NoSQL (MongoDB) module — login injection study

Compares five login implementations on MongoDB against NoSQL operator-injection payloads.

| Mode | Collection | Defence |
|---|---|---|
| `vulnerable` | `users_unvalidated` | none — request fields go straight into `findOne()` |
| `safe_binding` | `users_unvalidated` | `typeof === 'string'` checks + explicit `$eq` binding |
| `schema_validation` | `users_schema_validated` | Zod payload schema (strict) + `$jsonSchema` collection |
| `combined` | `users_schema_validated` | Zod + `$eq` binding + `$jsonSchema` (defence in depth) |
| `collection_schema_only` | `users_schema_validated` | *ablation*: `$jsonSchema` only, raw query (shows it does **not** protect reads) |

## 1. Prerequisites
- Node.js >= 20 and npm
- MongoDB 6/7/8/9 reachable at `mongodb://127.0.0.1:27017` (override with `MONGO_URI`; benchmarked on MongoDB 9.0.9 native Windows service)

## 2. Start MongoDB (pick one)
```bash
# A) Docker (easiest, works on Windows/macOS/Linux)
docker compose up -d

# B) Local install (Windows): install MongoDB Community Server, ensure the "MongoDB" service is running
# C) MongoDB Atlas: export MONGO_URI="mongodb+srv://<user>:<pass>@<cluster>/"
```

## 3. Install, create collections, seed
```bash
npm install
npm run nosql:init                      # creates collections, $jsonSchema validator, unique indexes
npm run nosql:seed -- --count 10000     # 1,000 / 10,000 / 50,000 for scalability tests
```
Test identities: `admin` / `Adm1n#Secret!`, regular users `user_000001`.. with password `Pw#<n>!seg2102`.

## 4. Try it manually (optional)
```bash
npm run nosql:server        # http://localhost:3000
curl -X POST localhost:3000/api/nosql/login/vulnerable -H "Content-Type: application/json" -d "{\"username\":\"admin\",\"password\":{\"$ne\":null}}"
```
On Windows PowerShell, avoid quote-escaping issues with `curl.exe` by using `Invoke-RestMethod`:
```powershell
# Vulnerable (bypasses as admin)
Invoke-RestMethod -Uri "http://localhost:3000/api/nosql/login/vulnerable" -Method Post -ContentType "application/json" -Body '{"username":"admin","password":{"$ne":null}}'

# Combined (blocked by schema validation)
Invoke-RestMethod -Uri "http://localhost:3000/api/nosql/login/combined" -Method Post -ContentType "application/json" -Body '{"username":"admin","password":{"$ne":null}}'
```

## 5. Run the simulation
```bash
npm run nosql:smoke         # ~5 s sanity check
npm run nosql:simulate      # full run: sizes 1k/10k/50k, 3 rounds, 300 iterations per category
# custom:
npx tsx scripts/simulate_nosql.ts --sizes 1000,10000,50000 --iterations 500 --rounds 5 --transport http
```
Options: `--sizes`, `--iterations`, `--rounds`, `--warmup`, `--transport http|direct`, `--seed`, `--out`.

Outputs in `results/`:
- `nosql_metrics.csv` / `nosql_metrics.json` — one row per mode x dataset size (JSON also holds environment info, attack catalogue, breakdown, integrity results)
- `nosql_attack_breakdown.csv` — per-payload outcome for every mode
- `nosql_integrity.csv` — write-side `$jsonSchema` tests
- `results/figures/` — generated report charts (`fig2_security_integrity.png`, `fig3_latency_scalability.png`, `fig4_resource_overhead.png`) via `plot_results.py`
- `screenshots/` — terminal evidence captures (service check, simulation run, and live `vulnerable` vs. `combined` test)

## 6. Metric definitions
- **Attack prevention rate %** = (attack requests − successful authentications) / attack requests x 100. A bypass is HTTP 200 + `success:true`.
- **Privileged bypasses** = bypasses that returned `role: admin` (access-control impact).
- **avg / p50 / p95 / p99 latency (ms)** = end-to-end latency of *legitimate valid* logins (client -> Express -> MongoDB -> response), sequential requests.
- **cpu_pct** = (user+system CPU time of the Node process) / wall time x 100 (can exceed 100 % on multi-core because it includes driver threads; includes the in-process load generator, identical for all modes).
- **rss_peak_mb / heap_used_mb** = Node process memory; **mongod_resident_mb** from `serverStatus().mem.resident`.
- Modes are executed in random order each round to limit ordering bias; warm-up requests are discarded.