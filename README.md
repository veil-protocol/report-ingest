# report-ingest — source-agnostic report-body → OpenCTI ingestion

A **persistent, reusable** generalization of the proven ORKL overnight body-miner
(which seated ~8,600 objects + 34,438 edges into xtm2 from 15,269 reports). Point it
at **any body of reports** — an xtm2 report feed, a folder of files, or a URL list — and it
extracts STIX entities + relationships, resolves them against the live graph, and seats
net-new + enriches existing under a **reversible, labeled** pass.

## Pipeline

```
enumerate   → runs/<name>/queue.json         (source adapter: what to read)
fetch   <i> → runs/<name>/bodies/<i>.json    (source adapter: get body text)
[agent extract] → runs/<name>/extracts/<i>.json   (Sonnet, driven by ingest_workflow.js)
resolve <i> → runs/<name>/proposals/<i>.json (EXISTS / NEW / CONFLICT vs alias index)
consolidate → runs/<name>/MERGE-LEDGER.json + LEDGER.md   (cross-batch dedup)
seat --commit → writes to xtm2 (create NEW, enrich EXISTS, seat edges)   ← only writing step
```

Everything except the **source adapter** (`sources.py`) is source-independent. The
extract/resolve/consolidate/seat logic is identical across every corpus.

## Setup

```
python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
export XTM2_URL=https://your-opencti.example      # configs read ${XTM2_URL} / ${XTM2_TOKEN}
export XTM2_TOKEN=your-opencti-api-token           # from env — never commit tokens
```

Edit the two path constants at the top of `ingest_workflow.js` (`ENG`, `PY`) to point at
this repo and its venv python.

## Run it (via the team workflow)

```
# 1. build the alias index (resolve support) — refresh periodically
python ingest.py alias-index <config>

# 2. enumerate the corpus into a batch queue
python ingest.py enumerate <config> --write
#    (use --append to add net-new reports without disturbing cached batches)

# 3. bake run params into the workflow (Claude Code Workflow `args` do NOT propagate),
#    then launch the generated script with the Workflow tool:
python embed_launch.py ingest_workflow.js run.js params.json
#    params.json = {"cfg":"<config>","idx":[0,1,2,...],"doSeat":false}
Workflow(scriptPath: "run.js")
#    doSeat:false = dry-run ledger first; set true to commit.
```

run params (`params.json` for `embed_launch.py`):
- `cfg`    — config name under `configs/` (no `.json` needed)
- `idx`    — explicit batch indices to process (cached batches reply "cached" instantly)
- `doSeat` — `true` to write to OpenCTI; false for a dry-run ledger
- `hint`   — optional extraction guidance (auto-read from the config's `extract_hint`)
- `maxAttempts` — self-heal retries per failing batch (default 4)

## Source adapters (`sources.py`)

| `source.type` | selects | `body_method` |
|---|---|---|
| `xtm2_reports` | OpenCTI reports by `created_by` (+ optional `published_after`) | `archive_txt` · `external_url` · `report_content` |
| `local_files`  | a folder (`dir` + `glob`) | auto (txt/md/html) |
| `url_list`     | a `.json` [{name,url}] or `.csv` (name,url) | `url` |

Add a new corpus = add a config under `configs/` (and, only if a genuinely new
intake shape, a branch in `sources.py`). Nothing else changes.

## Safety / doctrine

- **Reversible:** every object/edge is tagged with the config's `label`. To undo a pass,
  delete-by-label (or just leave it — grow-the-web doctrine).
- **Idempotent:** `seat --commit` builds a resume index (entity + edge level) from the
  label and skips everything already seated; safe to re-run after an interruption.
- **Dry-run first:** `seat` without `--commit` (or `seat:false` in the workflow) writes
  nothing — it prints the create/enrich/edge counts so you can review before committing.
- **Conflicts held:** homonym type-clashes (e.g. a Malware named like an existing actor)
  are flagged in `LEDGER.md` and created as distinct NEW nodes — review the CONFLICT
  table before treating them as authoritative.
- A large seat is a **RED-tier** graph write under the xtm2 change-control gate — commit
  only on explicit operator approval.

## Live configs

- `orkl-allyears` — all-years ORKL (1999→2026), `archive_txt` bodies. The 2026 slice
  (15,269 reports) was already seated by the original run; `enumerate --append` adds the
  16,011-report older-years delta.
- `example-vendor-urls`, `example-local-folder` — templates for the other two source types.
