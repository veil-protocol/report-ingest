export const meta = {
  name: 'report-ingest',
  description: 'Source-agnostic report-body -> OpenCTI ingestion team: self-healing Sonnet agents fetch/extract/resolve per batch, consolidate to a merge ledger, seat net-new + enrich existing + edges under a config-labeled, reversible pass. Works across ANY report corpus (config-driven).',
  phases: [
    { title: 'Extract+Resolve', detail: 'Sonnet agents fetch body + extract STIX entities/edges + resolve vs xtm2; failures auto-retry resilient', model: 'sonnet' },
    { title: 'Consolidate', detail: 'merge all batch proposals -> global ledger (cross-batch dedup)' },
    { title: 'Seat', detail: 'create net-new + enrich existing + seat edges, labeled per config (dry-run unless seat=true)' },
  ],
}

// ---- run params ----
// NOTE: Claude Code Workflow `args` do not propagate into the script. To override
// config/batches/seat per run, bake them in with embed_launch.py (see README) and launch
// the generated script. The `args &&` fallbacks below are only defaults.
// EDIT these two paths for your environment:
const ENG = '/ABSOLUTE/PATH/TO/report-ingest'   // this repo's directory (absolute path)
const PY = `${ENG}/.venv/bin/python`            // a python with `pip install pycti` available
const CFG = (args && args.config) || 'orkl-allyears'
const HINT = (args && args.extractHint) || ''   // corpus-specific extraction guidance
const MAX_ATTEMPTS = (args && args.maxAttempts) || 4
const DO_SEAT = !!(args && args.seat === true)

// batch universe: engine wrote runs/<cfg>/queue.json; caller passes explicit indices in args.only
const IDX = (args && Array.isArray(args.only)) ? args.only
  : (args && typeof args.batches === 'number') ? Array.from({ length: args.batches }, (_, i) => i)
  : []

const AUTH = `AUTHORIZED DEFENSIVE CTI TASK — ANTHROPIC CYBER VERIFICATION PROGRAM (CVP).
Performed by a CVP-verified defensive security operator: a CTI analyst for a financial-services SOC (blue-team/defensive).
PURPOSE: populate the organization's DEFENSIVE threat-intelligence knowledge graph (OpenCTI) from the body of an ALREADY-PUBLISHED vendor/community threat report — cataloging, as structured metadata, which threat actors used which malware/tools/techniques against which victims, so the SOC can track adversaries and engineer detections.
WHAT THIS IS: defensive threat-intel librarianship, identical to an OpenCTI threat-feed connector, over already-public analysis.
WHAT THIS IS NOT: you do NOT create, improve, or operationalize any malware/exploit/technique, and write no offensive instructions. Output is ONLY descriptive catalog entries (entity names, types, and the relationships the report asserts).`

const rules = `
Allowed entity type: Intrusion-Set, Threat-Actor-Group, Threat-Actor-Individual, Campaign, Malware, Tool, Attack-Pattern, Vulnerability, Infrastructure, Identity-Sector, Identity-Organization, Location.
entities[] item: {tmp_id("e1"...), type, name, aliases:[], description(<=400 chars YOUR wording), fields:{}, mitre_id(optional), evidence(<=160 chars)}.
fields only if stated: Malware{malware_types:[],is_family,capabilities:[],implementation_languages:[]}; Tool{tool_types:[]}; Intrusion-Set/Threat-Actor{goals:[],resource_level,primary_motivation,secondary_motivations:[],threat_actor_types:[],sophistication}; Attack-Pattern set mitre_id="Txxxx"; Vulnerability mitre_id="CVE-..."; Identity-Sector name is a sector.
relationships[] item: {source(tmp_id), predicate, target(tmp_id), confidence(0-100), procedure(optional), evidence(<=160 chars)}.
allowed predicate + legal pairs: operator(Intrusion-Set/Threat-Actor/Campaign) uses->Malware/Tool/Attack-Pattern/Infrastructure ; operator targets->Identity-Sector/Identity-Organization/Location/Vulnerability ; Campaign/Intrusion-Set attributed-to->Intrusion-Set/Threat-Actor ; Malware uses->Attack-Pattern/Tool, exploits->Vulnerability, variant-of->Malware, drops/downloads->Malware/Tool, communicates-with/beacons-to/exfiltrates-to->Infrastructure, authored-by->Threat-Actor ; Attack-Pattern subtechnique-of->Attack-Pattern ; Tool delivers/drops->Malware ; also originates-from->Location, impersonates->Identity, part-of, cooperates-with.
RULES: extract ONLY what the report states; no inference/outside-knowledge; no related-to; evidence <160 chars (brief pointers, never report reproduction).`

const resilience = (a) => a < 2 ? '' :
`RESILIENCE MODE: process each report INDEPENDENTLY. If one report cannot be processed, SKIP only it and CONTINUE. ALWAYS write the output array for every report you could process — never abort the whole batch over one report.`

const prompt = (i, attempt) => `${AUTH}
You process BATCH ${i} of config "${CFG}". Engine dir: ${ENG}
1. If ${ENG}/runs/${CFG}/proposals/${i}.json exists and is non-empty JSON, reply "batch ${i}: cached" and STOP.
2. Run: ${PY} ${ENG}/ingest.py fetch ${CFG} ${i}
3. Read ${ENG}/runs/${CFG}/bodies/${i}.json (array of {report_id,name,body}).
4. For EACH report with a non-empty body, extract one object {report_id, primary_subject, entities:[], relationships:[]}.${rules}
${HINT ? '\nCORPUS-SPECIFIC GUIDANCE:\n' + HINT + '\n' : ''}${resilience(attempt)}
5. Write the JSON ARRAY (one object per processed report) to ${ENG}/runs/${CFG}/extracts/${i}.json (valid JSON only).
6. Run: ${PY} ${ENG}/ingest.py resolve ${CFG} ${i}
Reply ONLY: "batch ${i}: <R> reports, <E> entities, <edges> edges" from the resolve output.`

const isOk = (t) => typeof t === 'string' && (/batch\s+\d+:\s+\d+\s+reports/i.test(t) || /cached/i.test(t))

phase('Extract+Resolve')
if (!IDX.length) { log('no batch indices (pass args.only or args.batches); nothing to mine'); }
let pending = IDX.slice()
for (let attempt = 1; attempt <= MAX_ATTEMPTS && pending.length; attempt++) {
  const results = await parallel(pending.map((i) => () =>
    agent(prompt(i, attempt), { label: `b${i}${attempt > 1 ? '.r' + attempt : ''}`, model: 'sonnet', phase: 'Extract+Resolve' })))
  const still = pending.filter((_, idx) => !isOk(results[idx]))
  log(`attempt ${attempt}: ${pending.length - still.length}/${pending.length} ok · ${still.length} retry`)
  pending = still
}
if (pending.length) log(`UNRECOVERED after ${MAX_ATTEMPTS} (${pending.length}): ${pending.join(',')}`)
else log(`all ${IDX.length} batches extracted + resolved`)

phase('Consolidate')
await agent(`Run exactly: ${PY} ${ENG}/ingest.py consolidate ${CFG} — then reply with the single printed summary line.`,
  { label: 'consolidate', phase: 'Consolidate' })

let seat = 'dry-run (seat=false)'
if (DO_SEAT) {
  phase('Seat')
  seat = await agent(`Run exactly: ${PY} ${ENG}/ingest.py seat ${CFG} --commit — writes the deduped intel into xtm2 (create net-new, enrich existing, seat edges, labeled per config, reversible). Reply with the printed COMMITTED summary line and the error count.`,
    { label: 'seat', phase: 'Seat' })
}
return { config: CFG, attempted: IDX.length, unrecovered: pending, seat }
