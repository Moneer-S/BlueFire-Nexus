# Local API

BlueFire serves one loopback JSON API under `/api/v1`. Requests and responses use ordinary HTTP; run execution is managed by durable background jobs. The API is the HTTP adapter over the same `BlueFireService` used by the CLI.

## Security and transport

- Default listener: `http://127.0.0.1:8765`.
- Non-loopback bind addresses are rejected.
- Host must identify the current loopback listener and port.
- Every API request requires a valid bounded session in `X-BlueFire-Session`; cookies are not accepted as authority. The packaged UI exchanges the CLI's 384-bit one-time connection code via `X-BlueFire-Browser-Bootstrap` on `POST /api/v1/session`, receiving a no-store JSON object with one `session` value. It keeps that value in origin-and-tab-scoped session storage, sends it only to the exact API origin, omits ambient credentials and refuses redirects. The server stores only digests. An optional manual launch fragment is stripped before exchange; the desktop opener receives only the credential-free URL.
- Every POST requires an exact same-origin `Origin` header.
- Request bodies require one numeric `Content-Length` and are limited to 1 MiB. Only `POST /api/v1/recordings` and `POST /api/v1/recordings/deltas` have a limit of their own, the server's `max_recording_body`: one recording file of 8 MiB in base64, and 1 KiB, because one recording is larger than the other JSON bodies.
- Duplicate JSON keys, non-finite numbers, transfer encoding, absolute request targets, traversal, backslashes, and NUL paths are rejected.
- Responses use restrictive CSP, frame, referrer, permissions, and content-type headers.
- Static UI assets are public, but the API is not. No permissive CORS or remote/multi-user authentication is provided.

Do not expose this API through a reverse proxy, tunnel, port forward, or container publish rule without a separately reviewed authentication/authorization layer.

## Endpoints

| Method | Path | Result |
|---|---|---|
| GET, POST | `/api/v1/session` | Validate an existing session or exchange one exact one-use bootstrap header with an empty body |
| GET | `/api/v1/catalog` | Modes, autonomy/provider metadata, behaviors, actions, profiles |
| GET | `/api/v1/scenarios` | Authoritative active durable scenario documents |
| GET | `/api/v1/settings` | Secret-safe local settings |
| POST | `/api/v1/settings/{setting_key}` | Upsert one setting |
| GET, POST | `/api/v1/scenario-versions` | List active saved versions or save a scenario version |
| GET | `/api/v1/scenario-versions/{scenario_id}` | Active saved scenario version |
| GET | `/api/v1/scenario-versions/{scenario_id}/versions` | Complete retained history for one saved experiment |
| GET | `/api/v1/scenario-versions/{scenario_id}/versions/{version}` | Exact saved scenario version |
| GET | `/api/v1/resources/{kind}` | List one allowlisted resource kind |
| GET, POST | `/api/v1/resources/{kind}/{resource_id}` | Get or upsert one resource |
| POST | `/api/v1/research-intakes/mitre-attack-t1082-v19-2` | Import the shipped reviewed T1082 metadata into a new product-state namespace (`201`) |
| POST | `/api/v1/resources/runner-profiles/{resource_id}/activate` | Validate and activate a stored runner profile |
| POST | `/api/v1/resources/runner-profiles/{resource_id}/deactivate` | Persistently withdraw a runner profile |
| POST | `/api/v1/resources/runner-profiles/{resource_id}/probe` | Bounded, sanitized runner inventory/health probe |
| GET | `/api/v1/runner?profile_id={profile_id}` | Inert path-free status for one optional selected runner profile |
| POST | `/api/v1/runner/bootstrap` | Explicitly verify/install the native artifact and create or safely upgrade local enrollment |
| POST | `/api/v1/runner/start` | Start the separately hosted authenticated local runner |
| POST | `/api/v1/runner/stop` | Request authenticated shutdown or reconcile an exact stale process record |
| POST | `/api/v1/runner/revoke` | Revoke stopped local runner trust after safety checks |
| POST | `/api/v1/runner/remove` | Remove revoked trust after exact runner-ID confirmation and reconciliation checks |
| POST | `/api/v1/resources/model-providers/{resource_id}/activate` | Validate and select a stored AI provider |
| POST | `/api/v1/resources/model-providers/{resource_id}/deactivate` | Persistently withdraw an AI provider |
| POST | `/api/v1/resources/plugins/{resource_id}/activate` | Activate reviewed declarative plugin metadata |
| POST | `/api/v1/resources/plugins/{resource_id}/deactivate` | Deactivate declarative plugin metadata |
| POST | `/api/v1/ai/drafts` | Draft one validated, deliberately unsaved scenario graph |
| GET | `/api/v1/detection-lab/health` | Detection persistence and parser/compiler readiness |
| GET, POST | `/api/v1/detections` | List candidates or upsert a strict hypothesis (`201`) |
| GET | `/api/v1/detections/{candidate_id}` | Get one strict persisted candidate |
| POST | `/api/v1/detections/{candidate_id}/parse` | Parse, compile, or structurally check source |
| POST | `/api/v1/detections/{candidate_id}/exercise-fixtures` | Exercise bounded malicious fixtures |
| POST | `/api/v1/detections/{candidate_id}/exercise-observed` | Exercise immutable observed run evidence |
| POST | `/api/v1/detections/{candidate_id}/evaluate-benign` | Evaluate bounded benign fixtures and notes |
| POST | `/api/v1/detections/{candidate_id}/reject` | Explicitly reject a non-terminal candidate |
| POST | `/api/v1/detections/{candidate_id}/clone` | Create a new immutable same-semantics revision |
| POST | `/api/v1/detections/{candidate_id}/tune` | Create a new immutable rule-semantics revision |
| POST | `/api/v1/detections/{candidate_id}/compare` | Compare two revisions from one lineage |
| POST | `/api/v1/scenarios/validate` | Validated graph and issues |
| POST | `/api/v1/runs/preflight` | Plan, policy/readiness, scope, approval, cleanup, AI metadata |
| POST | `/api/v1/runs` | Submit a durable run job (`202`) |
| GET | `/api/v1/jobs` | Bounded controller-owned non-terminal job inventory for UI restoration |
| GET | `/api/v1/jobs/{job_id}` | Durable job state and progress |
| POST | `/api/v1/jobs/{job_id}/approval` | Approve one exact Execute intent (`202`) |
| POST | `/api/v1/jobs/{job_id}/retry` | Create a replacement for one safely settled interrupted job (`202`) |
| GET | `/api/v1/jobs/{job_id}/proposals` | List durable proposal reviews |
| GET | `/api/v1/jobs/{job_id}/proposals/{proposal_record_id}` | Exact proposal review envelope |
| POST | `/api/v1/jobs/{job_id}/proposals/{proposal_record_id}/accept` | Accept and deterministically replan (`202`) |
| POST | `/api/v1/jobs/{job_id}/proposals/{proposal_record_id}/reject` | Reject without graph mutation (`202`) |
| POST | `/api/v1/jobs/{job_id}/pause` | Request cooperative pause (`202`) |
| POST | `/api/v1/jobs/{job_id}/resume` | Resume a paused job (`202`) |
| POST | `/api/v1/jobs/{job_id}/cancel` | Request cooperative cancellation (`202`) |
| GET | `/api/v1/runs` | Run summaries |
| GET | `/api/v1/runs/{run_id}` | Full run, evidence, detections, events, manifest |
| GET | `/api/v1/runs/{run_id}/events` | Cursor-paginated run events |
| POST | `/api/v1/runs/{run_id}/replays` | Create a lineage-linked replay (`201`) |
| GET, POST | `/api/v1/recordings` | List the shipped and imported recordings, or import one (`201`) |
| GET | `/api/v1/recordings/{recording_id}` | One whole recording with its list entry |
| GET | `/api/v1/recordings/{recording_id}/files/{sha256}` | One kept file of a recording by its SHA-256, for a run evaluated more than once |
| GET, POST | `/api/v1/recordings/deltas` | List the comparisons of two kept recordings, or import one (`201`) |
| GET | `/api/v1/recordings/deltas/{delta_id}` | One whole comparison with its list entry |
| GET | `/api/v1/scoreboard` | The scoreboard shipped with BlueFire and the judging of its runs from plain alert files, each whole, or `null` in its place when it does not ship |
| POST | `/api/v1/comparisons` | Compare two or more runs |
| GET | `/api/v1/comparison-snapshots` | List recent immutable run-comparison snapshots |
| GET | `/api/v1/comparison-snapshots/{snapshot_id}` | Reopen a saved comparison and check current source-bundle integrity |

The service maintains a migrated local SQLite product store and exposes its schema/seed/restart-recovery summary in `catalog.product_state`. Settings, saved scenario versions, and allowlisted resource documents can be managed through the routes above. The ProductStore remains authoritative for recursive plaintext-secret rejection and content-addressed scenario versioning; the underlying Python store is not an implied public API.

## Requests

### AI graph draft

`POST /api/v1/ai/drafts` turns a bounded natural-language objective into a typed,
registered scenario draft. The body accepts exactly:

```json
{
  "objective": "Create synthetic records, inspect them, and clean up.",
  "provider_id": "deterministic-offline.v1",
  "max_nodes": 8,
  "max_edges": 16
}
```

`provider_id` may be omitted or null to use the active provider. `max_nodes` is
bounded to 1–16 and `max_edges` to 0–32; the defaults are 8 and 16. The
deterministic provider is fully offline. The configured Responses provider uses
its credential environment reference, strict Structured Outputs, no tools, and
deterministic fallback. No credential value is returned or persisted by this
operation.

The result has schema `bluefire.ai-graph-draft-result.v1` and contains
`draft_id`, `saved: false`, a complete `bluefire.scenario.v1` document,
`rationale`, `assumptions`, and an `audit` object. The audit records requested
and effective provider/model metadata, fallback and usage data, input and
allowlist digests, selected registered behavior IDs and parameter fields,
normalization details, and validation status.

Model output is not accepted as a scenario directly. It may choose only
registered non-metadata behavior IDs and exact primitive parameter values from
the request-specific catalog. It cannot supply action IDs, commands, paths,
artifact bindings, profiles, scope, approvals, execution mode, or policy.
BlueFire derives identity, graph bindings, provenance, and limitations, then
validates the normalized document against the registry. The draft is never
saved, run, approved, or otherwise authoritative; use the ordinary scenario
version and run workflows as separate explicit operations.

### Reviewed T1082 source intake

`POST /api/v1/research-intakes/mitre-attack-t1082-v19-2` accepts one exact local activation
request:

```json
{
  "destination_id": "operator-review-20260829",
  "runner_profile_id": "sandbox-execute.v1",
  "operator_id": "local-source-reviewer"
}
```

The ID must be a stable lowercase management identifier and must name a new namespace. BlueFire
maps it to `source-intakes/{destination_id}/` beneath the configured run-state root; the API does
not accept or return an absolute filesystem path. Existing namespaces, traversal, platform device
names, query parameters, alternate source paths, and caller-supplied transform requests are
refused. `runner_profile_id` must select an Execute profile that enables the fixed reviewed
`endpoint.discovery.windows-version.v1` opcode, and its authenticated runner inventory must report that
opcode ready. `operator_id` is written to the local trust, installation, and activation audit trail.

The operation reads only the shipped, digest-pinned ATT&CK v19.2 T1082 JSON asset and invokes the
fixed reviewed metadata transformer. A `201` result includes the complete validated intake
envelope, its record and projected-output digests, and an artifact object containing a product-state
reference, byte count, media type, and SHA-256 of the canonical envelope. A separate
`license_review` object binds the exact packaged license ID, URL, byte count, SHA-256, required
notice, and successful byte-verification state. Missing, linked, resized, changed, or digest-mismatched
license bytes refuse the intake. The upstream source contributes no executable material. Instead,
BlueFire builds its fixed, independently implemented action-package recipe, creates an Ed25519 key
only in process memory, records truthful local publisher trust, discards the private key without
persisting or returning it, durably installs the signed package, and activates it only after the
ordinary exact runner and catalog checks pass. Before trust publication, only the public key and
signed envelope are placed in a bounded private recovery stage; this lets a process or installation
failure reuse the exact signer without retaining private material. No network request occurs.

`package_activation` reports the immutable package identity, whether this call installed or merely
resumed it, the runner verification digests, and the exact catalog generation/digest delta. A fresh
success adds `research.attack.system-information-discovery.v1` and
`research.attack.system-information-discovery-action.v1` to the live and restart-durable catalog.
If activation fails after installation, the caller's destination reservation is released and an
exact retry may resume the already verified installed package. If the package is already active, a
new destination performs a fresh runner revalidation without creating another package, trust event,
or catalog generation. Retrying a successfully published destination returns its exact immutable
receipt without another activation; use a new destination ID for a separate review.

Every successful destination also receives its own canonical
`intake.mitre-t1082.v1.operation-receipt.json`. The returned `operation_receipt` descriptor contains
only a relative state reference, media type, SHA-256, byte count, and the exact receipt record. That
record binds the destination/operator/profile, intake record and artifact digests, package identity
and digests, activation operation, resulting catalog generation/digest, and UTC completion time.
Receipt publication is exclusive and atomic. A caught failure releases the requested new
destination. When failed state cannot be removed without a pathname race, BlueFire instead moves
the exact destination namespace to a hidden, no-replace quarantine beneath `source-intakes/` and
returns its relative state reference in the error details. Every child entry is retained; a collided
quarantine or rebound destination is preserved and reported rather than overwritten or deleted. A
hard interruption resumes only an exact artifact-only destination under the durable catalog lease.
Revalidating an already-active package still produces a distinct receipt for the new destination
without fabricating another activation event.

### Validate

```json
{
  "scenario": {
    "schema_version": "bluefire.scenario.v1",
    "id": "scenario.example.v1",
    "title": "Example",
    "purpose": "Validate one bounded behavior.",
    "start": "inspect_system",
    "steps": [
      {
        "id": "inspect_system",
        "behavior_id": "endpoint.discovery.system.v1"
      }
    ],
    "edges": [],
    "provenance": {
      "source": "Local reviewed example",
      "reference": "example contract",
      "license": "MIT",
      "derived": false
    },
    "limitations": ["Example only."]
  }
}
```

### Preflight or run submission

Canonical request fields consumed by the service are:

```json
{
  "scenario": {"schema_version": "bluefire.scenario.v1"},
  "mode": "simulate",
  "runner_profile_id": "sandbox-simulate.v1",
  "target_scope": {"scope_refs": ["sandbox.workspace"]},
  "autonomy": "off",
  "ai_provider_id": "deterministic-offline.v1"
}
```

The service requires explicit Execute scope and checks it against the profile. `POST /runs` does not accept an inline browser confirmation as authority; it removes any inline `approval`, creates an immutable bound approval request, and holds the job in `awaiting_approval`. Treat fields returned by preflight and run submission as authoritative; do not assume an extra client-only field changed backend behavior.

`action_implementations` is Execute-only and maps at most 100 bounded scenario step IDs to registered action IDs. Each selected action must belong to that step's behavior and be enabled by the exact runner profile. The resolved per-step choices are persisted in the job and plan and included in the exact approval state/plan digests. Simulate rejects the field, including an empty object, because simulations never select executable implementations.

```json
{"action_implementations":{"inspect_system":"endpoint.discovery.system.v1"}}
```

`ai_enabled` remains a compatibility alias: false maps to Off and true maps to Assist. Do not send it together with `autonomy`; new clients should use `autonomy`.

### Durable run jobs and Execute approval

`POST /api/v1/runs` returns `202` immediately:

```json
{
  "schema_version": "bluefire.run-job-submission.v1",
  "job": {
    "job_id": "job-0123456789abcdef0123456789abcdef",
    "state": "awaiting_approval",
    "progress": {"phase": "awaiting_approval"},
    "result_ref": null
  },
  "approval_request": {
    "approval_id": "approval-...",
    "status": "pending",
    "profile_id": "sandbox-execute.v1",
    "maximum_tier": "controlled",
    "expires_at": "2026-08-24T01:00:00Z"
  },
  "preflight": {"status": "approval_required", "ready": false}
}
```

Simulate jobs normally move through `queued`, `planning`, `running`, and `completed`. Execute adds `awaiting_approval`. Other durable states are `paused`, `cancelling`, `cancelled`, `failed`, and `interrupted`.

Before approving Execute, display the returned canonical preflight, approval binding/envelope, profile, target scope, tier, effects, and cleanup. Then submit only the operator identity:

```json
{"approved_by": "local-operator"}
```

to `POST /api/v1/jobs/{job_id}/approval`. The service recomputes preflight, verifies every stored binding field, approves and consumes the one-time record, and only then releases the worker. An expired, changed, reused, or non-waiting intent is refused. Approval responses never expose the nonce.

Use query-free `GET /api/v1/jobs` to restore only the bounded non-terminal jobs currently owned by the in-process controller; it is not job history. Poll `GET /api/v1/jobs/{job_id}` for state and progress. The response also includes the current nonce-free `approval_request` when one is bound to the job, so a reloaded client can redisplay the exact pending digests before enabling approval. A fresh AI-proposal Execute approval in job progress takes precedence over the already-claimed original request approval. Progress includes `phase` and bounded orchestration checkpoint fields; after the run finishes it includes `run_id`, `run_status`, and `completed_steps`, while `result_ref` is the run ID. Use that ID with run detail or the event-page endpoint. There is no SSE or WebSocket stream.

Pause, resume, cancel, and retry requests use `{}` bodies. Pause is acknowledged at an orchestration checkpoint, and a running cancellation may first report `cancelling`. Retry is replacement, never continuation: only a safely settled interrupted `scenario.run` job is eligible. A replacement Execute job is preflighted again, receives a new approval request, and cannot inherit or reuse the source capability.

### AI proposal review and continuation

An actionable Assist proposal, or any Execute mutation proposed under Auto, leaves the durable job in `awaiting_approval`. Job progress identifies `approval_kind: "ai_proposal"`, the `proposal_record_id`, and exact `state_digest`, `plan_digest`, and `proposal_digest`. The v2 record can carry the exact registered next edge for the observed outcome, a compatible behavior, bounded primitive parameter changes, an action already registered for the exact profile, or one bounded retry. Read the complete review envelope and digests, then accept or reject with exactly:

```json
{
  "decided_by": "local-operator",
  "state_digest": "sha256:...",
  "plan_digest": "sha256:...",
  "proposal_digest": "sha256:..."
}
```

The service refuses unknown fields, stale or already-resolved records, tampered digests/content, unregistered or cross-paired choices, an edge for another observed outcome, an action not enabled by the exact profile, an out-of-schema parameter, an exhausted retry, and a review that is not the job's current gate. Rejecting finishes the job at the original run without a continuation. Accepting Simulate reconstructs an immutable lineage-linked continuation, validates the exact bounded choice, recompiles the deterministic plan, reruns preflight, and releases the job without an Execute capability.

Accepting an Execute proposal does **not** release execution. Because the source workspace was cleaned, BlueFire reconstructs the accepted choice as a full replay from the scenario start in a fresh approval-specific workspace. It creates a new approval request bound to the mutated scenario, recompiled plan, target scope, profile, tier, provider, action map, and proposal lineage; the job remains `awaiting_approval` with `approval_kind: "ai_proposal_execute"`. Review that new envelope and call the ordinary job `/approval` endpoint. The original Execute approval is already claimed and explicitly refused. Planning/preflight are recomputed again at approval and execution, and normal policy/runner checks remain authoritative.

### Replay

```json
{
  "exact": false,
  "from_step_id": "discover_records",
  "swap_step_id": "discover_records",
  "swap_behavior_id": "sandbox.discovery.metadata.v1",
  "autonomy": "off",
  "ai_provider_id": "deterministic-offline.v1",
  "runner_profile_id": null,
  "parameter_overrides": {"discover_records": {"record_limit": 12}},
  "action_implementations": {"discover_records": "sandbox.discovery.metadata.v1"},
  "defense_change": "Enabled reviewed detection revision 2"
}
```

`exact: true` cannot be combined with a variant. `parameter_overrides` maps step IDs to partial parameter changes; each object is merged into the source step parameters and the complete merged result is revalidated against the replayed behavior. Execute replay preserves the source plan's action choices for untouched steps. An explicit `action_implementations` override is validated against the replayed behavior and current profile and is recorded in lineage. A compatible behavior swap without an explicit action override deterministically re-resolves only the swapped step and records that change. Every Execute replay receives a fresh exact approval bound to the resulting choices; the source approval is never reused. Execute replay additionally needs target scope and inline approval. Replay currently remains synchronous within its POST request; it is not submitted through the background job controller. Admission is fenced at five seconds: a request that acquires catalog authority after that deadline returns `409 replay_busy` before approval, workspace creation, or effect dispatch.

### Product settings

The only writable setting is `ui.preferences`. `POST /api/v1/settings/ui.preferences` requires
exactly this versioned, non-authoritative document:

```json
{
  "value": {
    "schema_version": "bluefire.ui-preferences.v1",
    "theme": "dark",
    "effect_mode": "simulate",
    "autonomy": "off"
  }
}
```

Unknown setting keys, missing or extra preference fields, unknown schema versions, and invalid enum
values are rejected. These preferences never define profile, scope, action, runner, approval,
cleanup, budget, detection-backend, provider, model, endpoint, or credential authority.

Execute run requests may include a bounded `collectors` list. The service currently accepts only
`collector.filesystem.sandbox.v1` as an available per-run collector, defaults Execute to that
collector when omitted, binds the resulting collector selection into preflight/approval, and rejects
Simulate collector selections. Managed collector resources remain metadata; saving a collector
record does not dynamically activate code.

### Saved scenario versions

`GET /api/v1/scenario-versions` lists the active durable version of each saved scenario. `GET /api/v1/scenario-versions/{scenario_id}/versions` returns the complete retained history of one experiment, newest version number first, in the same `{schema_version,scenarios}` envelope. It does not change the active head and accepts no query parameters or writes. A missing history returns 404. Re-saving previously stored content may select an older version as active; the largest version number is not necessarily the active head.

The Experiments page loads history on demand. Exact version links read `/api/v1/scenario-versions/{scenario_id}/versions/{version}` separately; an unavailable or mismatched exact version never substitutes the active head. Selecting a version does not replace unsaved work; opening it still uses the working-draft review.

Save a validated registered scenario with:

```json
{"scenario": {"schema_version": "bluefire.scenario.v1"}}
```

Identical content reuses its content-addressed version; changed content creates the next version. The active and exact-version GET routes return the saved metadata plus canonical scenario document. The collection is not a complete version-history listing; clients that retain a returned version can retrieve it through `/versions/{version}`.

### Managed resources

Resource routes accept only these path kinds:

| Route kind | Stored kind |
|---|---|
| `actions` | `action` |
| `collectors` | `collector` |
| `comparisons` | `comparison` |
| `detections` | `detection` |
| `detection-backends` | `detection_backend` |
| `model-providers` | `model_provider` |
| `plugins` | `plugin` |
| `research-sources` | `research_source` |
| `runners` | `runner` |
| `runner-profiles` | `runner_profile` |

Upsert an item with exactly `document` and optional lowercase stable `status`:

```json
{
  "document": {"name": "Local collector", "enabled": true},
  "status": "ready"
}
```

Resource IDs use the same stable lowercase identifier rule as setting keys. Unknown kinds, extra path segments, query parameters, duplicate/unknown envelope fields, malformed IDs, and plaintext secret values are rejected. A generic save remains metadata-only: it does not dynamically install code, register a behavior, activate a collector, or expand runner authority. `active` and `inactive` are reserved statuses for runner profiles and model providers and cannot be supplied through generic upsert.

Research sources use the stricter `bluefire.research-source.v1` document and only `draft` or `pinned` status. A saved document is immutable for its resource ID: an exact draft may be promoted to `pinned`, but it cannot be demoted or replaced, and changed metadata requires a new source ID. Its `reference_url` must be HTTPS and contain the declared non-moving pin. Source intake additionally records project, exact ref, file-level license review, trademark considerations, use classification, imported/adapted paths, attribution, security review, verification date, update status, and transformation history. BlueFire does not fetch the URL or hash remote bytes; the resource digest and any detection `source_digest` bind the validated registered metadata document. See [Source intake](SOURCE_INTAKE.md).

Detection is the exception to generic resource writes. `GET /api/v1/resources/detections` remains a compatibility read, but generic detection POST returns `409 detection_lifecycle_required`; all detection changes must use the explicit lifecycle routes below.

### Detection Lab lifecycle

Create a behavior-linked hypothesis with exactly the required identity fields and optional bounded research metadata:

```json
{
  "behavior_id": "sandbox.collection.stage.v1",
  "title": "Sandbox staging observation",
  "target_language": "internal",
  "logsource": {"category": "file_event", "product": "generic"},
  "selection": {"artifact_type": "file_observation", "path|contains": "staged/"},
  "provenance": {"source": "operator-authored", "license": "MIT"},
  "known_misses": ["Requires filesystem observation fields."],
  "predicted_fields": ["artifact_type", "path"]
}
```

`POST /api/v1/detections` derives an origin candidate ID from behavior, language, logsource, and selection. The definition is immutable: submitting the exact same definition is idempotent, while any changed definition returns `409 detection_revision_required`. Use `/clone` to create a new same-semantics revision or `/tune` to change selection/logsource semantics. Every v2 candidate records its revision number, stable root ID, parent ID, revision kind, and definition digest; revision numbers are allocated atomically per lineage. Every accepted lifecycle operation appends a bounded row containing action, prior/current state, outcome, input digest, timestamp, and immutable run ID when applicable.

Parsing uses an exact `{}` body for `internal`, and `{"source":"..."}` for Sigma, SQLite, YARA, and SPL. Internal uses the maintained structured matcher. Sigma parses exactly one rule with pySigma and converts it through the exact pinned SQLite backend; native SQLite accepts exactly one bounded `SELECT` from the fixed `logs` table and requires `fixture_id` once in the result. YARA uses YARA-Python with includes disabled and warnings treated as errors. YARA-L has no authoritative local evaluator and remains unavailable rather than being treated as YARA. SPL has only a structural checker: success records the bounded source and checker result but deliberately remains `hypothesis`. Missing authoritative adapters return `503` without advancing state; parser/compiler/query rejection is persisted as `rejected`.

Malicious and benign fixture actions accept explicitly named JSON fixtures, at most 128 and 1 MiB in total. YARA fixtures contain only `fixture_id` and text `data`; matching compiles the persisted source and uses a timeout. Internal uses the bounded structured matcher. Sigma is freshly reconverted and both Sigma and native SQLite execute in a query-only, authorizer-guarded, capped in-memory database; the response retains query identity, versions, mapped/unsupported fields, evaluated/matched IDs, result shape, and limits. Benign evaluation also requires a bounded `notes` list:

```json
{
  "fixtures": [{"fixture_id": "benign-1", "path": "documents/a.txt"}],
  "notes": ["Declared benign fixture did not match."]
}
```

Observed exercise accepts only `{"run_id":"...","evidence_ids":["evidence-..."]}`. The run must be finalized, its bundle manifest must verify, each evidence content/record/identity hash is recomputed, and every selected record must have `observed` provenance. Callers cannot submit evidence inline. YARA bytes cannot be inferred from JSON evidence, and SPL is not authoritative, so observed JSON exercise is limited to internal, converted Sigma, and native SQLite semantics.

Candidate source, fixtures, notes, field drift, match counts, and lifecycle history are persisted in the `detection` resource with status equal to the honest candidate state. ProductStore's recursive secret-shaped-field rules apply to every persisted candidate; arbitrary commands, paths to execute, dynamic imports, and backend execution configuration are not accepted by these routes.

`POST /api/v1/detections/{candidate_id}/compare` accepts exactly `{"candidate_id":"..."}` and requires both definitions to share a revision root. The content-derived result compares source attribution and registered public-baseline metadata, rule digests, predicted/observed fields and drift, lifecycle history, malicious fixtures, observed evidence/run IDs, and benign fixtures/notes. It does not fetch or execute a public rule corpus.

Plugin resources use the stricter `bluefire.plugin.v1` contract documented in [Plugin SDK](PLUGIN_SDK.md). Their save envelope contains exactly `document`; caller-supplied status and unknown manifest fields such as entry points, commands, or free-form execution configuration are rejected. The manifest ID must equal the route ID. Status is derived from `enabled` and `trust`, then changed only through the explicit plugin activation/deactivation routes.

```text
POST /api/v1/resources/plugins/{plugin_id}/activate
POST /api/v1/resources/plugins/{plugin_id}/deactivate
{}
```

Activation requires an enabled, reviewed or trusted manifest with strict provenance and a non-placeholder SHA-256 integrity identity. It registers durable metadata only and does not verify external bytes or publisher identity. Activation and inventory responses explicitly report `executable_loading: false` and `dynamic_actions: false`; Python entry points are disabled. `GET /api/v1/resources/plugins` includes sanitized health/inventory metadata, and active/inactive state survives restart.

Runner-profile and model-provider runtime changes use their explicit action routes with an exact `{}` body. Runner profile activation parses the stored document through the strict `RunnerProfile` contract, requires its document ID to match the resource ID, and validates every action/capability/tier/platform reference against the built-in registry before persisting `active`. Model provider activation likewise parses the stored document through `AIProviderConfig`, requires matching IDs, and makes that provider the default selectable provider. Activating one model provider persistently deactivates any previously activated provider. The reviewed deterministic provider is always retained as the fallback and cannot be deactivated.

Drafts and malformed documents never affect preflight or provider construction. An activated document becomes authoritative immediately and remains active after restart; `deactivate` persists `inactive` and removes it from normal selection. Active resources must be deactivated before their document can be edited. Editing an inactive document preserves its inactive status until a later successful activation. YAML configuration remains the baseline for resources without an activated or inactive persisted override.

The runner probe accepts no path, executable, environment-variable name, or secret from the request. It looks up one stored, strictly validated profile and contacts only the already-running managed host through its authenticated transport. It never bootstraps or starts a process. The response returns only allowlisted version, platform, action ID/version/readiness, and health fields; raw inventory fields, paths, stderr, credentials, and exception text are not returned. A custom embedded runner transport is responsible for honoring the same bounded inventory contract.

Managed lifecycle routes accept only these exact JSON objects:

```text
POST /api/v1/runner/bootstrap  {"profile_id":"sandbox-execute.v1","allow_upgrade":false}
POST /api/v1/runner/start      {"profile_id":"sandbox-execute.v1"}
POST /api/v1/runner/stop       {"profile_id":"sandbox-execute.v1"}
POST /api/v1/runner/revoke     {}
POST /api/v1/runner/remove     {"confirm_runner_id":"bluefire-rust-runner.v1"}
```

`profile_id` may be omitted only when the configured Execute-profile choice is unambiguous. Bootstrap is explicit and verifies platform, architecture, artifact digest, inventory compatibility, private storage, and local trust. `allow_upgrade: true` is accepted only for a stopped, clean lifecycle and never bypasses task, receipt, trust, or artifact checks. Status is inert. `GET /runner` retains its existing default-profile behavior; its optional `profile_id` query selects one canonical configured profile and checks that profile against the existing enrollment before authenticated readiness. Empty, duplicate, malformed or extra query fields are refused; an unknown configured profile returns 404 and an unenrolled profile cannot borrow another profile's ready state. Stop is the recovery path for a stale process record and may refuse while authenticated tasks are still draining. Revocation requires a stopped host and reconciled receipt/watchdog state. Removal requires the exact status-reported runner ID and refuses live or orphaned transport state. Responses never disclose managed paths, private keys, unlock material, task HMAC material, or raw process errors.

### Compare

```json
{"run_ids": ["BASELINE_RUN_ID", "CANDIDATE_RUN_ID"]}
```

At least two unique IDs are required; the first is the baseline.

### Recordings

A recording is one file in the format of [RECORDING.md](RECORDING.md): what an
engine outside the app, such as the lab, ran and what the defenses saw. The app
keeps two kinds:

- `shipped`: a recording that comes with BlueFire, under
  `bluefire/data/recordings/`. Each is one that a workflow of this repository
  recorded in CI, and its entry gives that run's address from the recording's
  own `source.run_url`. It cannot be replaced.
- `imported`: a recording sent to `POST /api/v1/recordings` or imported with
  `bluefire recordings import`, kept as `<runs-dir>/recordings/<id>.json`.

`GET /api/v1/recordings` returns:

```json
{
  "schema_version": "bluefire.recording-list.v1",
  "recordings": [
    {
      "id": "175a3a26",
      "title": "60 published tests on one Linux host",
      "kind": "test list",
      "source": {"engine": "bluefire-lab", "environment": "GitHub-hosted runner",
                 "started": "...", "finished": "...", "run_url": "...", "commit": "..."},
      "score": {"steps": 60, "took_effect": 60, "alerted": 3, "seen": 56, "unseen": 1,
                "alerted_with_lab_rules": 17, "stopped": 8, "false_alerts": 2},
      "counts": {"steps": 91, "events": 1931, "alerts": 233},
      "origin": {"kind": "shipped", "run_url": "...", "note": "Shipped with BlueFire. ..."},
      "running": false,
      "digest": "sha256:..."
    }
  ],
  "unreadable_count": 0,
  "omitted_count": 0
}
```

`origin.note` says in plain words what the entry is. For an imported recording
it says what BlueFire checked (the format, and that the score, the outcomes, the
events, the alerts and the times agree) and what it cannot confirm (that the
steps ran, where and when, which sensor recorded each event, which step reached
the goal, and the engine, commit and CI run the file names). `running` is true
while the recording has no `source.finished`. An attack path that a guard
stopped a step of also has `stops`, one entry for each such step in run order:
`{"test": 5, "stage": "The shop's door", "place": 3, "guard": "Wazuh's account lock on web"}`,
with the step's count among the path's tests, the title of its stage, its
place among that stage's planned steps (among the stage's steps in run order
when the recording has no plan), and the name of the guard, each where the
recording has it. A hardened rerun that its change stopped is not among them.
A recording that names its case has `case`, `{"id", "title"}`, and one that
names its defenses has `first_defense`, `{"id", "name", "judged"}` of the
first, whose judgement `score` is. The list reads at most 200
imported files, in the order of their ids: `unreadable_count` counts those that
no longer follow the format, which are left out, and `omitted_count` the
imported files after the 200th, which are not read.

`GET /api/v1/recordings/{recording_id}` returns
`{"schema_version": "bluefire.recording-entry.v1", "summary": {...}, "sha256": "...", "recording": {...}}`
with the whole recording as it was shipped or imported. An id is 1 to 64
letters, digits, `-` or `_`; any other is `400 invalid_recording_id`, and an
unknown one `404 recording_not_found`. This is the first file kept for the id,
and `sha256` is the SHA-256 of that file, by which a comparison names it and
under which the next route serves the same file. Another file kept beside it is
reached only by its own SHA-256. A recording that is still running is replaced as it grows, so it has no `sha256`.

`GET /api/v1/recordings/{recording_id}/files/{sha256}` returns one kept file of
the id by the SHA-256 of the file, the first or another evaluation of the same
run, as `{"schema_version": "bluefire.recording-entry.v1", "summary": {...},
"sha256": "...", "recording": {...}}`. A SHA-256 that is not 64 hex digits is
`400 invalid_recording_file`, and one no kept file of the id has `404
recording_file_not_found`.

`POST /api/v1/recordings` takes `{"recording_file": "<base64>"}`, the recording
file's bytes, which are kept as they were sent, so that the kept file's SHA-256
is the one its engine wrote; or `{"recording": {...}}`, the recording as an
object, kept as canonical JSON. The id `deltas` is refused: it is the address
of the comparisons. It returns `201` with
`{"created", "replaced", "another_evaluation", "sha256", "summary"}`, `sha256`
being the kept file's: `GET /api/v1/recordings/{recording_id}/files/{sha256}`
returns it. Under an imported id it is the SHA-256 of the file sent (of the
canonical JSON for an object). Sending the same bytes again changes nothing
(`created: false`). A recording that is still running may be sent again
whole as it grows, with the same `source.engine` and `source.started`: it
replaces the stored file in one step (`replaced: true`), and so does the same
recording in other bytes. Once stored with its end time, or when shipped, a
recording is frozen. A different finished file under its id whose `source` is
the same in every key is kept beside the first, under its SHA-256
(`another_evaluation: true`): another evaluation of the same run (the lab writes
one per set of rules it evaluates a run with), or the same recording in other
bytes, such as its original file after it was sent as an object, so that a delta
can name either file. Up to 8 files are kept for one id, and more is `409
recording_files_full`. Any other different one under its id is `409
recording_id_taken`, and so is any different recording under the id of a
recording shipped with BlueFire; the shipped recording sent in other bytes is
answered by the shipped file (`created: false`, `sha256` the shipped file's). A
name the new file would take that is held by something else is `409
recording_unreadable`. A recording that does not follow the format, or
whose parts disagree, is `422 recording_invalid`; `details.problems` lists up to
20 problems in plain words, and the message starts with the first. The Runs
screen and `bluefire recordings import` both send a file as `recording_file`,
and its bytes are read as strictly as a file: bytes that are not strict UTF-8
JSON (a key twice in one object, `NaN` or `Infinity`, a byte order mark, bytes
that are not UTF-8, more after the recording's object) are `422
recording_invalid`, with the same reason whichever way the file came in. A file
over 8 MiB is refused the same way, also when its body is over the route's
limit: that one is answered from its `Content-Length` alone. A body that is not
JSON is `400 invalid_json`. Imports into
one runs directory, from the server or the command line, take one lock in turn;
when it cannot be had within five seconds the import is
`503 recordings_busy` and nothing is stored.

A delta (the section "A delta" of [RECORDING.md](RECORDING.md)) is a comparison
of two recordings that `bluefire-lab compare` wrote. `POST
/api/v1/recordings/deltas` takes `{"delta": {...}}` and returns `201` with
`{"created", "summary"}`; the same delta again is `created: false`. It is
refused with `422 delta_invalid`, `details.problems` naming each reason, unless
it follows the format in every key the app reads, agrees with itself where the
format ties keys together (each step's `result`, `changed` and `price`, the
`counts`, `comparable`), and both recordings it names are kept, finished, as the
files it was made from (`sha256` and `id`), with the `run_url`, `environment`,
`commit`, `defense_commit` and `started` of their `source`, the `commit` of their
detector `lab` as `lab_rules_commit`, and every step id it names. A delta of one
run evaluated twice (`one_run` true) names two files of one id, and is refused
unless they are one run and say what it says of the lab's rules (see "In the
app" in [RECORDING.md](RECORDING.md)). It takes the recordings' import lock. A delta whose recording is no longer kept as the
file it names is left out of the list (counted in `unreadable_count`) and
returned as `409 delta_recording_replaced`. `GET
/api/v1/recordings/deltas` returns
`{"schema_version": "bluefire.delta-list.v1", "deltas": [...], "unreadable_count", "omitted_count"}`;
each entry has the delta's `id` (16 hex digits), `claim`, `declared_change`,
`runners`, `one_run`, `comparable`, `limit`, `lab_rules`, `refused_because`,
`counts`, `moved` (the steps it credits to the change, at most 20, each with its
`id`, `role`, `title`, `technique`, `result`, `before` and `after`, and its
`price` as the delta words it when the step has one), `before`,
`after`, the list entries of its two `recordings` (each of the very file the
delta names), and an `origin`: `shipped` only when the delta and both its
recordings are shipped, `imported` otherwise. A shipped pair of two runs side by
side in one CI run (`runners` 2), or of one run evaluated twice, also gives that
run as the origin's `run_url`: the lab made both recordings and the delta in it. `GET
/api/v1/recordings/deltas/{id}` returns
`{"schema_version": "bluefire.delta-entry.v1", "summary": {...}, "delta": {...}}`;
any other id is `400 invalid_delta_id`, and an unknown one `404
delta_not_found`. The app never computes or corrects a delta.

### Scoreboard

A scoreboard is one file in the format of [RECORDING.md](RECORDING.md), "A
scoreboard": the cases of one CI run of a range side by side. At most one
ships with BlueFire, as `bluefire/data/scoreboard.json`, and nothing imports
or replaces it. Beside it may ship `bluefire/data/alert-file-judging.json`, the
file that the lab's workflow `alert files` writes: what plain files of each
defense's alerts said about runs of the scoreboard, step by step, beside the
full judging ([lab/README.md](../lab/README.md), "Range one: what a plain file
of alerts says").

`GET /api/v1/scoreboard` returns
`{"schema_version": "bluefire.scoreboard-entry.v1", "scoreboard": {...}, "alert_files": {...}}`
with both files whole, `"alert_files": null` when the judging does not ship, and
both `null` when no scoreboard ships. The route takes no
query (`400 invalid_management_query`) and only reads (`405` for any other
method). The service checks that the scoreboard is JSON, that its `schema` is
`bluefire.scoreboard/1` and that it holds its `title`, `source`, `stages`,
`defenses` and `cases`, and that the judging is a JSON object that holds its
`source_run`, `cases`, `files` and `steps`; a shipped file that fails is `409
scoreboard_unreadable` with the reason. The lab checks the whole scoreboard
format against its JSON schema when it writes the file.

### Run event pages

`GET /api/v1/runs/{run_id}/events` reads the append-only event stream without returning the full run document. It accepts two optional decimal query parameters:

| Parameter | Default | Bounds | Meaning |
|---|---:|---:|---|
| `after_sequence` | `0` | `0` through `2^63-1` | Return events whose sequence is strictly greater than this cursor |
| `limit` | `250` | `1` through `1000` | Maximum events returned in this page |

Unknown, duplicate, signed, blank, non-decimal, or out-of-range values return `400 invalid_event_page`. A missing run returns `404 run_not_found`.

```json
{
  "schema_version": "bluefire.event-page.v1",
  "run_id": "RUN_ID",
  "after_sequence": 12,
  "next_sequence": 12,
  "has_more": false,
  "items": []
}
```

Use the returned `next_sequence` as the next request's `after_sequence`. When `items` is empty, `next_sequence` remains the supplied cursor. This is bounded polling over immutable local records, not a live event stream.

## Saved S3 access reviews

The ordinary authenticated browser opens the cloud access workspace at `/s3-access`.
Its API uses existing durable jobs and immutable run evidence; it does not create
an alternate scheduler or accept credentials. All routes below use the
`/api/v1` prefix, reject query parameters, and preserve the normal session and
mutation-Origin requirements.

| Method and path | Purpose |
| --- | --- |
| `GET /s3-access/environments` | Bounded enrolled environments and current readiness. |
| `GET /s3-access/exercises` | The latest 100 saved exercises, with an explicit truncation flag. |
| `POST /s3-access/exercises` | Save an exercise from its canonical `submission_id`, `environment_id` and exact `context_digest`. |
| `GET /s3-access/exercises/{job_id}` | Read the original exercise, operation history, safe run references and available stages. |
| `POST /s3-access/exercises/{job_id}/review` | Review one `phase` against the current saved revision and remaining authority. |
| `POST /s3-access/exercises/{job_id}/operations` | Submit the exact `phase`, `review_digest`, bounded `reviewed_by` and fresh canonical `submission_id`. |
| `POST /s3-access/exercises/{job_id}/stop` | Stop new work and request cancellation of the original pending job; body `{}`. |
| `POST /s3-access/exercises/{job_id}/recover` | Recover a pending original result or manually recheck the exact finalized original collection task when cleanup is unresolved; body `{}`. A finalized recheck never replays work, changes saved evidence, unlocks its consumed slot, or renews approval. |
| `GET /s3-access/exercises/{job_id}/audit-reviews` | Read saved operator-import reviews and bounded collected-review summaries. |
| `POST /s3-access/exercises/{job_id}/audit-reviews` | Save a local operator-import review; it does not initiate cloud retrieval. |
| `GET /s3-access/exercises/{job_id}/audit-reviews/{review_id}` | Read one immutable imported or collected review. |
| `GET /s3-access/exercises/{job_id}/audit-reviews/{review_id}/assistant-context` | Read the bounded, provenance-specific explanation context. |

Pending-result recovery uses already-sealed results or authenticated original-task
recovery to adopt a finalized result into the same pristine or known-startup run.
Missing, running or unavailable results remain unresolved; partial publication is
refused. It never replays execution or renews approval.

The phases are `inspect`, `baseline`, `apply`, `retest`, `reconcile`, `rollback`,
`audit_baseline` and `audit_retest`. The audit phases collect bounded CloudTrail
source data against the exact original read pair and configured source; they are
separate from the operator-import review route above. Their authenticated
retrieval provenance does not establish signature-chain integrity, complete
delivery or defensive effectiveness. Production audit dispatch remains
`DISPATCH_RELEASED = false`; no live cloud proof is established.

A review distinguishes this stage's `reserved` budget from `required_remaining`,
which also protects capacity for necessary fresh checks and bounded recovery.
That allowance does not increase the scope or refund previous reservations.
An identical submission is idempotent; a changed request needs a fresh review and
submission identity. Reading, reopening or reloading saved work never submits a
cloud operation. Recovery refuses missing or mismatched original evidence.

Missing enrollment remains unavailable. A saved review or its digest is not native
execution authority. Synthetic test evidence is labeled separately from
runner-reported observations; neither is an independent effectiveness claim.
Authenticated audit retrieval remains distinct from operator-imported evidence
and does not prove log integrity, complete delivery or effectiveness. Generated
resources remain `retained`.
See [S3 access review](s3-access-review.md) for workflow and evidence boundaries.

## Effective file access

The ordinary File access UI uses these query-free routes for the finite Linux
owner/non-owner workflow. Status reports prepared enrollment; reading status does
not provision identities, start a worker, or authorize an operation.

The permission-change method is not enabled in the ordinary default Execute
profile. File-access setup must explicitly enable `sandbox.permission.chmod.v1`
with its reviewed `native_tool_installations` entry; an unconfigured structural
tool is not ready and must not block unrelated default-profile runs.

| Method | Path | Result |
|---|---|---|
| GET | `/api/v1/file-access/status` | Current enrollment readiness and allowed operations |
| POST | `/api/v1/file-access/review` | Exact review for create, baseline, harden, rollback, or reset |
| POST | `/api/v1/file-access/operations` | Submit the reviewed operation with its durable submission identity |
| POST | `/api/v1/file-access/control-list` | Bounded saved control inventory |
| GET | `/api/v1/file-access/controls/{job_id}` | Retained control and operation history |
| GET | `/api/v1/file-access/operations/{job_id}` | Original operation, job state, and evidence projection |
| POST | `/api/v1/file-access/operations/{job_id}/reconcile` | Explicit authenticated evidence reconciliation |
| GET | `/api/v1/file-access/operations/{job_id}/reconciliations/{reconciliation_id}` | Exact saved reconciliation receipt |

Use the server's `allowed_operations` and exact review bindings. Reconciliation
does not redispatch the original mutations or rewrite failed, interrupted, or
cancelled job history. `settled_partial` is not completion: the retained control
may require reset and may have no completed resource. Recovered observations are
published only for complete, validated evidence; a retained baseline is historical
and permission bits are not fresh effective-access proof. Unresolved evidence or
usage remains blocking. See the [capability boundary](RELEASE_CAPABILITIES.md) for
the distinction between implemented contracts and installed or live validation.

## Authenticated diagnostics

The supported operator surfaces are the CLI and the packaged browser. A bare HTTP request is intentionally refused. For a local diagnostic, launch `bluefire ui --no-browser` and enter its one-time connection code at a hidden prompt. Keep credentials in memory, not command arguments, URLs, shell history, logs, or shared files. This standard-library example reads the catalog without exposing either credential in process arguments or following redirects:

```python
import getpass
import http.client
import json

port = int(input("BlueFire loopback port: "))
if not 1 <= port <= 65535:
    raise ValueError("Invalid port")
connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
origin = f"http://127.0.0.1:{port}"
code = getpass.getpass("One-time connection code: ")
connection.request("POST", "/api/v1/session", headers={
    "Origin": origin,
    "X-BlueFire-Browser-Bootstrap": code,
    "Content-Length": "0",
})
del code
response = connection.getresponse()
if response.status != 200:
    raise RuntimeError("Connection refused; relaunch BlueFire for a fresh code")
session = json.loads(response.read(4096))["session"]
connection.request("GET", "/api/v1/catalog", headers={
    "X-BlueFire-Session": session,
})
del session
response = connection.getresponse()
if response.status != 200:
    raise RuntimeError("Catalog request refused")
print(response.read(16 * 1024 * 1024).decode("utf-8"))
connection.close()
```

Mutation requests must also send the exact matching `Origin`. `GET /api/v1/session` confirms a valid session with `204`; it does not renew authority. Relaunch `bluefire ui` for a fresh code when exchange fails or the bounded session expires. Each new tab connects explicitly; session storage survives reloads within that tab but is not an ambient cookie shared with unrelated loopback listeners.

## Error contract

Safe service errors use:

```json
{
  "error": {
    "code": "scenario_invalid",
    "message": "Scenario validation failed.",
    "details": ["specific safe validation message"]
  }
}
```

Common statuses include 400 for malformed requests or management envelopes, 403 for origin rejection, 404 for unknown routes/runs/jobs/resources/versions, 409 for run/replay/job-control or approval conflicts, 411 for missing length, 413 for oversized bodies, 421 for invalid Host, 422 for rejected scenario/resource/setting documents, 503 for a full local job queue, and 405 for wrong methods.

Unexpected exceptions are converted to a generic `service_error`; local filesystem paths and exception details are not returned.

## Current limitations

- Job state/control and run event pages are polling APIs; there is no SSE/WebSocket stream.
- Pause and cancellation are cooperative at bounded orchestration checkpoints, not forced thread termination.
- Execute replay remains synchronous and uses the inline replay approval contract; only new `/runs` submissions use durable background jobs.
- Run list/detail and event pages return canonical local store data; clients must poll for updates.
- There is no generated OpenAPI document or client package in 0.1.x.
- The API is local single-user trust, not a remotely authenticated control plane.
- Versioning is at `/api/v1` plus schema versions in documents; unknown fields inside domain contracts are rejected.
