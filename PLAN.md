# provaud — Initial Planning Document (`PLAN.md`)

`provaud` is a read-only-first Go tool for auditing LLM API providers (**OpenAI**, **Anthropic**, **OpenRouter**, and **Doubleword**) across key hygiene, access and privilege posture, unbounded spend exposure, anomalous usage/source attribution, and audit-trail blind spots.

> **Scope of this document (Phase 1):**
> This initial `PLAN.md` focuses strictly on:
> 1. **Where provider audit documentation stands today** (and what is live-verified vs. docs-only/unverified).
> 2. **What data we want to collect and why** (normalized data domains and audit questions).
> 3. **What APIs are available** across all four providers, including quirks and gaps.
> 4. **Go architecture guardrails** (drawing from [`mdfranz/bskyban`](https://github.com/mdfranz/bskyban)) so nothing blocks adding an MCP server later.
> 5. **API key management** for `provaud`'s own credentials.
> 6. **State database and local logging.**
> 7. **Pre-implementation verification backlog and open decisions.**
>
> **Explicitly deferred:** CLI subcommands/flags beyond `audit`, `list`, `get` and `tui` (§8; the read-only terminal UI is scoped in §4.3), remediation write flows, MCP tool schemas/transport, and external alerting/scheduling.

---

## 1. Where We Are: Documentation & Validation Status

All provider API research is tracked in [research/llm_provider_audit_management_api_reference.md](research/llm_provider_audit_management_api_reference.md) (reviewed against provider docs on 2026-12-12, with initial live observations recorded on 2026-12-13 UTC).

| Provider | Validation Status | What Is Verified (`live` / `source`) | What Remains Unverified / Untested | Known Structural Gaps |
| :--- | :--- | :--- | :--- | :--- |
| **OpenRouter** | Partially live-validated (2026-12-13) | Workspace enumeration (`GET /api/v1/workspaces`); per-workspace key listing (`GET /api/v1/keys` with `include_disabled`, `include_expired`); source analytics (`POST /api/v1/analytics/query` for `country`, `app`, `origin`); management keys omitted from `/keys`; `OAuth: ...` keys appeared despite docs. | Management key prefix; item shapes of `/workspaces/{ref}/budgets` and `/guardrails` (empty when observed), `/activity` grouped by key, `/generation`; remediation writes (`PATCH`/`DELETE`). | No audit log API endpoint; `/api/v1/keys` omits management keys (must review in console); `last_used_at == null` only guarantees no use since end of 2025. |
| **Doubleword** | Live-validated for keys (2026-12-13) + `dw`/`dwctl` 8.94.2 source read | Personal (`StandardUser`) and org-owner Platform key inventory; org two-step lookup via `active_organization_id`; `last_used` update behavior (~2 min lag); silent deletion behavior; `dw login` OAuth 403; `GET /admin/api/v1/models`. | Org member listing (needed for orphan checks); non-owner member visibility; whether free calls (e.g., listing models) update `last_used`. | No read-only credential (Platform key acts with creator's permissions); no `expires_at` or `status` field; internal/`dw login` keys hidden; deleted keys vanish without markers; no audit log feed; cost/usage out of scope in current research. |
| **Anthropic** | Live-validated for Console Admin & Analytics APIs (2026-12-13) | `GET /v1/compliance/activities` (including `compliance_api_accessed` self-logging); `GET /v1/organizations/me`; `GET /v1/organizations/compliance_settings`; `GET /v1/organizations/api_keys` (confirmed no `last_used_at`); `GET /v1/organizations/users`, `/invites`, `/workspaces?include_default=true`, `/rate_limits`, and per-workspace `/rate_limits`; `GET /v1/organizations/analytics/usage` & `/analytics/cost` (`group_by[]=api_key_id` joins `/api_keys` IDs, `page` pagination, `data_refreshed_at`, decimal-string costs); `GET /v1/compliance/organizations` → 403 for Console Admin key. | Compliance Access Key (`sk-ant-api01-` for `read:compliance_org_data`, Claude Enterprise only); Spend Limits API (`read:spend_limits` not found in docs). | Console Admin keys (`sk-ant-admin01-`) have no selectable scopes, are not read-only on Admin API, and may carry Safety Cases review scopes; `/api_keys` has no `last_used_at` (must infer from `/analytics/usage`); Compliance API has no backfill. |
| **OpenAI** | Live-validated for Read-Only Admin API (2026-12-13) | `GET /v1/organization` (canonical `org-...` ID; `OpenAI-Organization` header is org slug/`name`), `/users`, `/invites`, `/admin_api_keys` (overlaps `sk-proj-...` project keys), `/projects` (with `include_archived=true`), `/projects/{id}/api_keys` (`status=active\|inactive\|all`, `owner_project_access=active\|inactive\|any`, `expires_at`, `deleted_at`, `spend_limit`), `/projects/{id}/service_accounts` (empty list), `/projects/{id}/rate_limits`, `/spend_limit` & `/projects/{id}/spend_limit` (`404` when unset), `/spend_alerts`, `/usage/completions` (`num_model_requests`, `group_by=api_key_id`), `/costs` (`group_by=api_key_id`, `amount.value` float USD), `/audit_logs` (`before=<last_id>` for older pages), `GET /v1/models` → `403`. | Configured `spend_limit` `200` payload (org, project, per-key); non-empty `service_accounts` item fields; `/audit_logs` when audit logging is disabled; write-method (`POST`/`PATCH`/`DELETE`) `403` enforcement; read-only Admin key UI preset & editability; UI expiry limits. | Audit logging must be enabled once (cannot be disabled without Support, no backfill, best-effort retention); only Organization Owners can create Admin keys; `/admin_api_keys` includes `sk-proj-...` keys alongside real Admin keys; omitting `status` on `/projects/{id}/api_keys` omits deleted inactive keys. |

---

## 2. Data We Want to Collect — and Why

Rather than dumping raw vendor JSON, `provaud` will normalize collected data into **six core domains**. Each domain answers specific security, governance, or cost-exposure audit questions while preserving provider-specific caveats so gaps are never silently hidden.

### 2.1 API Keys & Privileged Credentials (`api_key`, `admin_credential`)

* **Why we collect it (audit questions answered):**
  * **Stale / dormant keys:** Which active keys have never been used or have been idle beyond policy (e.g., > 30 days)?
  * **Non-expiring credentials:** Which keys have `expires_at == null` (or belong to a provider without expiration support)?
  * **Rotation age:** Which keys exceed rotation policy based on `created_at`?
  * **Orphaned keys:** Which keys are owned or created by users no longer in the organization's member list?
  * **Over-privileged / excess admin credentials:** How many OpenAI `sk-admin-...` keys, Anthropic Console Admin keys (especially keys holding `read:compliance_review_items` or `write:compliance_review_cases`), Anthropic Compliance Access Keys with `read:compliance_user_data` / `delete:compliance_user_data`, Doubleword `purpose == platform` keys, or org-scoped OpenRouter management keys exist?
  * **Secret-scanner correlation:** Safe prefix/suffix hints (`key_hint`) allow matching leaked secrets found in repos/logs without handling raw secret values.
* **Normalized fields:**
  `target`, `provider`, `org_id`, `key_id`, `name`, `key_hint`, `key_class` (`inference` | `admin` | `platform` | `management` | `compliance`), `container_id` (nullable for org-scoped keys), `owner_id` / `created_by`, `status` (`active` | `disabled` | `expired` | `inactive`), `created_at`, `last_used_at`, `last_used_source` (`direct` | `inferred` | `unavailable`), `expires_at`, `spend_limit_usd`, `limit_reset`, `scopes[]`, `model_access`, `tags[]`.
* **Provider nuances & blind spots:**
  * **Anthropic** `/v1/organizations/api_keys` does not return `last_used_at` (`live`); activity can be inferred from the latest `/analytics/usage` bucket per `api_key_id` (join `live`, Console orgs only) or marked `unavailable`. No matching row is not proof of no use: stale status stays unknown where the data does not cover the idle window (check that `data_refreshed_at` covers the window: it was non-null even for an empty future range, `live`; data starts January 1, 2026, `live`, with a 365-day lookback, `docs`).
  * **OpenRouter** `last_used_at == null` means no usage recorded since the end of 2025 (if `usage > 0`, it was used prior to that cutoff). `/api/v1/keys` also omits management keys (`live`), so management keys require console review.
  * **Doubleword** `last_used` lags up to ~2 minutes (`live`), hides internal/`dw login` keys (`source`), and omits `expires_at` and `status` (`live`).

### 2.2 Organizations, Containers & Principals (`organization`, `container`, `principal`, `invite`)

* **Why we collect it (audit questions answered):**
  * **Isolation boundaries:** What projects (OpenAI) or workspaces (Anthropic, OpenRouter) exist, and are keys properly scoped to non-default containers?
  * **Offboarding & orphan blast radius:** Which active keys belong to departed users or service accounts? (On Anthropic, removing a user stops personal keys from working, whereas service-account and workspace keys remain active.)
  * **Privilege & onboarding hygiene:** Who holds `owner`/`admin` roles, and are there stale pending invites (e.g., Anthropic invites expire after 21 days)?
* **Normalized fields:**
  * `organization`: `target`, `provider`, `org_id`, `name`.
  * `container`: `target`, `provider`, `org_id`, `container_id`, `name`, `is_default`, settings flags (e.g., OpenRouter `include_byok_in_budgets`).
  * `principal`: `target`, `provider`, `org_id`, `principal_id`, `principal_type` (`user` | `service_account`), `email`, `role`, `status`.
  * `invite`: `target`, `provider`, `org_id`, `invite_id`, `email`, `role`, `status`, `created_at`, `expires_at`.
* **Provider nuances & blind spots:**
  * **OpenRouter** requires enumerating workspaces and querying `/api/v1/keys` per `workspace_id`; an org-scoped key calling `/keys` without `workspace_id` sees only the default workspace.
  * **Doubleword** `/users/current` `roles` (`StandardUser`, `BatchAPIUser`) does not indicate org ownership; org member listing for orphan checks is `untested`.

### 2.3 Spend Controls, Budgets & Rate Limits (`spend_control`)

* **Why we collect it (audit questions answered):**
  * **Unbounded spend exposure:** If a key leaks today, is there a hard cap? Flag OpenRouter keys where `limit == null` (or `include_byok_in_limit == false` when BYOK is active), Doubleword inference keys with `spend_limit == null`, and OpenAI orgs/projects lacking `spend_limit` or `spend_alerts`.
  * **Budget & rate-limit coverage:** Are per-workspace budgets (OpenRouter), per-member spend limits (Claude Enterprise), and project/workspace rate limits configured?
* **Normalized fields:**
  `target`, `provider`, `org_id`, `scope_level` (`org` | `container` | `principal` | `api_key`), `scope_id`, `limit_usd`, `remaining_usd`, `reset_interval`, `enforcement_status`, `alerts_enabled`, `includes_byok`, `rate_limits[]`.
* **Provider nuances & blind spots:**
  * **Anthropic** has no per-key spend limit field in `/api_keys`; spend limits are an Enterprise per-member feature, and workspace limits are reviewed in Console.
  * **OpenAI** `GET /v1/organization/spend_limit` and `GET /v1/organization/projects/{project_id}/spend_limit` return `404` (`code: "not_found"`) when unconfigured (`live`); configured `200` payload shape is unverified.

### 2.4 Usage, Cost & Source Attribution Telemetry (`usage_cost_bucket`, `usage_source`)

* **Why we collect it (audit questions answered):**
  * **Activity inference:** Fill the missing `last_used_at` on Anthropic keys using `/analytics/usage` (`group_by=api_key_id`).
  * **Unfamiliar source / leak detection:** Identify unexpected `country`, `origin`, or `app` values per key on OpenRouter `/analytics/query` (`live`) or unexpected `inference_geo` on Anthropic (`docs`).
  * **Anomalous usage & spend spikes:** Track per-key/per-container daily token and USD cost trends to pinpoint when unexpected usage started.
* **Normalized fields:**
  * `usage_cost_bucket`: `bucket_start`, `bucket_width`, `target`, `provider`, `org_id`, `container_id`, `api_key_id`, `model`, `input_tokens`, `output_tokens`, `cached_tokens`, `request_count`, `cost_usd`.
  * `usage_source`: `bucket_start`, `target`, `provider`, `org_id`, `api_key_id` (or key name), `country`, `origin`, `app`, `inference_geo`, `request_count`.
* **Provider nuances & blind spots:**
  * **Anthropic** `/analytics/cost` returns `cost.amount` as a decimal string **in cents** (divide by 100 for USD) and `list_amount` pre-discount; data lags 4–24 hours; `1m`/`1h`/`1d` buckets have max 31-day span (24h for `1m`) and 365-day lookback; `api_key_id` grouping works on Console orgs only.
  * **OpenRouter** `/analytics/query` returns key **names** (not hashes) in `api_key_id`, so unique key names are an operational prerequisite; `country` and `origin` queries max out at 31 days per call; no IP address or device dimension exists; `app` and `origin` are likely client-supplied and spoofable (leads, not proof).
  * **OpenAI** `/usage/*` and `/costs` (`live`, 2026-12-18) bucket by `1d` (cost) or `1m`/`1h`/`1d` (usage), at most 31 daily buckets per page with `next_page` paging, and one year of history. `/costs` carries `amount.value` as a float in USD (not cents). Per-key rows join to key listings by `key_...` ID, but usage IDs can name keys no listing returns (3 of 9 over a year in one org; probably archived-project or deleted keys, unconfirmed), so those keys cannot be named. Key listings already give a direct `last_used_at`, so usage is not needed for staleness.
  * **Doubleword** cost/usage telemetry is out of scope for now (basic cumulative `spend` / `total_spend` fields exist on key objects when limits are set).

### 2.5 Control-Plane Audit Events & Auditability Posture (`audit_event`, `audit_posture`)

* **Why we collect it (audit questions answered):**
  * **Lifecycle attribution:** Who created, rotated, disabled, or deleted a key, invited a user, or changed a project/workspace setting, and from what IP/actor?
  * **Audit trail blind spots (first-class findings):** Explicitly surface when OpenAI audit logging is disabled (no backfill), Anthropic Compliance API is disabled (`compliance_settings`), or a provider lacks an audit log API entirely (OpenRouter, Doubleword).
  * **Self-audit of the audit credential:** Record what credential type, prefix, and scopes `provaud` itself ran with—flagging over-privileged audit tokens (e.g., Anthropic Console Admin keys carrying `read:compliance_review_items` or `write:compliance_review_cases`, or Doubleword non-read-only Platform keys).
* **Normalized fields:**
  * `audit_event`: `event_id`, `timestamp`, `target`, `provider`, `org_id`, `event_type`, `actor` (`id`, `type`, `email`, `ip_address`, `user_agent`), `resource` (`type`, `id`), `container_id`, `scopes[]`.
  * `audit_posture`: `target`, `provider`, `org_id`, `audit_log_enabled`, `coverage_gaps[]`, `audit_credential_type`, `audit_credential_read_only`, `audit_credential_scopes[]`.
* **Provider nuances & blind spots:**
  * **Anthropic** Compliance Activity Feed logs `compliance_api_accessed` for successful calls (`live`), whereas refused 403 calls were not observed shortly afterward (`live`) and some calls leave no activity (`docs`), so absence of events does not prove non-use.
  * **OpenAI** `/audit_logs` retention was observed at over two years in an org with logging enabled (`live`, 2026-12-18). The disabled response is still unverified, so an empty result cannot be told apart from disabled logging; report that as a coverage gap, not a failure. Actor sessions carry emails, IPs, user agents and TLS fingerprints, so normalization should keep only what the findings need.

### 2.6 Local Point-in-Time Snapshots & Diffs (Derived / Local)

* **Why we collect it (audit questions answered):**
  * **Silent deletion & drift detection:** On **Doubleword** (`live`), deleting a key removes it completely from subsequent listings with no deletion marker, timestamp, or actor. On **OpenRouter**, there is no audit log endpoint to show who created, changed, or deleted a key. Saving normalized point-in-time snapshots locally lets `provaud` diff runs to detect vanished keys, newly appeared keys, and limit/status changes (while noting that keys created and deleted between runs are still missed).
  * **History of what providers forget:** Providers drop data a later audit needs: OpenAI returns no `last_used_at` once a key is deleted (`live`), and a key that vanishes takes its dates with it. Snapshots are the only record of these values.
* **What a snapshot keeps:**
  * Each key's full normalized record (§2.1), as the report shows it: identity, `name`, `key_hint`, `key_class`, container ID and name, `created_by`, owner ID and type, `status`, `disabled`, `created_at`, `last_used_at`, `last_used_source`, `expires_at`, spend limit, and the findings of that run. `key_hint` is the provider's redacted value and holds no secret.
  * The run's `principals` (§2.2), so a creator or owner ID can still be named after the person leaves the organization.
  * Per-key usage and cost are not kept.
  * A key whose `last_used_at` the provider stops returning keeps its last known value, marked as carried forward from an earlier snapshot.
* **What a diff reports:** new, vanished, and changed keys, where a change is to identity, name, container, owner, status, expiry, or spend limit. `last_used_at` and findings are stored but are not changes: they move on almost every run.
* **Never stored:** raw response bodies or headers, and credentials. Everything a snapshot needs is in the normalized record.

---

## 3. Available APIs & Collection Matrix

### 3.1 Cross-Provider Capability Matrix

| Data Domain | OpenAI | Anthropic | OpenRouter | Doubleword |
| :--- | :--- | :--- | :--- | :--- |
| **1. Key & Admin Credential Inventory** | **Live** (project keys + admin keys; `/admin_api_keys` also lists `sk-proj-...` keys) | **Live** (`/api_keys`, no `last_used_at`) | **Live** (`/keys` per workspace; mgmt keys omitted) | **Live** (personal & org Platform keys; internal hidden) |
| **2. Orgs, Containers & Principals** | **Live** (`/organization`, `/users`, `/invites`, `/projects`; `/service_accounts` empty list observed) | **Live** (`/me`, `/users`, `/invites`, `/workspaces`) | **Live** (`/workspaces`, `/workspaces/{ref}/members`, `/workspaces/{ref}`, `/organization/members`, `/organization/settings` with an org-scoped key) | **Live** (`/users/current` `active_organization_id`; member list untested) |
| **3. Spend Controls & Rate Limits** | **Live / Docs** (`/spend_alerts`, `/rate_limits` live; `/spend_limit` `404` when unset, configured shape docs-only) | **Live** (`/rate_limits`) + **Docs** (Enterprise spend limits only) | **Docs** (`/workspaces/{ref}/budgets`, `/credits`, key `limit`) | **Live** (per-key `spend_limit` fields only) |
| **4. Usage, Cost & Source Telemetry** | **Live / Docs** (`/usage/completions` & `/costs` live; other `/usage/*` endpoints docs-only) | **Live** (`/analytics/usage`, `/analytics/cost`, beta header) | **Live** (`/analytics/query`) + **Docs** (`/activity`, `/generation`) | **Out of scope** (key `spend` / `total_spend` only) |
| **5. Control-Plane Audit & Posture** | **Live** (`/audit_logs` when enabled; `before=<last_id>` for older pages; requires one-time enablement) | **Live** (`/compliance/activities`, `/compliance_settings`) + **Docs** (`/compliance/organizations`) | **Not available** (no audit log endpoint) | **Not available** (only `api_key.created` webhook in source) |
| **6. Snapshot Diffs (Drift/Deletions)** | **Derived** (local snapshot diff) | **Derived** (local snapshot diff) | **Derived** (compensates for missing audit log) | **Derived** (essential: catches silent deletions) |

---

### 3.2 OpenAI (`https://api.openai.com/v1/organization`)

* **Credential & Blast Radius:**
  * Admin API Key (`sk-admin-...`), created only by Organization Owners. Cannot call non-admin endpoints (`GET /v1/models` returns `403`, `live`).
  * Set **Audit Logs Scope = Read**; verify whether a read-only preset / `organization.read` scope restricts writes (`unverified`; write calls not tested). Set an explicit expiration (`expires_in_seconds` up to 31,536,000 via API).
* **Collection Endpoints:**

| Domain | Method & Path | Key Params / Notes | Evidence |
| :--- | :--- | :--- | :--- |
| **2. Org** | `GET /v1/organization` | Canonical org `id` (`org-...`), `name` (slug), `title`, `personal`. Use `.id` (not the `OpenAI-Organization` header, which carries `name`). | Live |
| **5. Audit** | `GET /v1/organization/audit_logs` | `event_types[]`, `actor_ids[]`, `actor_emails[]`, `project_ids[]`, `resource_ids[]`, `effective_at` (`gte` live; `gt`/`lt`/`lte` docs), `after`, `before`, `limit` (1–100, default 20), `tenant_only`. Requires prior enablement; no backfill. **Returned newest-first; pass `before=<last_id>` (not `after`) to walk older pages** (observed; the reference describes `after` as the next-page cursor). Re-verified 2026-12-18: `has_more` turns `false` on the last page with `before`, and a request past it returns an empty `data`; `event_types[]` and `effective_at[gte]` filter as documented; a filter matching nothing returns `200` with an empty `data`, not an error. Envelope has `first_id`, `last_id`, `has_more`. Each event has `id`, `type`, `effective_at`, and a payload keyed by its own type name (shape differs per type). Actor events carry `actor.session` (`user.id`, `user.email`, `ip_address`, `user_agent`, `ja3`, `ja4`, `ip_address_details`); events from keys or service paths carry `project` and `source` instead. Types seen include `api_key.{created,updated,deleted}`, `invite.sent`, `login.succeeded` (the large majority, so filter by `event_types[]`), `role.*`, `service_account.deleted`. History reached back over two years in this org. | Live |
| **2. Principals** | `GET /v1/organization/users` | Organization members (`user-...`, `role`, `added_at`); `after=<last_id>` pagination. | Live |
| **2. Invites** | `GET /v1/organization/invites` | Invitations including accepted/expired (`status`, `created_at`, `expires_at`, `accepted_at`, `projects[]`). | Live |
| **1. Admin Keys** | `GET /v1/organization/admin_api_keys` | Returns `last_used_at`, `expires_at`, `owner` (flat, no `email`), `redacted_value` (`sk-admin***...***XXXX` for real Admin keys). **Also includes `sk-proj-...` project keys (`404` on `/admin_api_keys/{id}`); deduplicate/filter against project keys.** | Live |
| **2. Containers** | `GET /v1/organization/projects` | Enumerates `proj_...` IDs needed for project-scoped calls; accepts `include_archived=true`, `after=<last_id>`. Fields: `id`, `name`, `status` (`active` \| `archived`), `created_at`, `archived_at`, `residency` (live, 2026-12-14). **No default flag**: nothing marks the default project, so `is_default` stays `false`; don't infer it from the name. Keys of archived projects can't be listed (`400`, live). | Live |
| **3. Rate Limits** | `GET /v1/organization/projects/{project_id}/rate_limits` | Per-project model rate limits (`rl-...`); `after=<last_id>` pagination. | Live |
| **1. Project Keys** | `GET /v1/organization/projects/{project_id}/api_keys` | `redacted_value` (`sk-proj-...`), `status` (`active` \| `inactive`), `created_at`, `last_used_at`, `expires_at`, `deleted_at`, `spend_limit` (nullable), `owner_project_access`, `owner.user`. Params: `after`, `limit`, `status` (`active`\|`inactive`\|`all`), `owner_project_access` (`active`\|`inactive`\|`any`). Omitting `status` omits deleted `inactive` keys. For the broadest retained inventory pass both `status=all&owner_project_access=any`: owner access is a separate filter, and omitting it applies membership-based visibility rules, so `status=all` alone can miss keys whose owners lost project access. Keys whose owner or redacted value is no longer retained are omitted even then (docs, not observed). | Live |
| **Key audit** | `provaud audit openai` | Project keys are listed per active project; archived projects are skipped and reported as a gap, since their keys cannot be listed. Entries in the Admin key list whose ID a project listed are dropped; any other non-`sk-admin` entry is kept as a key with unknown project and reported as a gap. `deleted_at` gives status `deleted`. `excess-admin` flags Admin keys when more than two are active. | Implemented |
| **2. Service Accts** | `GET /v1/organization/projects/{project_id}/service_accounts` | Project service accounts (`sa_...`). Empty list envelope verified `200`; item fields docs-only. | Live (empty) / Docs |
| **3. Spend Controls** | `GET /v1/organization/spend_limit`<br>`GET /v1/organization/projects/{project_id}/spend_limit`<br>`GET /v1/organization/spend_alerts` | Both `spend_limit` endpoints exist and return `404` (`not_found`) when unconfigured (`live`); configured `200` payload unverified. `spend_alerts` returns `threshold_amount`, `currency: "USD"`, `interval: "month"`, `notification_channel`. | Live / Docs |
| **4. Usage** | `GET /v1/organization/usage/{completions,embeddings,images,moderations,audio_speeches,audio_transcriptions,vector_stores,code_interpreter_sessions,file_search_calls,web_search_calls}` | `/usage/completions` live: `start_time`, `end_time`, `bucket_width` (`1m`/`1h`/`1d`), `group_by` (`api_key_id`, `model`, etc.), `page=<next_page>` pagination. Request count field is **`num_model_requests`**. Re-verified 2026-12-18: `limit` max is 31 for `1d`, 168 for `1h`, 1440 for `1m` (a larger value is a `400` that states the maxima); `has_more` plus `next_page` paging works (365 days of `1d` took 12 pages); data reaches back one year, and an older `start_time` is a `400` naming the earliest supported date. `group_by=api_key_id` sets `api_key_id` on every row (`key_...`, the same format the key listings return). Rows carry `model` and many token counts (input, output, cached, uncached, cache-write, audio, image) plus `num_model_requests`. The other listed sub-endpoints (`embeddings`, `images`, `moderations`, `audio_speeches`, `audio_transcriptions`, `vector_stores`, `code_interpreter_sessions`) return `200` with the same envelope, but no data was available to confirm their row fields; `file_search_calls` and `web_search_calls` were not probed. | Live (`/completions`) / Docs |
| **4. Cost** | `GET /v1/organization/costs` | Daily USD spend (`amount.value` float, `amount.currency: "usd"`), `page=<next_page>` pagination; `group_by` supports `project_id`, `line_item`, `user_id`, **`api_key_id`**, `api_source`, `completion_window`. Re-verified 2026-12-18: only `bucket_width=1d` is accepted (`1h` is a `400`); same 31-bucket `limit` and one-year history as usage. Rows carry `amount`, `api_key_id`, `project_id`, `line_item`, `quantity`, `quantity_unit`, `token_type`, `organization_id`, `organization_name`, `project_name`, `user_email`; the grouped-by fields are set and the rest are null. Names and emails appear in the response, so test fixtures need placeholders. | Live |

---

### 3.3 Anthropic (`https://api.anthropic.com/v1`)

* **Credentials & Blast Radius:**
  * **Console Admin API key (`sk-ant-admin01-`):** Reaches Admin API, Usage & Cost APIs, and `GET /v1/compliance/activities` (only if Compliance API was enabled when key was created). **Not read-only on Admin API** and may carry Safety Cases review scopes (`read:compliance_review_items`, `write:compliance_review_cases`). Preflight-check prefix (do not trust env var names).
  * **Compliance Access Key (`sk-ant-api01-`, Claude Enterprise only):** Scoped; select only `read:compliance_activities` and `read:compliance_org_data` (avoid `read:compliance_user_data` and `delete:compliance_user_data`). Scopes are immutable and keys do not auto-expire.
  * **Analytics API Key (`read:analytics`, Claude Enterprise only):** Used for Usage & Cost on Enterprise orgs.
  * **Required headers:** `x-api-key` + `anthropic-version` on every call; add `anthropic-beta: analytics-usage-cost-2026-08-24` for beta analytics.
* **Collection Endpoints:**

| Domain | Method & Path | Key Params / Notes | Evidence |
| :--- | :--- | :--- | :--- |
| **2. Org** | `GET /v1/organizations/me` | Org metadata. | Live |
| **5. Posture** | `GET /v1/organizations/compliance_settings` | Returns `state.type` (e.g., `enabled`). | Live |
| **2. Principals** | `GET /v1/organizations/users`<br>`GET /v1/organizations/invites` | Roles (`user`, `claude_code_user`, `developer`, `billing`, `admin`); invites return `invited_at`/`expires_at`/`accepted_at`/`status` (expire after 21 days). Paginate with `after_id=<last_id>`. | Live |
| **2. Containers** | `GET /v1/organizations/workspaces` | Pass `include_default=true` to include the default workspace (no `is_default` boolean; diff with/without flag to identify). Paginate with `after_id=<last_id>`. | Live |
| **3. Rate Limits** | `GET /v1/organizations/rate_limits`<br>`GET /v1/organizations/workspaces/{workspace_id}/rate_limits` | Org and per-workspace rate limits. The workspace endpoint lists only overrides unless `include_inherited=true` (`live`); each value has a `source`. Cursor: `next_page` (nullable), sent back as `page=`. | Live |
| **1. API Keys** | `GET /v1/organizations/api_keys` | Filters: `status`, `workspace_id`, `limit`. **Omit `workspace_id` to see org-scoped keys.** Returns `expires_at`, `principal`, `scope`, `partial_key_hint`, `created_at`, `created_by`; **no `last_used_at`**. | Live |
| **4. Usage & Cost** | `GET /v1/organizations/analytics/usage`<br>`GET /v1/organizations/analytics/cost` | Beta header required; flat `data[]` rows (`starting_at`, `ending_at`, `group`, `usage`/`cost`), `data_refreshed_at` (nullable, `docs`), `has_more`, `next_page` (via `page=`); earliest `starting_at` January 1, 2026 (`live`), within 365 days (`docs`); `group_by[]=api_key_id` joins `/api_keys` IDs (Console only); `1m`/`1h`/`1d`; max 31d (24h for `1m`); 4–24h lag; `cost.amount` decimal string in cents (`/ 100`, `currency: USD`). Legacy fallback: `/usage_report/messages`, `/cost_report` (Console only). | Live |
| **5. Audit** | `GET /v1/compliance/activities` | Cursor-paginated; `activity_types[]` (e.g., `admin_api_key_created`, `compliance_api_accessed`). | Live |
| **2. / 5. Compliance Org** | `GET /v1/compliance/organizations` | Needs `read:compliance_org_data` or `read:org_audit`; returns 403 for Console Admin keys. | Live (403) / Docs |

---

### 3.4 OpenRouter (`https://openrouter.ai/api/v1`)

* **Credential & Blast Radius:**
  * Management API Key (prefix `unverified`), scoped to organization, workspace, or personal.
  * Supports **Access level → Custom → Read Only** per resource: `API keys`, `Workspaces`, `Budgets`, `Organization members`, `Organization settings`, `Activity`, `Analytics`, `Billing`, `Generations`. Grants and scope are fixed at creation.
* **Collection Endpoints:**

| Domain | Method & Path | Key Params / Notes | Evidence |
| :--- | :--- | :--- | :--- |
| **2. Containers** | `GET /api/v1/workspaces` | `offset`, `limit` (1–100). Must run first to enumerate all workspaces. | Live |
| **1. API Keys** | `GET /api/v1/keys`<br>`GET /api/v1/keys/{hash}`<br>`GET /api/v1/key` | Paginate by `offset` (up to 100/page; no `limit` param). Pass `workspace_id` per workspace + `include_disabled=true` + `include_expired=true`. Management keys are omitted. | Live |
| **3. Budgets** | `GET /api/v1/workspaces/{workspace_ref}/budgets` | Returns `{data, include_byok_in_budgets}`; `200` with empty `data` observed with a workspace-scoped key, item shape unverified. `provaud` keeps only the count and flags `no-budget` when it is zero. | Live (empty) |
| **2. Workspace** | `GET /api/v1/workspaces/{workspace_ref}` | `{ref}` may be `default`. Returns the workspace settings (`include_byok_in_budgets`, `default_guardrail_id`, `is_observability_io_logging_enabled`, `is_observability_broadcast_enabled`, `is_data_discount_logging_enabled`, `io_logging_sampling_rate`, `disabled_server_tools`, default model and provider-sort settings, `created_at`, `updated_at`). Works with a workspace-scoped key. | Live |
| **2. Members** | `GET /api/v1/workspaces/{workspace_ref}/members` | `{data, total_count}`; items have `id`, `user_id`, `role`, `workspace_id`, `created_at`. No name or email. Works with a workspace-scoped key; key counts per member come from joining a key's `creator_user_id` to `user_id`. | Live |
| **2. Guardrails** | `GET /api/v1/guardrails` | `{data, total_count}`; empty when observed, item shape unverified. Not collected yet. | Live (empty) |
| **2. Org Governance** | `GET /api/v1/organization/settings`<br>`GET /api/v1/organization/members` | Require an org-scoped key: `403` ("Management key is scoped to a workspace") for a workspace-scoped key. `/members` returns `{data, total_count}` with `id` (the user ID), `email`, `first_name`, `last_name`, `role` (`org:admin`, `org:member`), `external_id`; `offset`/`limit` (default 50, max 100). `provaud` uses it to name principals and judge key creators. `/settings` answers `200` with an org-scoped key. | Live |
| **3. Credits** | `GET /api/v1/credits` | Requires `Billing` Read Only. | Docs |
| **4. Activity** | `GET /api/v1/activity` | `200` with a workspace-scoped key: rows per day, model and provider (`requests`, token counts, `usage`, BYOK fields). No key field in the default grouping; docs name `api_key_hash`, `user_id`, `workspace_id` and `group_by=workspace`, unverified. Not collected yet. | Live / Docs |
| **4. Source Analytics** | `GET /api/v1/analytics/meta`<br>`POST /api/v1/analytics/query` | Read-only POST query (`country`, `origin`, `app` with `api_key_id`, `granularity: day`). `country`/`origin` capped at 31 days/call; `api_key_id` returns key **name**. | Live |
| **4. Request Lookup** | `GET /api/v1/generation?id={generation_id}` | Requires `Generations` Read Only. | Docs |

---

### 3.5 Doubleword (`https://app.doubleword.ai/admin/api/v1`)

* **Credential & Blast Radius:**
  * **Platform key** (no read-only option documented; acts within creator's permissions; no expiry found—delete temporary audit keys when done).
  * Store in `DOUBLEWORD_PLATFORM_KEY` (not `DW_API_KEY`, which the `dw` CLI reads). `dw login` OAuth tokens get `403` on `/admin/api/v1/*`.
* **Collection Endpoints:**

| Domain | Method & Path | Key Params / Notes | Evidence |
| :--- | :--- | :--- | :--- |
| **2. Context** | `GET /admin/api/v1/users/current` | Read `active_organization_id` to detect org context. | Live |
| **1. Key Inventory** | `GET /admin/api/v1/users/current/api-keys?skip=0&limit=100`<br>`GET /admin/api/v1/users/{active_organization_id}/api-keys?skip=0&limit=100` | Org accounts return `[]` on `/users/current/api-keys` and require the org ID path. Returns `created_at`, `last_used` (~2 min lag), `purpose`, `created_by`, `user_id`, `model_access`, `spend_limit*`, `spend`, `total_spend`. | Live |
| **2. Models** | `GET /admin/api/v1/models` | Accessible with Platform key; useful for validating `model_access` references. | Live |

---

## 4. Go Architecture Guardrails (MCP-Ready Without Scoping MCP Yet)

The Go implementation should borrow the clean, dependency-light structure of [`mdfranz/bskyban`](https://github.com/mdfranz/bskyban) so that adding a future MCP front end (`internal/mcp`) requires zero rewrites of collection, normalization, or audit logic. Local logging follows `mdfranz/gdocs-go-mcp` (§6.2).

### 4.1 Strict Downward Package Layering

Mirror `bskyban`'s unidirectional dependency tree (`cmd -> front ends -> app -> store -> providers -> model/telemetry`):

```text
cmd/provaud
  ├── internal/cli          # CLI subcommands & text/JSON formatters (Phase 2)
  ├── internal/tui          # Read-only terminal UI, `provaud tui` (§4.3)
  └── (future: internal/mcp — no front end imports another)
        │
        ▼
  internal/app              # Orchestration: collect, normalize, check rules, diff snapshots
        │
        ├──▶ internal/config  # Target definitions (§5)
        ├──▶ internal/secrets # Secret reference resolvers (env first)
        ├──▶ internal/store # Snapshots + run/request records (JSONL first, SQLite later; §6)
        └──▶ internal/provider
               ├── internal/provider/openai
               ├── internal/provider/anthropic
               ├── internal/provider/openrouter
               └── internal/provider/doubleword
                     │
                     ▼
               internal/model, internal/logging, internal/telemetry, internal/sanitize
```

### 4.2 Design Constraints That Keep Future MCP Unblocked

1. **Pure data-returning application core (`internal/app`):**
   Every operation accepts `context.Context` and typed request/filter structs and returns structured, JSON-serializable Go structs (`internal/model`) plus typed errors. `internal/app` never reads `os.Args`, never parses flags, and never prints directly to `os.Stdout`/`os.Stderr`. Future MCP tool handlers become thin wrappers around `app` methods.
2. **Narrow per-domain capability interfaces (`internal/provider`):**
   Avoid a monolithic provider interface that forces fake implementations for unsupported features. Define small, composable read-only interfaces:
   * `KeyLister`
   * `ContainerLister`
   * `PrincipalLister`
   * `SpendControlLister`
   * `UsageQuerier`
   * `AuditEventLister`
   * `PostureInspector` (reports credential type/scopes and provider-level blind spots)
   Missing interfaces on a provider automatically populate `audit_posture.coverage_gaps[]` rather than silently returning empty lists.
3. **Dependency-light hand-written `net/http` clients (`internal/provider/*`):**
   Following `bskyban`'s `internal/bsky`, avoid heavy inference SDKs that lag behind or omit admin/compliance endpoints. Centralize HTTP retries/rate-limit backoff, pagination helpers, explicit timeouts, and error sanitization in shared provider helpers.
4. **Read-only by construction:**
   Collection packages only issue read operations (`GET`, plus OpenRouter's read-only `POST /api/v1/analytics/query`). If remediation writes are ever added later, they live behind an explicit opt-in boundary (never inside collection interfaces). Some audit credentials can write (Anthropic Console Admin keys have no read-only option), so the shared client also refuses every non-`GET` request at run time; adding the OpenRouter analytics `POST` means allowing that one path explicitly.
5. **Referenced credentials with preflight validation (see §5):**
   Resolve keys through secret references (environment variables first); never write credentials to snapshots or logs. Validate key prefixes/types before auditing (e.g., distinguish Anthropic `sk-ant-admin01-` vs. `sk-ant-api01-`; keep `DOUBLEWORD_PLATFORM_KEY` separate from `DW_API_KEY`).
6. **Atomic local snapshots & append-only run log (`internal/store`):**
   Mirror `bskyban`'s atomic temp-file + rename for point-in-time snapshots (enabling Doubleword silent-deletion diffs and OpenRouter change tracking) and append-only JSONL for run records until the SQLite database replaces it (§6.1).
7. **Hermetic tests & deferred OpenTelemetry:**
   Build `httptest`-based fake provider servers (mirroring `bskyban`'s `internal/testpds`) so `go test -race ./...` makes zero external network calls. OTLP export is deferred for now, keeping `internal/telemetry` as a future hook.
8. **Untrusted remote metadata sanitization:**
   Provider-returned key names, descriptions, origins, and error strings may contain control sequences or untrusted text; sanitize at decode/display boundaries (mirroring `bskyban`'s `internal/termtext`).

### 4.3 Terminal UI (`provaud tui`)

A read-only Charmbracelet viewer for the keys of every configured target. It reuses `config.LoadOrImplicit`/`config.Select` and runs `app.AuditTarget`, so findings come with the inventory and the TUI makes no API calls of its own. Tracked as three issues: the skeleton, the detail and coverage views, and search/filter/sort.

1. **Layering:** `internal/tui` imports `app`, `config`, `model`, `sanitize` and `logging`, and never `cli` or `mcp`. `cmd/provaud` calls `tui.Run`. The setup `cli` does today (logger, run ID, `app.Options`) moves to a shared helper that both front ends use, so behaviour of `audit`, `list` and `get` does not change.
2. **Viewer only:** no snapshots and no request database. `provaud tui` rejects `--state`, `--state-dir` and `--json` as usage errors. The request log is still written, to its file only; nothing is written to stdout or stderr while the alternate screen is up.
3. **Fails before the alternate screen** when no targets are configured or stdin/stdout is not a terminal. The check uses `charmbracelet/x/term`, which Bubble Tea already requires: a character-device test alone would accept `/dev/null`.
4. **One failing target never blocks the others.** Each target loads independently and shows its own error.
5. **Refresh is a full audit** (Anthropic alone makes dozens of calls), so refresh has an in-flight guard and a cooldown, and quitting cancels in-flight audits through the context.
6. **Every provider string is sanitized** (`internal/sanitize`) in one rendering helper, error text included.
7. **Dependencies:** Bubble Tea v2 on the `charm.land/*` paths (`bubbletea/v2` v2.4.1, `bubbles/v2` v2.2.2, `lipgloss/v2` v2.1.1). Never mix them with the v1 `github.com/charmbracelet/*` modules. `govulncheck` stays green.

---

## 5. API Key Management (provaud's Own Credentials)

This section covers the credentials `provaud` *uses*. Auditing the keys that exist at a provider is §2.1.

### 5.1 Requirements

| Requirement | When |
| :--- | :--- |
| Read credentials from environment variables. | Initial |
| Audit more than one org for the same provider (e.g., two Anthropic or two OpenAI orgs) in one run. Uncommon: one org per provider stays zero-config. | Initial |
| Resolve credentials from a cloud secrets manager (Google Secret Manager, AWS Secrets Manager). | Planned; design for it now |
| Audit AWS, GCP, or Azure as providers. | Long-term; do not preclude |

`provaud` only reads secrets. It never creates, rotates, writes, or caches them.

### 5.2 Model: Targets and Secret References

* A **target** is one thing to audit: a unique `name`, a `provider`, and its authentication. All collection, snapshots, and findings are per target, not per provider.
* A target maps **credential roles** to secret references, because one org may need several keys (e.g., Anthropic `admin`, `compliance`, `analytics`).
* A **secret reference** is a URI that says where a value lives, never the value itself:

| Scheme | Example | Phase |
| :--- | :--- | :--- |
| `env://` | `env://ANTHROPIC_ADMIN_KEY_ACME` | Initial |
| `gcp-sm://` | `gcp-sm://projects/p/secrets/s/versions/latest` | Planned |
| `aws-sm://` | `aws-sm://arn:aws:secretsmanager:...` | Planned |

Resolvers sit behind one small interface in `internal/secrets`, selected by scheme. Until a scheme is implemented, using it is a clear "not supported" error. Cloud resolvers authenticate with the platform's ambient identity (Application Default Credentials, AWS SDK credential chain) and need only read access to the named secrets.

### 5.3 Default: No Config File

With no config file, `provaud` creates one implicit target, named after the provider, for each of these variables that is set:

| Provider | Role | Environment Variable |
| :--- | :--- | :--- |
| Anthropic | `admin` | `ANTHROPIC_ADMIN_KEY` |
| OpenAI | `admin` | `OPENAI_ADMIN_KEY` |
| OpenRouter | `management` | `OPENROUTER_MANAGEMENT_KEY` |
| Doubleword | `platform` | `DOUBLEWORD_PLATFORM_KEY` |

Variables for optional Anthropic roles (`compliance`, `analytics`) are named when those roles are implemented. Inference key variables (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DW_API_KEY`) are never read.

### 5.4 Multiple Orgs: Config File

A config file declares targets explicitly and replaces the implicit ones. It holds references only, so it contains no secrets; literal values are rejected. The format (JSON shown) is an open decision.

```json
{
  "targets": [
    {
      "name": "anthropic-prod",
      "provider": "anthropic",
      "expect_org_id": "<org id>",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_PROD" }
    },
    {
      "name": "anthropic-research",
      "provider": "anthropic",
      "credentials": { "admin": "env://ANTHROPIC_ADMIN_KEY_RESEARCH" }
    }
  ]
}
```

### 5.5 Rules

1. **No fallback:** if a declared reference fails to resolve, that target fails. Never substitute a default variable, which could silently audit the wrong org.
2. **Verify identity:** record the org ID each credential actually reaches and fail the target if it differs from `expect_org_id` or from the previous snapshot. Sources: Anthropic `/v1/organizations/me` (`live`), OpenAI `GET /v1/organization` `.id` (`live`; note the `OpenAI-Organization` header is the org slug/`name`, not `org-...`), Doubleword `active_organization_id` (`live`, org accounts); OpenRouter needs verification.
3. **Isolate targets:** each has its own client, credentials, rate-limit backoff, and snapshot history. No package-level credential state. Comparing snapshots across targets would report false deletions.
4. **Fail independently:** one target's failure is reported as a coverage gap and does not stop the others.
5. **Contain secret values:** carry them in a type that redacts itself in logs, errors, and JSON. Resolve at run time and keep in memory only.
6. **Label all output:** every normalized record carries `target` and `org_id` alongside `provider`.

### 5.6 Keeping Cloud Provider Auditing Possible

A cloud secrets manager (where `provaud` gets a key) and a cloud audit provider (what `provaud` inspects) are separate things, in separate packages. To avoid blocking the latter:

* **Authentication is not always a secret string.** Each provider validates its own target's auth settings. LLM providers require `credentials`; a cloud provider could instead use ambient identity or role assumption.
* **Targets accept provider-specific settings** (e.g., regions, role ARN), decoded by the provider package.
* **"Org" is a generic account boundary.** It can later hold an AWS organization or account, a GCP organization or project, or an Azure tenant or subscription. Containers may need a nullable `parent_id` for deeper hierarchies.
* **No closed enums** for `provider`, `key_class`, or credential roles in the core model.
* **SDKs stay contained:** cloud SDKs are imported only by their own resolver or provider packages. The hand-written `net/http` guardrail (§4.2) applies to the LLM providers, not to cloud request signing and auth.

No cloud provider interfaces or stubs are built now.

---

## 6. State Database & Local Logging

The two serve different purposes: the database is the durable record of what `provaud` did; the log is for developing and debugging it.

### 6.1 State Database (Eventual, SQLite)

* **Purpose:** when `--state` is passed, record every request `provaud` makes to a provider API, grouped by run. Without `--state`, no database is opened or created. This is `provaud`'s own activity, separate from the `audit_event` records collected from providers (§2.5).
* **Driver:** `github.com/mattn/go-sqlite3` via `database/sql`, imported only inside `internal/store` behind a store interface.
* **Location:** `$XDG_STATE_HOME/provaud/` (default `~/.local/state/provaud/`), overridable with `--state-dir` (requires `--state`) or else `PROVAUD_DB` (ignored unless `--state` is set); file mode `0600`.
* **Initial tables:**

| Table | Columns |
| :--- | :--- |
| `runs` | `run_id`, `started_at`, `finished_at`, `version`, `outcome` |
| `requests` | `run_id`, `target`, `provider`, `org_id`, `started_at`, `method`, `host`, `path`, `params`, `attempt`, `status_code`, `duration_ms`, `response_bytes`, `error_code` |

* **Never stored:** request or response headers, credentials, or response bodies. Normalized key data lives in snapshots (§2.6), not in raw form here.
* **`requests.params` PII boundary:** `requests.params` stores raw query parameters locally (which may include PII such as `actor_emails[]`) and is protected by the `0600` local-only database boundary.
* **One capture point:** requests are recorded by a shared `http.RoundTripper` that provider clients use, so no provider can skip it and each retry is its own row.
* **Behind an interface:** `internal/store` is the only package that imports SQL. Schema changes are versioned migrations from the first release.
* **Until it exists:** runs are recorded in the append-only JSONL log, which the database then replaces.

### 6.2 Local Logging (Initial)

Follow the pattern in `gdocs-go-mcp` (`internal/gdocs/logging`):

* `log/slog` JSON records appended to a local file under a `0700` directory, created with mode `0600`. The log is not state and is written whether or not `--state` is passed.
* `PROVAUD_LOG_PATH` (default `$XDG_STATE_HOME/provaud/provaud.log`, or `~/.local/state/provaud/provaud.log`, matching §6.1) and `PROVAUD_LOG_LEVEL` (`debug`, `info` default, `warn`, `error`).
* Nothing is logged to stdout, which stays free for command output and a future MCP stdio transport.
* Static messages with variable detail in attributes. Every record carries `run_id`, plus `target` where one applies, so log lines match database rows.
* `debug` may include request parameters and response previews to aid development. These can contain emails and key hints, so they stay local. Headers and credentials are never logged at any level.
* **OTLP export is deferred for now:** `slog` writes to the local file only (keep `debug` records and response previews excluded if OTLP export is added later).
* Add `*.log` and database files to `.gitignore` when code lands.

---

## 7. Pre-Implementation Verification Backlog & Open Decisions

### 7.1 Live API Verification Backlog (Before Writing Provider Clients)

1. **Anthropic (Console Admin & Analytics live-verified on 2026-12-13; Enterprise Compliance key remaining):**
   * *(Done)* Verified `GET /v1/organizations/analytics/usage` and `/analytics/cost` with `anthropic-beta: analytics-usage-cost-2026-08-24` and `group_by[]=api_key_id` (flat `data[]` rows, `page=` cursor pagination, `data_refreshed_at`, decimal-string cents, `group.api_key_id` matches `/api_keys` IDs).
   * *(Done)* Verified `GET /v1/organizations/users`, `/invites`, `/workspaces?include_default=true`, and `/rate_limits` (org + per-workspace).
   * If a Claude Enterprise Compliance Access Key (`sk-ant-api01-`) is available, verify `GET /v1/compliance/organizations`.
2. **OpenAI (Read-Only Admin API live-verified on 2026-12-13; configured spend-limit shape & UI/write checks remaining):**
   * *(Done)* Verified `GET /v1/organization/users`, `/invites`, `/admin_api_keys` (note: includes `sk-proj-...` keys alongside real Admin keys), `/projects`, `/projects/{project_id}/service_accounts` (empty list), `/projects/{project_id}/api_keys` (`status=active|inactive|all`, `owner_project_access=active|inactive|any`, `expires_at`, `deleted_at`, `spend_limit`), `/projects/{project_id}/rate_limits`, `/spend_alerts`, `/usage/completions` (`num_model_requests`, `group_by=api_key_id`), `/costs` (`group_by=api_key_id`, numeric USD float), and `/audit_logs` (`before=<last_id>` for older pages).
   * *(Done)* Verified `GET /v1/organization` `.id` as the canonical `org-...` ID for §5.5 Rule 2 (the `OpenAI-Organization` header carries the org slug/`name`, not `org-...`) and `GET /v1/models` → `403`.
   * *(Done)* Verified `GET /v1/organization/spend_limit` and `GET /v1/organization/projects/{project_id}/spend_limit` return `404` (`not_found`) when unconfigured; verify configured `200` payloads (and non-empty `/service_accounts` items / disabled `/audit_logs` behavior) when an account with those configured is available.
   * *(Done, 2026-12-18)* Verified `/usage/completions` and `/costs` limits, paging, history window and `api_key_id` grouping, and `/audit_logs` filters, envelope, event shapes and `has_more` at the end of `before` paging. Still open: row fields of the other `/usage/*` endpoints (none returned data), what the usage `api_key_id` values with no listed key are, and disabled `/audit_logs`.
   * Confirm read-only Admin key write rejection (`403`), dashboard UI preset names, expiry limits, and post-creation editability.
3. **OpenRouter:**
   * Verify `GET /api/v1/organization/members` with a Read Only grant on an org-scoped key; and the item shapes of `/workspaces/{ref}/budgets` and `/guardrails`, and whether `/activity` can group by key.
   * Verify how to resolve the org/workspace identity reached by a Management key (e.g., `GET /api/v1/key`, `/api/v1/organization/settings`, or `/api/v1/workspaces`, needed for §5.5 Rule 2).
   * Record the exact management key prefix for preflight validation.
4. **Doubleword:**
   * Check whether an organization member listing endpoint exists in `dwctl` / hosted API for orphan key detection.
   * Confirm non-owner Platform key visibility and whether `GET /admin/api/v1/models` updates `last_used`.

### 7.2 Open Design Decisions for Next Planning Pass

* **MVP v1 cutline:** Decided, see §8.
* **Config file:** Format (JSON needs only the standard library; YAML/TOML need a dependency) and default location.
* **Snapshot & state storage:** Per-target directory layout (XDG state dir vs. explicit `--state-dir`), whether snapshots move into SQLite, and retention for snapshots, request records, and logs.
* **Policy thresholds & configuration:** Where stale-day thresholds, rotation max-age, expected OpenRouter origins/countries, and allowlisted admin keys live (CLI flags vs. YAML/TOML/JSON policy file).
* **Output formats:** JSON schema for machine consumption / future MCP parity vs. human-readable terminal summary.

---

## 8. MVP v1: OpenRouter Key Audit

One command, `provaud audit openrouter`, lists every API key in every workspace, flags risky ones, and reports changes since the previous run. It runs with `OPENROUTER_MANAGEMENT_KEY` set and **no config file**. It only reads.

**In scope**

* Collection: `GET /api/v1/workspaces`, then `GET /api/v1/keys` per workspace with `include_disabled` and `include_expired`.
* Key scope: a workspace-scoped management key gets `403` on `/api/v1/workspaces` and `/api/v1/credits` but can call `/api/v1/keys` (`live`). In that case collect the key's own workspace and report partial coverage in the output and the snapshot. Never compare a partial-scope snapshot with an organization-wide one. Full coverage needs an organization-scoped key.
* Checks: no expiry; expiring soon; no spend limit; BYOK usage not counted against the limit; stale; older than the rotation age; expired or disabled (cleanup); duplicate key names.
* Thresholds are command-line flags: `--stale-days` (default 30), `--max-age-days` (default 90) and `--expiry-days` (default 14).
* Snapshots: opt-in with `--state`. When `--state` is passed, save each successful `audit` run and report new, vanished, and changed keys; a partial collection is never saved or diffed, and `--state-dir` overrides the default under `$XDG_STATE_HOME/provaud/`. Without `--state`, no snapshot or database is saved or read (`--state-dir` without `--state` is a usage error).
* Output: terminal table, or `--json`. Both state the blind spots (management keys are not listed; there is no audit log).
* Standard library only, redacted secrets, local JSONL log (§6.2), tests against a fake server.

**Added since:** `provaud list <target|provider> <object>` and `provaud get <target|provider> <object> <id|name>` show keys, workspaces (projects) and users. They run the same collection as `audit`, record requests in `provaud.db` when `--state` is passed, and never save or compare snapshots. State collection (`provaud.db` and snapshots) is opt-in via `--state`.

**Deferred:** source analytics (`country`, `app`, `origin`), budgets, members, organization settings, credits, config file, multiple targets, SQLite, MCP, TUI, remediation writes, and the other providers.
