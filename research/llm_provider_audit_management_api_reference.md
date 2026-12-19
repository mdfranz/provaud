# LLM Provider Audit & Management API Reference

A technical reference for querying control-plane, key inventory, usage, and audit endpoints across **OpenAI**, **Anthropic**, and **OpenRouter** using least-privilege, read-only administrative credentials. **Doubleword** is covered separately in section 5, limited to key security (it has no read-only credential).

> **Validation status (reviewed 2026-12-12 against provider docs).** Anthropic claims were checked directly against platform.claude.com docs. OpenAI and OpenRouter claims were checked via fetched doc pages, some of them truncated or summarized. Items marked **(unverified)** could not be confirmed and should be tested against a live account before being relied on. Items marked **(live)** were observed on 2026-12-13 UTC: for Anthropic with a Console Admin API key only (see section 7), and for OpenAI with a Read-Only Admin API key (see section 8).

---

## 1. Read-Only Credentials & Required Permissions

Each provider separates **management/compliance credentials** from standard inference keys. OpenAI documents that Admin keys cannot be used for non-administration endpoints; confirm the same for the other two before relying on it as a blast-radius control.

### OpenAI
* **Credential Type:** Admin API Key (`sk-admin-...`)
* **Creation Path:** `https://platform.openai.com/settings/organization/admin-keys` → *Create new admin key*. **Only organization Owners** can create Admin keys (the Admin role is not sufficient).
* **Read-Only Configuration:**
  * Choose the permissions the integration needs. For audit logs, set **Audit Logs Scope = Read**. A named "Read only" preset / "Custom" mode is **(unverified)**; endpoints document `organization.read` / `organization.write` requirements.
  * Set an explicit expiration. The API (`POST /organization/admin_api_keys`) accepts `expires_in_seconds` from 1 to 31,536,000 (365 days); omitting it creates a non-expiring key. UI limits are **(unverified)**.
* **Operational Notes:**
  * `GET /v1/models` with the Admin key returned `403` (`Missing scopes: api.model.read`) **(live)**, confirming Admin keys cannot call standard inference/model endpoints.
  * The secret `value` is shown only on creation and cannot be recovered.
  * Whether permissions can be edited after creation is **(unverified)** (UI-only).
  * Audit logging must be enabled once: *Data controls → Data retention → Audit logging → Enable*. It cannot be disabled afterwards without OpenAI Support. Audit data is only available once enabled (backfill of earlier events is not documented). There is no fixed retention period (best effort), so export logs if you need retention. Behavior when audit logging is disabled was not tested **(unverified)**.

### Anthropic
Anthropic has **two distinct key types** relevant to auditing, created in different places:

| Key | Prefix | Created in | By | Reaches |
| :--- | :--- | :--- | :--- | :--- |
| **Compliance Access Key** (Claude Enterprise only) | `sk-ant-api01-` | claude.ai → *Organization settings → API* | Primary owner / organization owner | Full Compliance API, with selectable scopes |
| **Console Admin API key** | `sk-ant-admin01-` | Claude Console → *Admin keys* page | Organization **admin** role | Admin API (`/v1/organizations/*`), Usage & Cost APIs, the Compliance Activity Feed, and the Safety Cases API if it was available when the key was created |

* **Prerequisite:** the **Compliance API must be enabled first** (primary owner in claude.ai API settings, or an org admin via the *Compliance* page toggle in Console). Recording starts at enablement; nothing is backfilled.
* **Compliance Access Key scopes** (select only `read:*`; leave `delete:compliance_user_data` unchecked):
  * `read:compliance_activities`: Activity Feed.
  * `read:compliance_org_data`: org metadata, roles, groups, effective settings, security posture.
  * `read:compliance_user_data`: chats, files, projects, session transcripts and **user listings**. This is highly sensitive; omit it unless required.
* **Console Admin API keys have no selectable scopes.** They carry `read:compliance_activities` only if the Compliance API was enabled when the key was created. A key created while the Safety Cases API is available also gets `read:compliance_review_cases`, `write:compliance_review_cases` and `read:compliance_review_items`, which per the docs can read the prompts and responses of flagged messages. Other compliance endpoints return 403. They are not read-only for the Admin API itself (they can modify members, workspaces and keys), so store and rotate them accordingly, and set a key expiration.
* **Usage/cost for Claude Enterprise** uses a separate **Analytics API key** with the `read:analytics` scope (created in claude.ai API settings). It is not a Compliance scope. Console organizations use an Admin API key (or `org:admin` OAuth token) for the same endpoints.
* **Operational Notes:**
  * Compliance Access Key scopes are **immutable**; to change them, issue a new key and delete the old one. Compliance Access Keys do not expire on their own.
  * Calls to the Compliance API can emit `compliance_api_accessed` events, but some calls (including successful ones) leave no activity, so absence of events does not prove a key was unused.
  * A `read:spend_limits` scope was not found in the docs **(unverified)**. The Spend Limits API is a per-member Claude Enterprise feature.

### OpenRouter
* **Credential Type:** Management API Key (separate from inference keys). The management key prefix is **(unverified)**.
* **Creation Path:** `https://openrouter.ai/settings/management-keys` (org or personal keys) or *Workspace → Keys → Management keys* (workspace keys) → *New key*. Org keys require an Organization Admin; workspace keys require a Workspace or Organization Admin.
* **Read-Only Configuration:**
  * Set a name and expiration, then **Access level → Custom**, and grant **Read Only** per resource (the docs also list "Read/write" and "Read only" access levels; "Read only" keys get 403 on writes). Scope is organization, workspace, or personal.
  * Grants relevant to a read-only audit:
    * `API keys` (Read Only)
    * `Workspaces` and `Budgets` (Read Only; separate resources)
    * `Organization members` and `Organization settings` (Read Only; separate resources)
    * `Activity` and `Analytics` (Read Only; a workspace-scoped key cannot gain Analytics through Activity)
    * `Billing` (Read Only), required for `/credits`
    * `Generations` (Read Only), required for `/generation`
* **Operational Notes:**
  * Grants and scope are **fixed at creation**; to change them, create a new key and delete the old one. Requests are authorized by the key's own scope and grants, not the creator's role.
  * `/api/v1/keys` did not return the management key used to call it (tested 2026-12-13), so audit management keys in the console. The docs say OAuth-created keys are also omitted, but a key named `OAuth: ...` was returned in testing, so do not rely on that.

---

## 2. Available Management & Audit APIs by Provider

### OpenAI (`https://api.openai.com/v1/organization`)

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **Control-Plane Audit** | `GET /v1/organization/audit_logs` | Stream of ~150 control-plane event types (`api_key.created`, `login.succeeded`, `role.updated`, `role.bound_to_resource`, etc.) **(live)**. Params: `event_types[]`, `actor_ids[]`, `actor_emails[]`, `project_ids[]`, `resource_ids[]`, `effective_at` (`gte` live; `gt`/`lt`/`lte` docs), `after`, `before`, `limit` (1–100, default 20), `tenant_only`. **Returned newest-first; pass `before=<last_id>` (not `after`) to walk older pages (live; differs from the reference, and the end-of-history `has_more` signal is unverified).** |
| **Organization & Users** | `GET /v1/organization` **(live)**<br>`GET /v1/organization/users` **(live)**<br>`GET /v1/organization/invites` **(live)**<br>`GET /v1/organization/admin_api_keys` **(live)** | Org metadata (`id` `org-...`, `name`, `title`, `personal`), members (`user-...`, `role`), invites (including `accepted`, `expires_at`, `accepted_at`), and Admin API keys (`last_used_at`, `expires_at`, `owner`, `redacted_value`). **Caveat (live):** `/admin_api_keys` also returned project keys (`sk-proj-...`) that overlap `/projects/{project_id}/api_keys?status=all` and return `404` on `/admin_api_keys/{id}`; filter/deduplicate them. |
| **Projects & Rate Limits** | `GET /v1/organization/projects` **(live)**<br>`GET /v1/organization/projects/{project_id}/rate_limits` **(live)** | Projects (supports `include_archived=true`) and per-project model rate limits (`rl-...`, `max_requests_per_1_minute`, `max_tokens_per_1_minute`, `max_images_per_1_minute`, `batch_1_day_max_input_tokens`; paginates via `after=<last_id>`). |
| **API Key Inventory** | `GET /v1/organization/projects/{project_id}/api_keys` **(live)**<br>`GET /v1/organization/projects/{project_id}/service_accounts` **(live empty list)** | Project API keys with `redacted_value` (`sk-proj-...`), `created_at`, `last_used_at`, `expires_at`, `deleted_at`, `status` (`active` / `inactive`), `spend_limit` (nullable), `owner_project_access`, `owner.user` **(live)**. Params **(live)**: `after`, `limit`, `status` (`active`, `inactive`, `all`), `owner_project_access` (`active`, `inactive`, `any`). Omitting `status` omits deleted `inactive` keys. For the broadest retained inventory pass both `status=all&owner_project_access=any`: owner access is a separate filter, and omitting it applies membership-based visibility rules, so `status=all` alone can miss keys whose owners lost project access. Keys whose owner or redacted value is no longer retained are omitted even then (docs, not observed). Service account item fields remain **(unverified)**. |
| **Budgets & Alerts** | `GET /v1/organization/spend_limit` **(live 404 when unset)**<br>`GET /v1/organization/projects/{project_id}/spend_limit` **(live 404 when unset)**<br>`GET /v1/organization/spend_alerts` **(live)** | Org and project spend-limit endpoints both return `404` (`code: "not_found"`) when no limit is configured (configured `200` payload **(unverified)**). Spend alerts return `threshold_amount` (int), `currency` (`"USD"`), `interval` (`"month"`), `notification_channel`. |
| **Usage Telemetry** | `GET /v1/organization/usage/{completions,embeddings,images,moderations,audio_speeches,audio_transcriptions,vector_stores,code_interpreter_sessions,file_search_calls,web_search_calls}` | `/usage/completions` **(live)**: time-bucketed (`1m`, `1h`, `1d`) metrics, `page=<next_page>` pagination, `group_by=api_key_id` (joins project keys) and `group_by=model`. Request count field is **`num_model_requests`** **(live)**. Other usage sub-endpoints are from docs. |
| **Cost Telemetry** | `GET /v1/organization/costs` **(live)** | Daily USD spend (`amount.value` float, `amount.currency: "usd"`), `page=<next_page>` pagination. `group_by` supports `project_id`, `line_item`, `user_id`, **`api_key_id`**, `api_source`, and `completion_window` **(live)**. |

---

### Anthropic

**Admin API / usage (`https://api.anthropic.com/v1/organizations`)** (send an `anthropic-version` header on every request)

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **Organization & Users** | `GET /v1/organizations/me`<br>`GET /v1/organizations/users`<br>`GET /v1/organizations/invites` | Organization info, members and roles, invites (pending, accepted, expired; they expire after 21 days). |
| **Workspaces & Limits** | `GET /v1/organizations/workspaces` (pass `include_default=true` to include the default workspace)<br>`GET /v1/organizations/workspaces/{workspace_id}/rate_limits`<br>`GET /v1/organizations/rate_limits` | Workspaces and rate limits. |
| **API Key Inventory** | `GET /v1/organizations/api_keys` (filters: `status`, `workspace_id`, `limit`) | Each key includes `expires_at` (`null` = non-expiring), `principal` (`user_actor` / `service_account_actor` / `null` for workspace keys), and `scope` (`workspace` or `organization`). Also `id`, `name`, `status`, `type`, `key_type`, `created_at`, `created_by` and `partial_key_hint` (live). No `last_used_at` field is returned (live). Keys scoped to the organization are not returned under any `workspace_id` filter; omit the filter to list them. |
| **Usage & Cost (Beta)** | `GET /v1/organizations/analytics/usage`<br>`GET /v1/organizations/analytics/cost` | Requires `anthropic-beta: analytics-usage-cost-2026-08-24`. `group_by[]` (up to 5): `model`, `workspace_id`, `api_key_id` (Console orgs only), `actor`, `actor_type`, `service_tier`, `context_window`, `inference_geo`, and more; cost adds `cost_type` and `token_type`. `time_bucket_width` = `1m`/`1h`/`1d`; max 31-day span (24h for `1m`); `starting_at` within last 365 days; data lags 4–24h. |
| **Usage & Cost (Legacy)** | `GET /v1/organizations/usage_report/messages`<br>`GET /v1/organizations/cost_report` | Not available to Claude Enterprise orgs. Workspace is `null` for the default workspace. |

**Compliance API (`https://api.anthropic.com/v1/compliance`)**

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **Control-Plane Audit** | `GET /v1/compliance/activities` (scope `read:compliance_activities`; Compliance Access Key or Console Admin key) | Activity Feed: structured events including `actor` (types such as `api_actor`, `admin_api_key_actor`), filterable with `activity_types[]` (e.g. `compliance_api_accessed`); cursor-paginated. |

---

### OpenRouter (`https://openrouter.ai/api/v1`)

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **API Key Inventory** | `GET /api/v1/keys`<br>`GET /api/v1/keys/{hash}`<br>`GET /api/v1/key` (current-key metadata; no `created_at` or `last_used_at`) | Paginated (`offset`; up to 100 per page; no `limit` param). Params: `workspace_id`, `include_disabled`, `include_expired`, `tag`, `creator_user_id`. **An org-scoped key sees only the default workspace unless `workspace_id` is set; enumerate every workspace.** Disabled and expired keys are excluded by default. Fields: `hash`, `name`, `label`, `disabled`, `limit`, `limit_remaining`, `limit_reset`, `include_byok_in_limit`, `usage*`, `byok_usage*`, `created_at`, `updated_at`, `last_used_at`, `expires_at`, `creator_user_id`, `workspace_id`, `tags`. |
| **Workspaces** | `GET /api/v1/workspaces` (`offset`, `limit` 1–100) | Workspaces plus config fields such as `include_byok_in_budgets` (settings fields omitted without permission). |
| **Budgets** | `GET /api/v1/workspaces/{workspace_ref}/budgets` | Budgets configured for a workspace. |
| **Org Governance** | `GET /api/v1/organization/settings`<br>`GET /api/v1/organization/members` | Require org-scoped key with the matching grants. SCIM is a separate permission resource. |
| **Credits** | `GET /api/v1/credits` (needs Billing Read Only) | Prepaid balance and usage. |
| **Activity & Analytics** | `GET /api/v1/activity`<br>`GET /api/v1/analytics/meta`<br>`POST /api/v1/analytics/query` | `/activity`: last 30 completed UTC days. Params: `date`, `api_key_hash`, `user_id` (org accounts), `workspace_id`, `group_by=workspace`. Rows: `date`, `model`, `provider_name`, `usage`, `byok_usage_inference`, `requests`, `prompt_tokens`, `completion_tokens`, `reasoning_tokens`, `cached_tokens`. |
| **Request Lookup** | `GET /api/v1/generation?id={generation_id}` (needs Generations grant) | Per-request metadata, routed provider, token counts and cost. |

---

## 3. Common Data Model Across All Three Providers

When normalizing responses into a unified audit report, the following entities and fields align across the platforms (with the caveats noted).

### A. Cross-Provider Entity Mapping

| Normalized Entity | OpenAI Equivalent | Anthropic Equivalent | OpenRouter Equivalent |
| :--- | :--- | :--- | :--- |
| **`organization`** | Organization (`org-...`) | Organization (UUID) | Organization |
| **`container`** | Project (`proj_...`) | Workspace (`wrkspc_...`, including the default workspace) | Workspace |
| **`principal`** | User (`user-...`) or Service Account (`sa_...`) | User (`user_...`) or Service Account (`svac_...`) | Organization Member |
| **`api_key`** | Project / Service Account Key | API Key (`apikey_...`) | Standard API Key (`hash`) |
| **`usage_bucket`** | `/usage/*` + `/costs` buckets | `/analytics/usage` + `/analytics/cost` rows | `/activity` daily rows + key `usage` |
| **`audit_event`** | `/organization/audit_logs` event | Compliance Activity Feed event | None found; synthesize from key metadata (`created_at`, `last_used_at`, `disabled`) |

---

### B. Common Normalized Fields

#### 1. Normalized API Key Record (`api_key`)

| Normalized Field | OpenAI Source | Anthropic Source | OpenRouter Source | Audit Value |
| :--- | :--- | :--- | :--- | :--- |
| `provider` | `"openai"` | `"anthropic"` | `"openrouter"` | Vendor attribution |
| `key_id` | `id` | `id` | `hash` | Unique identifier |
| `name` | `name` | `name` | `name` / `label` | Human-readable label |
| `key_hint` | `redacted_value` | `partial_key_hint` | `label` (prefix/suffix) | Safe correlation with secret scanners |
| `container_id` | `project_id` | `scope.workspace_id` (`null` for organization-scoped keys) | `workspace_id` | Isolation boundary |
| `owner_id` | `owner.user.id` / `owner.service_account.id` | `principal.user_id` / `principal.service_account_id` (`null` for workspace keys) | `creator_user_id` | Accountability & offboarding checks |
| `status` | `status` (`active` / `inactive`, plus `deleted_at`) **(live)** | `status` | `disabled` (boolean) | Active vs. revoked state |
| `created_at` | `created_at` (Unix epoch) | `created_at` | `created_at` (ISO-8601) | Key age calculation |
| `last_used_at` | `last_used_at` (Unix epoch / `null`) | Not returned (live); inferred: latest `/analytics/usage` bucket for the `api_key_id` (join live; Console orgs only; unknown outside data coverage) | `last_used_at` (ISO-8601 / `null`; `null` means no usage since end of 2025) | Stale / unused key detection |
| `expires_at` | `expires_at` (Unix epoch / `null` on both project and Admin keys, **live**) | `expires_at` (`null` = non-expiring) | `expires_at` (ISO-8601 / `null`) | Non-expiring key detection |
| `spend_limit_usd` | Project/org `spend_limit` (`404` when unset, configured shape **unverified**); per-key `spend_limit` (`null` when unset, **live**) | Enterprise per-member Spend Limits API; no per-key field found | `limit` + `limit_reset` | Unbounded spend exposure |

#### 2. Normalized Usage & Cost Record (`usage_cost_bucket`)
All three support daily time-series aggregation, but request limits and units differ.

* **`date` / `bucket_start`:** UTC window start.
* **`provider`:** `openai` | `anthropic` | `openrouter`
* **`container_id`:** `project_id` (OpenAI) or `workspace_id` (Anthropic / OpenRouter).
* **`api_key_id`:** OpenAI `/usage/*` (`group_by=api_key_id`), Anthropic `/analytics/*` (Console orgs only), OpenRouter `/activity?api_key_hash=`.
* **`model`:** Model identifier (e.g. `gpt-4.1`, `claude-sonnet-5`, `openai/gpt-4.1`).
* **`input_tokens`:** `input_tokens` (OpenAI) / `uncached_input_tokens` (Anthropic; add cache fields for total input) / `prompt_tokens` (OpenRouter).
* **`output_tokens`:** `output_tokens` (OpenAI/Anthropic) / `completion_tokens` (OpenRouter).
* **`cached_tokens`:** `input_cached_tokens` (OpenAI), `cache_read_input_tokens` plus `cache_creation.*` (Anthropic), `cached_tokens` (OpenRouter).
* **`request_count`:** requests in the bucket (`num_model_requests` on OpenAI `/usage/completions`, **live**; `requests` on Anthropic and OpenRouter).
* **`cost_usd`:** billed USD. OpenAI `/costs` returns `amount: {value, currency: "usd"}` as a numeric USD float **(live)**. **Anthropic `cost.amount` is a decimal string in cents (6 decimals); divide by 100.** Anthropic also returns `list_amount` (pre-discount).

#### 3. Normalized Member / Principal Record (`principal`)
* **`principal_id`:** `user-...` / `sa_...` (OpenAI), `user_...` / `svac_...` (Anthropic), member ID (OpenRouter)
* **`email`:** Member email (for human principals)
* **`role`:** Normalized access tier. Anthropic Console roles: `user`, `claude_code_user`, `developer`, `billing`, `admin`.
* **`status`:** `active` vs. pending invite

---

## 4. High-Signal Cross-Provider Audit Checks

1. **Stale / Dormant Keys:** Keys that are active where `last_used_at` is `null` or older than N days. For OpenRouter, list with `include_disabled`/`include_expired` as needed and treat `null` `last_used_at` with nonzero `usage` as last used before end of 2025. For Anthropic, infer from `/analytics/usage` grouped by `api_key_id`.
2. **Orphaned Keys:** Keys whose `owner_id` / `creator_user_id` / `principal` no longer appears in the member list. Note that Anthropic personal keys stop working when the user is removed, while service account keys and workspace keys keep working.
3. **Unbounded Spend Risk:**
   * OpenRouter keys where `limit == null` (or `include_byok_in_limit == false` when BYOK is used).
   * OpenAI orgs/projects with no `spend_limit` (`GET /organization/spend_limit`, project spend limits) and no spend alerts.
   * Anthropic: no per-key limit exists; use the Enterprise Spend Limits API for members, and review workspace limits via the Console.
4. **Non-Expiring Credentials:** `expires_at == null` on OpenRouter keys, Anthropic API keys, and OpenAI Admin keys (`GET /organization/admin_api_keys`).
5. **Audit Trail Blind Spots:**
   * OpenAI: `audit_logs` returns nothing because audit logging was never enabled (it is not backfilled).
   * Anthropic: Compliance API not enabled (`GET compliance_settings` shows its state), so no Activity Feed exists.
   * OpenRouter: no audit log endpoint was found; rely on key metadata and exports.
6. **Over-Privileged Admin Keys:** Multiple active `sk-admin-...` keys in OpenAI, Anthropic Console Admin keys (they are not scopable), or org-scoped OpenRouter management keys where workspace-scoped keys would suffice. Flag Console Admin keys holding `read:compliance_review_items` or `write:compliance_review_cases`. Also flag Compliance Access Keys holding `read:compliance_user_data` or `delete:compliance_user_data`.
7. **Incomplete OpenRouter Inventory:** an audit that calls `/keys` once without `workspace_id` sees only the default workspace; verify the tool enumerates all workspaces.

---

## 5. Doubleword: API Key Security Audit

Scope: stale keys, key creation date and last use. Costs are deliberately left out. Sections 1–4 do not cover Doubleword.

**Evidence levels:** **(live)** = observed against the hosted service on 2026-12-13 UTC, first with a personal `StandardUser` account and then with an organization owner's Platform key; **(source)** = read in the `dw` CLI or `dwctl` 8.94.2 backend code, not tested; the hosted service may differ.

### Credentials

| Credential | How obtained | Lists keys? |
| :--- | :--- | :--- |
| **Platform key** | Console → *API Keys* → *Create API Key*, Key type *Platform* | **Yes** (live) |
| **Inference key** | Same, Key type *Inference* (API reports `purpose: realtime`) (live) | Not tested; docs say it cannot access the management API |
| **`dw login` OAuth token** | Browser login | **No**: 403, its scopes are only `inference`, `batches`, `files`, `models:read`, `profile` (live) |

* **No read-only option is documented.** A Platform key acts within its creator's permissions; a `StandardUser` can create and delete its own keys (source). No expiry was found, so delete audit keys when finished.
* `DW_API_KEY` is the variable the `dw` CLI reads (source). Keep Platform keys in a different variable so they don't override CLI login.

### Key inventory

```bash
curl -sS -H "Authorization: Bearer $DOUBLEWORD_PLATFORM_KEY" \
  "https://app.doubleword.ai/admin/api/v1/users/current/api-keys?skip=0&limit=100"
```

(`DOUBLEWORD_PLATFORM_KEY` is a placeholder name.) The response has `data[]`, `total_count`, `skip` and `limit`; the key secret is not returned (live).

| Field | Meaning |
| :--- | :--- |
| `id`, `name`, `description` | Identity |
| `purpose` | `platform`, `realtime` (inference) (live); `batch`, `playground` are internal (source) |
| `created_at` | When the key was generated |
| `last_used` | Last use; `null` if none recorded |
| `created_by`, `user_id` | Creator and owner |
| `model_access` | Models the key can reach (entry format not examined) |
| `secret_revealed_at` | Present in the hosted response; equalled `created_at` on the keys seen; meaning unconfirmed |
| `spend_limit`, `spend_limit_interval` | Spending cap on the key; `null` if none |
| `spend`, `total_spend`, `resets_at` | Spend figures and reset time; `null` on the older keys without a limit |

The hosted response has no `expires_at` or `status` field (live).

### Organization keys (live)

With a Platform key that belongs to an organization, `/users/current/api-keys` returned an empty list. Query the organization's ID instead:

1. `GET /admin/api/v1/users/current` and read `active_organization_id`.
2. `GET /admin/api/v1/users/{active_organization_id}/api-keys?skip=0&limit=100`

As an organization owner, this listed the organization's keys, including ones created by other members. `user_id` was the organization ID and `created_by` the individual creator. The `roles` field of `/users/current` showed `StandardUser` and `BatchAPIUser`, so it does not reveal organization ownership.

### `last_used` behaviour (live)

* Both inference calls (`POST https://api.doubleword.ai/v1/chat/completions`) and admin API calls update it.
* It records the time of use but appears with a delay: an inference call was not visible after 4 seconds and was visible within 2 minutes. Do not read a `null` on a just-used key as unused.
* Whether free calls such as listing models count for inference keys is untested.

### Checks

1. **Stale keys:** `last_used` older than N days, or `last_used == null` and `created_at` older than N days.
2. **Old keys:** `created_at` older than the rotation policy. There is no expiry to rely on.
3. **Excess Platform keys:** flag any `purpose == platform` key not in active use.
4. **Orphaned keys (organizations):** compare `created_by` with the member list (untested).
5. **Uncapped keys:** flag inference keys with `spend_limit == null`.

### Deletion (live)

* A key deleted in the console was gone from the next listing, with no deletion marker, time or actor.
* A deleted Platform key got `401 Invalid API key` on its next use. The message also suggests checking the region, even when deletion is the cause.
* To detect changes, save the list on a schedule and compare snapshots. This misses keys created and deleted between runs and does not show who removed a key.

### Gaps and limits

* **Not a complete inventory:** internal keys, including those `dw login` creates, are hidden, and deleted keys are excluded (source).
* **Non-owner visibility is untested:** the backend code suggests that without platform-wide read access the list is filtered to keys you created (source), but an organization owner saw other members' keys (live). What ordinary members see is unknown. `PlatformManager` is an operator role, not one you can self-assign.
* **No audit log or event feed** was found. The only key webhook event found is `api_key.created` (source).

### Related endpoint

`GET /admin/api/v1/models` works with a Platform key (live).

---

## 6. OpenRouter: Investigating and Handling Flagged Keys

**Evidence levels:** the read calls below were tested with a management key on 2026-12-13 UTC. The remediation writes (disable, delete) come from the docs and were **not tested**.

### Step 1: Inventory

1. `GET /api/v1/workspaces`
2. For each workspace: `GET /api/v1/keys?workspace_id={id}&include_disabled=true&include_expired=true&offset=0`. Page by 100.

Use `created_at`, `last_used_at`, `expires_at`, `disabled`, `creator_user_id`. A `null` `last_used_at` means no usage recorded since the end of 2025 (docs).

### Step 2: Flag

Thresholds are suggestions; set them by policy.

| Flag | Rule | Priority |
| :--- | :--- | :--- |
| Unfamiliar source | Country or origin not expected for that key | Immediate |
| Stale, no expiry | Idle > 30 days and `expires_at == null` | High |
| No expiry | `expires_at == null` | Medium |
| Stale | Idle > 30 days, still usable | Medium |
| Expiring soon | `expires_at` within 7 days and recently used | Plan rotation |
| Expired or disabled | Past `expires_at`, or `disabled` | Cleanup |

### Step 3: Where was it used from?

The key record has no source information. Query analytics instead:

```bash
curl -sS https://openrouter.ai/api/v1/analytics/query \
  -H "Authorization: Bearer $OPENROUTER_MGMT" -H 'Content-Type: application/json' \
  -d '{"metrics":["request_count"],
       "dimensions":["api_key_id","country"],
       "time_range":{"start":"<ISO-8601>","end":"<ISO-8601>"},
       "limit":500}'
```

* Repeat with `app` and `origin` in place of `country`. Add `"granularity":"day"` to date each row.
* `country` and `origin` queries are limited to **31 days per call**; read older history in windows. `app` with daily granularity accepted a longer range.
* Results identify keys by **name** in `api_key_id`, so give keys unique names.
* **No IP address or device** dimension was listed by `/analytics/meta`.
* How `country` is derived is unconfirmed (it may reflect a server or VPN). `app` and `origin` are likely client-supplied, so blank or `Unknown` is common and values can be spoofed. Treat all three as leads, not proof.

### Step 4: Respond

**Unfamiliar source**
1. Ask the key's owner whether travel, a VPN or a cloud host explains it. If yes, record it as expected.
2. If not, or nobody can say, disable the key at once (`PATCH /api/v1/keys/{hash}` with `{"disabled": true}`).
3. Compare daily request counts, models and countries to find when the unexpected use began.
4. Issue a replacement with an expiry, update the legitimate consumers, then delete the old key.
5. Find where the old key may have leaked (repositories, logs, shared config).

**Stale or never-expiring**
1. Confirm ownership.
2. Disable first, wait a grace period (e.g. 7 days) to see what breaks, then `DELETE /api/v1/keys/{hash}`.
3. Replace any key still needed with one that has an expiry (expiry is fixed at creation).

**Expiring soon:** create the replacement and move consumers before the expiry; afterwards requests fail with 401.

Writes need a read/write management key. Keep the auditing key read-only and use a separate, short-lived key (or the console) for remediation.

### What this cannot cover

* **Management keys** are not listed by the API: review them in the console.
* **No audit log** endpoint was found, so there is no record here of who created, changed or deleted a key.

---

## 7. Anthropic: Live Validation with a Console Admin Key

Observed on 2026-12-13 UTC with an `sk-ant-admin01-` key on an organization with the Compliance API enabled. **No Compliance Access Key (`sk-ant-api01-`) was tested.** Only GET requests were made.

**Check the prefix first.** The variable name does not tell you the key type: the key tested was stored as `ANTHROPIC_COMPLIANCE_ACCESS_KEY` but was an Admin key. The docs suggest `ANTHROPIC_ADMIN_KEY` for Admin keys.

```bash
curl -sS -H "x-api-key: $ANTHROPIC_ADMIN_KEY" -H "anthropic-version: 2026-10-21" \
  "https://api.anthropic.com/v1/compliance/activities?limit=1"
```

| Request | Result |
| :--- | :--- |
| `GET /v1/compliance/activities` | 200 |
| `GET /v1/compliance/organizations` | 403; needs `read:compliance_org_data` or `read:org_audit` |
| `GET /v1/organizations/me` | 200 |
| `GET /v1/organizations/compliance_settings` | 200, `state.type: enabled` |
| `GET /v1/organizations/api_keys?limit=100` | 200 |
| `GET /v1/organizations/users?limit=5` | 200 |
| `GET /v1/organizations/invites?limit=5` | 200 |
| `GET /v1/organizations/workspaces?limit=5` | 200 |
| `GET /v1/organizations/workspaces?include_default=true&limit=5` | 200 (adds the default workspace) |
| `GET /v1/organizations/rate_limits` | 200 |
| `GET /v1/organizations/workspaces/{workspace_id}/rate_limits` | 200 |
| `GET /v1/organizations/analytics/usage` (`anthropic-beta: analytics-usage-cost-2026-08-24`, `time_bucket_width=1d`, `group_by[]=api_key_id`) | 200 |
| `GET /v1/organizations/analytics/cost` (`anthropic-beta: analytics-usage-cost-2026-08-24`, `time_bucket_width=1d`, `group_by[]=api_key_id`) | 200 |

### API key pagination

* `/v1/organizations/api_keys` paginates with `after_id=<last_id>` and `has_more` (live). Walking the list in small pages returned the same IDs, in the same order, as one large page, and `last_id` was each page's final item.

### Admin directory, workspaces, and rate limits

* **Pagination differs by endpoint family:**
  * `/v1/organizations/users`, `/v1/organizations/invites`, and `/v1/organizations/workspaces` return `data[]`, `first_id`, `last_id`, and `has_more`, and paginate via `after_id=<last_id>` (verified on `/workspaces?limit=1&after_id=...` returning a disjoint page).
  * `/v1/organizations/rate_limits` and `/v1/organizations/workspaces/{workspace_id}/rate_limits` return `data[]` and `next_page` (nullable) instead of `first_id`/`last_id`/`has_more`.
* **Observed item fields:**
  * `/users`: `id`, `type`, `email`, `name`, `role`, `added_at`.
  * `/invites`: `id`, `type`, `email`, `role`, `invited_at`, `expires_at`, `status`, `rbac_group_ids`, `accepted_at`.
  * `/workspaces`: `id` (`wrkspc_...`), `type`, `name`, `created_at`, `archived_at` (nullable), `display_color`, `data_residency` (`allowed_inference_geos`, `default_inference_geo`, `workspace_geo`), `external_key_id` (nullable), `compartment_id`, `user_profile_id` (nullable), `inference_data_retention` (`type`), `tags`.
  * `/rate_limits`: `id`, `type`, `group_type`, `group` (`id`, `type`), `models` (nullable array of model strings), `limits` (array of `{type, value}`).
* **Workspace rate limits are override-only by default** (live; [List Workspace Rate Limits](https://platform.claude.com/docs/en/api/organization/workspaces/rate_limits/list)): a workspace with no overrides can return an empty list while inheriting organization limits. Pass `include_inherited=true` for effective limits. Entries have `group`, `group_type`, `limits`, `models`, `rate_limit_id`, `type`, `workspace_id`; each value has `type`, `value`, `org_limit`, `source`. `source.type` was `organization` for inherited values (live); `workspace` for overrides is from the docs, as no override existed. Pass the `next_page` cursor back as `page=<next_page>` (live).
* **Default workspace behavior:** Passing `include_default=true` to `/v1/organizations/workspaces` adds the default workspace, but the object has **no `is_default` boolean field** — it uses a standard `wrkspc_...` ID, `type: "workspace"`, non-null `created_at`, and `name: "default"`. Diffing the list with and without `include_default=true` reliably identifies it without depending on display name.

### Beta usage and cost analytics

* Both `/v1/organizations/analytics/usage` and `/v1/organizations/analytics/cost` returned `200` with `anthropic-beta: analytics-usage-cost-2026-08-24`, `time_bucket_width=1d`, and `group_by[]=api_key_id`.
* **Flat row shape:** `data[]` contains flat per-bucket, per-group rows (not nested `results[]`), each with `starting_at`, `ending_at`, `group`, and either `usage` or `cost`.
  * `group` always includes all dimension keys (`api_key_id`, `workspace_id`, `model`, `actor`, `actor_type`, `inference_geo`, `service_tier`, `context_window`, `product`, `speed`, etc., plus `cost_type` and `token_type` on `/cost`), with ungrouped dimensions set to `null`.
  * `usage` contains `requests`, `total_tokens`, `uncached_input_tokens`, `output_tokens`, `cache_read_input_tokens`, `cache_creation` (`ephemeral_5m_input_tokens`, `ephemeral_1h_input_tokens`), and `server_tool_use` (`web_search_requests`).
  * `cost` contains `amount` (decimal string, in cents per docs), `list_amount` (decimal string), `currency` (`USD`), and `requests` (`int`).
* **Pagination & freshness:** Top-level fields are `data[]`, `data_refreshed_at` (RFC 3339 timestamp or `null`), `has_more`, and `next_page` (opaque cursor passed via `page=<next_page>`, verified `200`). Per the [Usage and Cost Analytics API guide](https://platform.claude.com/docs/en/manage-claude/usage-cost-analytics-api) (docs, not observed): `data_refreshed_at` is `null` and `data` is empty when no data is available for any part of the requested range; usage after it is missing or partial, and earlier usage might be too; `starting_at` must be on or after January 1, 2026 and within the last 365 days; one request spans at most 31 days.
* **Freshness and range (live):** a range entirely in the future returned `200` with empty `data` and a **non-null** `data_refreshed_at`, so empty `data` alone says nothing: check that `data_refreshed_at` covers the range. A `null` value was not observed. A `starting_at` before January 1, 2026 and a span over 31 days each returned `400`. The 365-day lookback could not be tested.
* **`data_refreshed_at` is per requested range (live):** older ranges returned older timestamps than recent ones, each still later than the end of its range. Judge coverage window by window, and report the newest value as the data's age.
* **Key ID join:** `group.api_key_id` values match the `id` values returned by `GET /v1/organizations/api_keys`, so activity can be inferred per key on Console organizations. The result is the **latest bucket with usage for the key**, not an exact last-use time.
* **Limits of inference:** periods without usage produce no rows (docs), so no matching row does not show a key is unused. Across every window since January 1, 2026, each usage `api_key_id` matched a listed key, and some listed keys had no rows at all (live). Report a key as stale only when the queried data covers the whole idle window; otherwise (`data_refreshed_at: null`, a window reaching before the earliest queryable date, or data still arriving) its stale status is unknown.

### Scopes

The key carried `api:admin`, `read:compliance_activities`, `read:compliance_review_cases`, `read:compliance_review_items` and `write:compliance_review_cases`. Two ways to read them:

* Request an endpoint the key lacks: the 403 message lists the scopes it has.
* Query `activity_types[]=admin_api_key_created`: the event has a `scopes` array, plus `admin_api_key_id` and an `actor` with `user_id`, `email_address`, `ip_address` and `user_agent`.

The review endpoints were not called.

### Self-logging

`activity_types[]=compliance_api_accessed` returned our two earlier successful Activity Feed calls, with `actor.type: api_actor`, `url`, `request_method`, `status_code` and `request_id`. The refused (403) call was not listed when we queried shortly afterwards; whether it appears later is unknown.

### Gaps

* The `/api_keys` list has no `last_used_at`, so stale keys must be inferred from `/analytics/usage` (`group_by[]=api_key_id`, Console orgs only), and stale status stays unknown where the usage data does not cover the idle window.
* `read:compliance_org_data` and `read:compliance_user_data` endpoints are unreachable with this key type.

---

## 8. OpenAI: Live Validation with a Read-Only Admin Key

Observed on 2026-12-13 UTC with a Read-Only `sk-admin-...` Organization Admin key against an organization with audit logging enabled. Only read-only `GET` requests were sent.

| Request | Result |
| :--- | :--- |
| `GET /v1/models` | `403` (`{"error": "... Missing scopes: api.model.read ..."}`) |
| `GET /v1/organization` | `200` |
| `GET /v1/organization/users?limit=5` | `200` |
| `GET /v1/organization/invites?limit=5` | `200` |
| `GET /v1/organization/admin_api_keys?limit=5` | `200` |
| `GET /v1/organization/admin_api_keys/{key_id}` | `200` for real Admin keys; `404` (`API key is not a management key`) for `sk-proj-...` keys returned in the list |
| `GET /v1/organization/projects?limit=5` (and `include_archived=true`) | `200` |
| `GET /v1/organization/projects/{project_id}/service_accounts?limit=5` | `200` (empty list on tested org) |
| `GET /v1/organization/projects/{project_id}/api_keys` | `200` (with `status=active\|inactive\|all` and `owner_project_access=active\|inactive\|any`) |
| `GET /v1/organization/projects/{project_id}/rate_limits?limit=5` | `200` |
| `GET /v1/organization/spend_limit` | `404` (`code: "not_found"`, `"No organization spend limit is configured."`) |
| `GET /v1/organization/projects/{project_id}/spend_limit` | `404` (`code: "not_found"`, `"No project spend limit is configured."`) |
| `GET /v1/organization/spend_alerts` | `200` |
| `GET /v1/organization/usage/completions` | `200` |
| `GET /v1/organization/costs` | `200` |
| `GET /v1/organization/audit_logs` | `200` |

### Organization identity (§5.5 Rule 2)

* `GET /v1/organization` returns `{"object": "organization", "id": "org-...", "name": "<slug>", "title": "...", "description": "...", "personal": bool, "created_at": int}`.
* Every `/v1/organization/*` response includes `openai-organization`, `openai-project`, `openai-processing-ms`, and `openai-version` headers. **Important:** the `openai-organization` header contains the organization `name` (slug), **not** the `org-...` `id`. Use `GET /v1/organization` `.id` (which also matches `organization_id` in `/costs` rows) as the canonical `org_id`.

### Admin API keys (`GET /v1/organization/admin_api_keys`)

* List pagination uses `limit` + `after=<last_id>` with `first_id`, `last_id`, and `has_more` (disjoint pages verified).
* **Project key overlap:** `/v1/organization/admin_api_keys` returned **both** real Admin keys and project keys (`redacted_value` starting with `sk-proj-...`). Every `sk-proj-...` item returned by `/admin_api_keys` overlapped with `/projects/{project_id}/api_keys?status=all` (including both active and inactive keys) and returned `404` (`API key is not a management key`) on `GET /v1/organization/admin_api_keys/{key_id}`. Real Admin keys were disjoint from project keys and returned `200` on `/admin_api_keys/{key_id}`. Implementers must filter or deduplicate project keys out of `/admin_api_keys` so they are not double-counted or misclassified as Admin keys.
* **Redacted value format:** Real Admin keys returned `redacted_value` starting with `sk-admin` immediately followed by `*` masking (e.g., `sk-admin***...***XXXX`, with no hyphen after `admin`), even though the secret itself uses the `sk-admin-` prefix.
* **Item fields:** `id` (`key_...`), `object` (`organization.admin_api_key`), `name`, `redacted_value`, `created_at` (Unix sec), `last_used_at` (Unix sec or `null`), `expires_at` (Unix sec or `null`), `owner` (flat `{type, id, name, role, created_at}` — unlike project keys, `owner` has no nested `user` wrapper or `email`).

### Project API keys (`GET /v1/organization/projects/{project_id}/api_keys`)

* **Observed item fields:** `id` (`key_...`), `object` (`organization.project.api_key`), `name`, `redacted_value` (`sk-proj-...`), `status` (`active` or `inactive`), `created_at`, `last_used_at` (Unix sec or `null`), `expires_at` (Unix sec or `null`), `deleted_at` (Unix sec or `null`), `spend_limit` (`null` when unset; configured object shape not observed), `owner_project_access` (`active`), and `owner` (`{type: "user", user: {id, name, email, role, created_at}}`).
* **Filter values (`400 invalid_value` on unsupported strings):**
  * `status` accepts `'active'`, `'inactive'`, and `'all'`.
  * `owner_project_access` accepts `'active'`, `'inactive'`, and `'any'` (not booleans).
* **Default `status` behavior:** Omitting `status` returns `active` keys **plus** expired non-deleted `inactive` keys (`deleted_at == null`), while omitting deleted `inactive` keys (`deleted_at != null`). Passing `status=all` returns the exact union of `status=active` and `status=inactive` (including deleted keys).
* **Broadest retained inventory** (docs, [List Project API Keys](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/projects/subresources/api_keys/methods/list/)): For the broadest retained inventory pass both `status=all&owner_project_access=any`: owner access is a separate filter, and omitting it applies membership-based visibility rules, so `status=all` alone can miss keys whose owners lost project access. Keys whose owner or redacted value is no longer retained are omitted even then (docs, not observed). The combined filters were not compared live against `status=all` alone.
* List pagination uses `limit` + `after=<last_id>` (`first_id`, `last_id`, `has_more`; disjoint pages verified).

### Directory, rate limits, and spend controls

* **`/users`:** `id` (`user-...`), `object` (`organization.user`), `name`, `email`, `role` (`owner`, `reader`), `added_at` (Unix sec). Disjoint `after=<last_id>` pagination verified.
* **`/invites`:** `id` (`invite-...`), `object` (`organization.invite`), `email`, `role`, `status` (`accepted`, etc. — includes non-pending invites), `created_at`, `expires_at`, `accepted_at` (Unix sec), `projects[]` (`{id, role}`).
* **`/projects`:** `id` (`proj_...`), `object` (`organization.project`), `name`, `status` (`active`), `created_at` (Unix sec), `archived_at` (nullable), `residency`, `psp_decryption_key_id` (nullable). Disjoint `after=<last_id>` pagination verified; accepts `include_archived=true`.
* **`/projects/{project_id}/service_accounts`:** returned `200` with an empty list envelope (`data: []`, `first_id: null`, `last_id: null`, `has_more: false`); item fields were not observed.
* **`/projects/{project_id}/rate_limits`:** `id` (`rl-...`), `object` (`project.rate_limit`), `model`, `max_requests_per_1_minute`, `max_tokens_per_1_minute`, `max_images_per_1_minute`, `batch_1_day_max_input_tokens`. Disjoint `after=<last_id>` pagination verified.
* **`/spend_limit` and `/projects/{project_id}/spend_limit`:** both endpoints exist and returned `404` (`type: "invalid_request_error"`, `code: "not_found"`) when unconfigured rather than `200` with `null`.
* **`/spend_alerts`:** `id`, `object` (`organization.spend_alert`), `threshold_amount` (`int`), `currency` (`"USD"` uppercase), `interval` (`"month"`), `notification_channel` (`{type: "email", recipients[], subject_prefix}`).

### Usage and cost telemetry

* Both `/v1/organization/usage/completions` and `/v1/organization/costs` return `object: "page"`, `has_more`, `next_page` (cursor passed via `page=<next_page>`; disjoint pagination verified on both), and `data[]` buckets (`object: "bucket"`, `start_time`, `end_time`, `start_time_iso`, `end_time_iso`, `results[]`).
* **`/usage/completions`:**
  * Request count field is **`num_model_requests`** (`int`), not `request_count`.
  * Observed `organization.usage.completions.result` fields: `num_model_requests`, `input_tokens`, `output_tokens`, `input_cached_tokens`, `input_uncached_tokens`, `input_text_tokens`, `input_image_tokens`, `input_audio_tokens`, `input_cached_text_tokens`, `input_cached_image_tokens`, `input_cached_audio_tokens`, `input_cache_write_tokens`, `input_cache_write_30m_tokens`, `input_cache_write_12h_tokens`, `output_text_tokens`, `output_image_tokens`, `output_audio_tokens`, plus nullable dimension fields (`api_key_id`, `project_id`, `user_id`, `model`, `batch`, `service_tier`, `api_source`, `completion_window`).
  * Re-verified 2026-12-18: `limit` is capped at 31 for `bucket_width=1d`, 168 for `1h` and 1440 for `1m`; a larger value returns `400` stating those maxima. Walking a year of `1d` buckets with `limit=31` took 12 pages and returned 366 buckets.
  * History is limited to one year: an older `start_time` returns `400` naming the earliest supported date (UTC).
  * With `group_by=api_key_id`, every row carried a non-null `api_key_id`. Over a full year, not every usage `api_key_id` matched a key from the project listings (all statuses, archived projects included, plus the Admin key list); 3 of 9 did not. The cause was not determined (keys in archived projects, whose keys cannot be listed, or deleted keys, are the likely ones).
  * The sibling endpoints `/usage/{embeddings,images,moderations,audio_speeches,audio_transcriptions,vector_stores,code_interpreter_sessions}` all returned `200` with the same page envelope. They had no rows in the window probed, so their result fields are still unobserved. `file_search_calls` and `web_search_calls` were not probed.
  * Both `group_by=api_key_id` and `group_by[]=api_key_id` returned `200`; an invalid `group_by` value returned `400` (`Invalid group_by value: ...`). `api_key_id` (`key_...`) joined keys from `/projects/{project_id}/api_keys?status=all` (and matched historical keys that were inactive).
* **`/costs`:**
  * Only `bucket_width=1d` is accepted: `1h` returns `400` (`Supported values are: '1d'`). The `limit` cap, paging and one-year history match usage. Fields not grouped by come back null, and `organization_name`, `project_name` and `user_email` are set on rows when present, so fixtures need placeholders.
  * **`group_by=api_key_id` is supported.** An invalid `group_by` value returned `400` listing all supported values: `'project_id'`, `'line_item'`, `'user_id'`, `'api_key_id'`, `'api_source'`, and `'completion_window'`.
  * Observed `organization.costs.result` fields: `amount` (`{value: float, currency: "usd"}` — lowercase `"usd"` and numeric USD float, not cents), `organization_id` (`org-...`), `organization_name`, `project_id`, `project_name`, `line_item`, `model`, `api_key_id`, `user_id`, `user_email`, `api_source`, `completion_window`, `quantity` (nullable float), `quantity_unit` (nullable string), `token_type` (nullable string). `api_key_id` joined `/projects/{project_id}/api_keys?status=all`.

### Audit logs (`GET /v1/organization/audit_logs`)

* Returned `200` on an organization with audit logging enabled (`object: "list"`, `data[]`, `first_id`, `last_id`, `has_more`). `effective_at[gte]=...` returned `200`.
* Observed `organization.audit_log` fields: `id` (`audit_log-...`), `object` (`organization.audit_log`), `type` (e.g., `api_key.created`, `login.succeeded`, `role.updated`, `role.bound_to_resource`), `effective_at` (Unix sec), `project` (`{id, name}`), `actor` (`type: "session"`, `session: {user: {id, email}, ip_address, ip_address_details: {asn, city, country, latitude, longitude, region, region_code}, user_agent, ja3, ja4}`), and an event-specific field (e.g., `api_key.created: {id, data: {scopes[]}}`).
* **Pagination direction (`before` vs. `after`):** Events are returned newest-first (descending `effective_at`). Passing `after=<last_id>` walked toward **newer** events (overlapping page 1), while `after=<first_id>` returned `0` newer items. Walking **older** pages requires **`before=<last_id>`** (verified returning disjoint older events). The [List Audit Logs reference](https://developers.openai.com/api/reference/resources/admin/subresources/organization/subresources/audit_logs/methods/list/) describes `after` as the next-page cursor and `before` as the previous-page cursor, so this is an observed discrepancy. Re-verified 2026-12-18: when paging with `before=<last_id>`, `has_more` turned `false` on the last page, and one more request past it returned `200` with an empty `data` and `has_more: false`. The collector can stop on `has_more: false` or an empty page.
* **Filters, volume and retention (live, 2026-12-18):** `event_types[]` and `effective_at[gte]` both filter as documented, and a filter matching nothing returns `200` with an empty `data`. `limit` accepts 100. In one org, `login.succeeded` was about 84% of events, so lifecycle collection should filter by `event_types[]`. Events reached back over two years. Events that come from a key or other non-session source carry `project` and `source` instead of `actor`. Payloads differ per type: `api_key.updated` has `changes_requested`, `invite.sent` has `data.email` and `data.role`, `role.*` events have role and resource IDs and `permissions`. `actor.session` carries emails, IP addresses, user agents and TLS fingerprints, so normalization should keep only what findings need.

### Scope & remaining gaps

* Read-only `GET` verification only: write-method (`POST`/`PATCH`/`DELETE`) `403` enforcement with a Read-Only Admin key was not tested.
* Not observed: configured `spend_limit` `200` payload (org, project, and per-key `spend_limit` were all unset/`null`), non-empty `/service_accounts` item fields, `/audit_logs` behavior when audit logging is disabled (logging was enabled in the org tried, and it cannot be switched off to test), result fields of the non-completions `/usage/*` endpoints, and OpenAI dashboard UI permission preset names, expiry limits, and post-creation editability.
