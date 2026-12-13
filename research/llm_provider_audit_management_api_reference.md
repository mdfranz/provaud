# LLM Provider Audit & Management API Reference

A technical reference for querying control-plane, key inventory, usage, and audit endpoints across **OpenAI**, **Anthropic**, and **OpenRouter** using least-privilege, read-only administrative credentials.

---

## 1. Read-Only Credentials & Required Permissions

All three providers separate **management/compliance credentials** from standard inference keys. Management keys cannot execute model completions, reducing blast radius during automated auditing.

### OpenAI
* **Credential Type:** Admin API Key (`sk-admin-...`)
* **Creation Path:** OpenAI Platform Dashboard → *Organization Settings → Admin Keys* (requires Organization Owner or Admin role).
* **Read-Only Configuration:**
  * Select the **Read only** preset during creation, **or** select **Custom** and grant `Read` access only to:
    * `Organization` / `Projects` / `Users`
    * `API Keys`
    * `Usage` / `Costs`
    * `Audit Logs`
  * Set an explicit expiration (1–365 days) rather than `Never`.
* **Operational Notes:**
  * Permissions can be edited after creation, though expiration dates are fixed.
  * Audit logs must be enabled once in Organization Settings; historical events prior to activation are not backfilled.

### Anthropic
* **Credential Type:** Compliance Access Key (`sk-ant-api01-...`) or scoped Admin Key (`sk-ant-admin01-...`)
* **Creation Path:** `claude.ai` / Anthropic Console → *Organization Settings → Compliance / Admin Keys* (requires Organization Owner).
* **Read-Only Configuration:**
  * Create a **Compliance Access Key** and select **only `read:*` scopes** (leave all `write:*` and `delete:*` scopes unchecked):
    * `read:compliance_activities` — Control-plane audit & activity feed
    * `read:compliance_org_data` — Workspaces, org settings, and key/member inventory
    * `read:analytics` — Token usage and cost analytics
    * `read:spend_limits` — Workspace and org spend limits
  * *(Optional)* Omit `read:compliance_user_data` if you strictly want organization-level metadata without user session records.
* **Operational Notes:**
  * Scopes are **immutable once created**; modifying scopes requires issuing a new key and revoking the old one.
  * Querying the Compliance API itself emits a `compliance_api_accessed` audit event.
  * For legacy Admin API endpoints (`/v1/organizations/*`), an Admin key (`sk-ant-admin01-...`) is required.

### OpenRouter
* **Credential Type:** Management API Key (`sk-or-v1-...` configured as a Management key)
* **Creation Path:** OpenRouter Dashboard → *Organization / Workspace Settings → Management Keys*.
* **Read-Only Configuration:**
  * Choose **Organization-scoped** (for full org visibility) or **Workspace-scoped** (sandboxed to a single workspace).
  * Set Access Level to **Read Only**, **or** use **Custom** with explicit `Read Only` grants on:
    * `Keys` (Read Only)
    * `Workspaces & Budgets` (Read Only)
    * `Organization Settings & Members` (Read Only)
    * `Activity` (Read Only — *must be explicitly enabled if using Custom permissions*)
    * `Analytics` (Read Only)
* **Operational Notes:**
  * Access levels and scopes are **fixed at creation**.
  * Standard `/api/v1/keys` listings do not return Management API keys or OAuth-provisioned keys.

---

## 2. Available Management & Audit APIs by Provider

### OpenAI (`https://api.openai.com/v1/organization`)

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **Control-Plane Audit** | `GET /v1/organization/audit_logs` | Immutable stream of ~149 control-plane event types (`api_key.created`, `api_key.deleted`, `user.added`, `project.updated`, etc.). Supports `event_types[]`, `actor_ids[]`, `project_ids[]`, `effective_at[gte/lte]`, and `after` cursor. |
| **Organization & Users** | `GET /v1/organization/users`<br>`GET /v1/organization/invites`<br>`GET /v1/organization/admin_api_keys` | Lists org members, roles, pending invites, and active Admin API keys. |
| **Projects & Rate Limits** | `GET /v1/organization/projects`<br>`GET /v1/organization/projects/{project_id}/rate_limits` | Enumerates active/archived projects and per-project model RPM/TPM limits. |
| **API Key Inventory** | `GET /v1/organization/projects/{project_id}/api_keys`<br>`GET /v1/organization/projects/{project_id}/service_accounts` | Lists user-owned and service-account API keys per project, including `redacted_value`, `created_at`, `last_used_at`, and owner metadata. |
| **Usage Telemetry** | `GET /v1/organization/usage/completions`<br>`GET /v1/organization/usage/embeddings`<br>`GET /v1/organization/usage/images`<br>`GET /v1/organization/usage/audio_speeches`<br>`GET /v1/organization/usage/audio_transcriptions` | Time-bucketed (`1m`, `1h`, `1d`) token/request metrics. Supports `group_by=["project_id","user_id","api_key_id","model"]`. |
| **Cost Telemetry** | `GET /v1/organization/costs` | Daily (`1d`) USD spend broken down by `project_id` and `line_item`. |

---

### Anthropic (`https://api.anthropic.com/v1/organizations`)

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **Control-Plane Audit** | **Compliance API Activity Feed**<br>*(via `read:compliance_activities`)* | Structured audit events for sign-ins, API key creation/updates, workspace member changes, and org setting edits, including `actor`, IP address, and user agent. |
| **Organization & Users** | `GET /v1/organizations/me`<br>`GET /v1/organizations/users`<br>`GET /v1/organizations/invites` | Organization metadata, member directory, roles, and pending invitations. |
| **Workspaces & Limits** | `GET /v1/organizations/workspaces`<br>`GET /v1/organizations/workspaces/{workspace_id}/rate_limits` | Lists workspaces and workspace-level rate-limit overrides. *(Note: Default Workspace has `workspace_id: null` in legacy reports.)* |
| **API Key Inventory** | `GET /v1/organizations/api_keys` | Org-wide list of API keys returning `id`, `name`, `partial_key_hint`, `status`, `workspace_id`, `created_by`, and `created_at`. |
| **Usage & Cost (Beta)** | `GET /v1/organizations/analytics/usage`<br>`GET /v1/organizations/analytics/cost` | Requires header `anthropic-beta: analytics-usage-cost-2026-08-24`. Supports grouping USD cost and token usage directly by `api_key_id`, `workspace_id`, `model`, and `actor`. |
| **Usage & Cost (Legacy)** | `GET /v1/organizations/usage_report/messages`<br>`GET /v1/organizations/cost_report` | Token usage and daily USD cost grouped by `workspace_id` and `description`. |

---

### OpenRouter (`https://openrouter.ai/api/v1`)

| Category | Method & Endpoint | Purpose & Key Query Parameters |
| :--- | :--- | :--- |
| **API Key Inventory** | `GET /api/v1/keys`<br>`GET /api/v1/keys/{hash}`<br>`GET /api/v1/auth/key` | Paginated (`offset`, max 100) key listing supporting `workspace_id`, `include_disabled`, `include_expired`, `tag`, and `creator_user_id`. Exposes `limit`, `limit_reset`, `expires_at`, `usage`, `byok_usage`, `include_byok_in_limit`, and `last_used_at`. |
| **Workspaces & Budgets** | `GET /api/v1/workspaces`<br>`GET /api/v1/workspaces/{workspace_ref}/budgets` | Enumerates workspaces and configured spend budgets. |
| **Org Governance** | `GET /api/v1/organization/settings`<br>`GET /api/v1/organization/members` | Org-level security policies, SSO/SCIM settings, and member roles (requires org-scoped Management key). |
| **Credits & Burn Rate** | `GET /api/v1/credits` | Returns `total_credits` and `total_usage` for prepaid balance and burn-rate tracking. |
| **Activity & Analytics** | `GET /api/v1/activity`<br>`POST /api/v1/analytics/query` | Rolling 30-day daily spend, token counts, and request volume by model and upstream provider (`?date=YYYY-MM-DD`), plus custom analytics aggregations. |
| **Request Lookup** | `GET /api/v1/generation?id={generation_id}` | Granular per-request metadata including routed upstream provider, native token counts, latency, and exact cost. |

---

## 3. Common Data Model Across All Three Providers

When normalizing responses across OpenAI, Anthropic, and OpenRouter into a unified audit report or schema, the following entities and fields align cleanly across all three platforms.

### A. Cross-Provider Entity Mapping

| Normalized Entity | OpenAI Equivalent | Anthropic Equivalent | OpenRouter Equivalent |
| :--- | :--- | :--- | :--- |
| **`organization`** | Organization (`org-...`) | Organization (`org_...`) | Organization |
| **`container`** | Project (`proj_...`) | Workspace (`wrkspc_...` / Default) | Workspace |
| **`principal`** | User (`user-...`) or Service Account (`sa_...`) | User (`user_...`) | Organization Member |
| **`api_key`** | Project / Service Account Key (`key_...`) | API Key (`apikey_...`) | Standard API Key (`hash`) |
| **`usage_bucket`** | `/usage/*` + `/costs` daily/hourly buckets | `/analytics/usage` + `/analytics/cost` buckets | `/activity` daily buckets + key `usage` |
| **`audit_event`** | `/organization/audit_logs` event | Compliance Activity Feed event | Synthesized from key metadata (`created_at`, `last_used_at`, `disabled`) |

---

### B. Common Normalized Fields

#### 1. Normalized API Key Record (`api_key`)
Every provider exposes enough metadata to build a unified key inventory and hygiene check:

| Normalized Field | OpenAI Source | Anthropic Source | OpenRouter Source | Audit Value |
| :--- | :--- | :--- | :--- | :--- |
| `provider` | `"openai"` | `"anthropic"` | `"openrouter"` | Vendor attribution |
| `key_id` | `id` | `id` | `hash` | Unique identifier |
| `name` | `name` | `name` | `name` / `label` | Human-readable label |
| `key_hint` | `redacted_value` | `partial_key_hint` | `label` (prefix/suffix) | Safe correlation with secret scanners |
| `container_id` | `project_id` | `workspace_id` | `workspace_id` | Isolation boundary |
| `owner_id` | `owner.user.id` / `owner.service_account.id` | `created_by.id` | `creator_user_id` | Accountability & offboarding checks |
| `status` | `status` (`active` / `inactive`) | `status` (`active` / `inactive` / `archived`) | `disabled` (boolean) | Active vs. revoked state |
| `created_at` | `created_at` (Unix epoch) | `created_at` (ISO-8601) | `created_at` (ISO-8601) | Key age calculation |
| `last_used_at` | `last_used_at` (Unix epoch / `null`) | *(Infer via `/analytics/usage` by `api_key_id`)* | `last_used_at` (ISO-8601 / `null`) | Stale / unused key detection |
| `expires_at` | `expires_at` (if configured) | *(Not supported on standard keys)* | `expires_at` (ISO-8601 / `null`) | Non-expiring key detection |
| `spend_limit_usd` | *(Enforced at Project budget level)* | *(Enforced at Workspace spend limit)* | `limit` + `limit_reset` | Unbounded spend exposure |

#### 2. Normalized Usage & Cost Record (`usage_cost_bucket`)
All three APIs support daily time-series aggregation (`YYYY-MM-DD`) across these shared dimensions:

* **`date` / `bucket_start`:** Daily UTC window start.
* **`provider`:** `openai` | `anthropic` | `openrouter`
* **`container_id`:** `project_id` (OpenAI) or `workspace_id` (Anthropic / OpenRouter)
* **`api_key_id`:** Supported natively in OpenAI `/usage/*`, Anthropic `/analytics/cost`, and OpenRouter `/keys`.
* **`model`:** Model identifier (e.g., `gpt-4.1`, `claude-sonnet-4-6`, `openai/gpt-4.1`).
* **`input_tokens`:** `input_tokens` (OpenAI/Anthropic) / `prompt_tokens` (OpenRouter).
* **`output_tokens`:** `output_tokens` (OpenAI/Anthropic) / `completion_tokens` (OpenRouter).
* **`cached_tokens`:** `input_cached_tokens` (OpenAI), `cache_read_input_tokens` (Anthropic), cached token breakdown (OpenRouter).
* **`request_count`:** Total API calls in the bucket.
* **`cost_usd`:** Total billed USD for the bucket.

#### 3. Normalized Member / Principal Record (`principal`)
* **`principal_id`:** `user-...` / `sa_...` (OpenAI), `user_...` (Anthropic), member ID (OpenRouter)
* **`email`:** Member email address (for human principals)
* **`role`:** Normalized access tier (`owner` / `admin` / `developer` / `member`)
* **`status`:** `active` vs. `pending_invite`

---

## 4. High-Signal Cross-Provider Audit Checks

Using only the read-only endpoints above, an auditing tool can evaluate consistent posture rules across all three vendors:

1. **Stale / Dormant Keys:** Keys with `status == active` where `last_used_at` is `null` (never used) or older than $N$ days (e.g., 60 or 90 days).
2. **Orphaned Keys:** Keys whose `owner_id` / `creator_user_id` no longer appears in the active organization member list.
3. **Unbounded Spend Risk:**
   * OpenRouter keys where `limit == null` (or `include_byok_in_limit == false` when BYOK is configured).
   * Anthropic keys assigned to the **Default Workspace** (`workspace_id == null`), where workspace spend caps cannot be applied.
   * OpenAI projects with active keys but no configured monthly budget cap.
4. **Non-Expiring Credentials:** OpenRouter or OpenAI Admin/Service keys with `expires_at == null`.
5. **Audit Trail Blind Spots:**
   * OpenAI organizations where `GET /v1/organization/audit_logs` returns no records because audit logging has not been enabled.
   * Anthropic organizations without Compliance API Activity Feed activation.
6. **Over-Privileged Admin Keys:** Multiple active `sk-admin-...` keys in OpenAI or org-wide Management keys in OpenRouter where workspace-scoped keys would suffice.