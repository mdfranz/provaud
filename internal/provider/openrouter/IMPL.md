# OpenRouter client

[client.go](client.go) authenticates with a management key and uses the shared HTTP client. `Workspaces` and `Keys` use offset paging. `paginate` overlaps a row to detect list movement and confirms the end with an empty page. Counted lists also verify a stable total. `Workspaces` marks a later-page API failure so the app can restrict fallback to a first-page refusal.

`Workspace`, `WorkspaceMembers`, `OrgMembers`, and `WorkspaceBudgets` read settings, membership, people and budget count. [types.go](types.go) contains wire records. [client_test.go](client_test.go) covers paging guards and provider responses using the [fake server](../../testrouter/IMPL.md). See the [app guide](../../app/IMPL.md) for normalization and checks and [Architecture](../../../ARCHITECTURE.md) for coverage.
