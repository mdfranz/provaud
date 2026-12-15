# OpenAI client

[client.go](client.go) uses Admin bearer authentication and pages lists with `last_id` and `after`. `list` rejects missing envelope fields, duplicate or empty IDs and a stalled cursor. `Projects` requests archived projects too. `ProjectKeys` requests all retained statuses and owner-access states. `AdminKeys` also receives project-shaped rows, which the app deduplicates. `Users` and `ServiceAccounts` supply owner identities.

[safety.go](safety.go) is a separate `SafetyClient` for `GET /v1/safety/cases/{id}`. It needs a restricted key with Safety: Read and refuses an Admin key before sending it, since OpenAI answers that with a 403. `ValidCaseID` bounds the ID to 128 printable characters without a slash.

[types.go](types.go) defines the wire records. [containers.go](containers.go) converts projects already collected by the app and also implements `ListContainers`. `Project.Archived` accepts either archive status or timestamp, so an archived project with no date is still recognized. Leave the default flag unset because the provider listing cannot identify the default project.

[client_test.go](client_test.go) uses the [fake server](../../testopenai/IMPL.md). See [Architecture](../../../ARCHITECTURE.md).
