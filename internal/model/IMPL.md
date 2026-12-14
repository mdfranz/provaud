# Model implementation

[model.go](model.go) defines the JSON contract for normalized results. `Key` carries provider-neutral inventory and last-use provenance. `AuditedKey` adds findings. `Report` combines those records with containers, principals, invites, spend controls, posture, usage, coverage and any snapshot diff. `MultiReport` holds one `TargetResult` per selected target.

Use the normalized status constants and `Severity.Rank` for ordering. Keep optional fields distinguishable from zero when zero is meaningful, and keep the persisted `SnapshotKey` projection separate from `Key`. `Coverage` also carries known omissions on otherwise successful reports. There are no package tests. App, CLI and store tests exercise these types. See [Architecture](../../ARCHITECTURE.md).
