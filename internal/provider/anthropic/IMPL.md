# Anthropic client

[client.go](client.go) configures Console Admin authentication, reads organization and compliance settings, and pages the key inventory using `after_id`. [types.go](types.go) defines organization, key, actor, workspace, user, invite and rate-limit responses.

[org.go](org.go) reads workspace, principal, invite and rate-limit lists and maps them into the shared model. `ListContainers` includes the default workspace. [analytics.go](analytics.go) reads daily usage and cost buckets with the analytics beta header. It follows page tokens and uses refresh lag to report how far the data can support a complete window. The app, rather than the client, decides whether that window supports a stale finding.

[client_test.go](client_test.go) uses the [fake server](../../testanthropic/IMPL.md) for paging and analytics cases. See [Architecture](../../../ARCHITECTURE.md).
