# Config implementation

[config.go](config.go) owns `Target`, JSON loading, implicit targets, selector resolution and default config and snapshot directories. `Load` validates provider names, unique target names and secret references. `LoadOrImplicit` falls back to built-in targets when no default config exists. `Select` prefers an exact configured target name, then selects by provider. `Target.Credential` resolves a named role only when the collector needs it. The implicit OpenAI target also carries a `safety` role (`OPENAI_SAFETY_KEY`), resolved only by a safety case lookup.

Target names become snapshot directory names, so preserve safe path segment validation. Relative XDG directory values are ignored. [config_test.go](config_test.go) covers loading, validation and selection. See [Architecture](../../ARCHITECTURE.md).
