# Internal implementation

The CLI coordinates config, logging, and state for each run. The app collects data for each target, then returns normalized reports for the CLI to format.

| Area | Implementation guides |
| --- | --- |
| Command handling and audit logic | [cli](cli/IMPL.md), [tui](tui/IMPL.md), [app](app/IMPL.md), [model](model/IMPL.md) |
| Configuration and input | [config](config/IMPL.md), [secrets](secrets/IMPL.md), [sanitize](sanitize/IMPL.md) |
| Provider access | [shared HTTP and capabilities](provider/IMPL.md), [Anthropic](provider/anthropic/IMPL.md), [OpenAI](provider/openai/IMPL.md), [OpenRouter](provider/openrouter/IMPL.md) |
| Local records | [logging](logging/IMPL.md), [store](store/IMPL.md) |
| Fake providers | [testanthropic](testanthropic/IMPL.md), [testopenai](testopenai/IMPL.md), [testrouter](testrouter/IMPL.md) |

See [Architecture](../ARCHITECTURE.md) for the command flow and boundaries shared across packages.
