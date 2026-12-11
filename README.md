# Memwyre Plugin for OpenClaw (`@memwyre/openclaw-plugin`)

Official OpenClaw (`>= 2026.3.24-beta.2` / `2026.5.12`) persistent memory plugin powered by **Memwyre**.

## Capabilities (v2.1.0)
- **`kind: "memory"` + `contracts.tools` + `activation.onStartup`**: First-class OpenClaw 2026 SDK manifest and `definePluginEntry` registration with `api.registrationMode === "full"` hook guarding.
- **Agent Tools**: `save_memory`, `search_memwyre`, `memwyre_context`, `memwyre_inbox`.
- **Lifecycle Hooks**:
  - `before_prompt_build`: Injects active workspace facts & memories cleanly via `{ prependContext }`.
  - `agent_end` / `session_end`: Incrementally captures redacted conversation deltas (`source: "openclaw"`).

## Installation & Configuration
```bash
openclaw plugins install @memwyre/openclaw-plugin
```
Set `MEMWYRE_API_KEY` or configure `plugins.entries.openclaw-plugin.config` (`apiKey`, optional `hostUrl` defaulting to `https://api.memwyre.tech`).
