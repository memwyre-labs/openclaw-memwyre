# Memwyre Plugin for OpenClaw (`@memwyre/openclaw-plugin`)

Official OpenClaw (`>= 2026.3.24-beta.2` / `2026.5.12`) persistent memory plugin powered by **Memwyre**.

## Capabilities (v2.1.2)
- **`kind: "memory"` + `contracts.tools` + `activation.onStartup`**: First-class OpenClaw 2026 SDK manifest and `definePluginEntry` registration with `api.registrationMode === "full"` hook guarding.
- **Agent Tools**: `save_memory`, `search_memwyre`, `memwyre_context`, `memwyre_inbox`.
- **Lifecycle Hooks**:
  - `before_prompt_build`: Injects active workspace facts & approved memories framed inside explicit untrusted-data boundaries via `{ prependContext }`, using redacted POST queries (`autoRecallQuery`) and zero prompt text in URLs.
  - `agent_end` / `session_end` (`autoCapture`, opt-in `false` by default): When enabled, incrementally captures redacted current-session user/assistant deltas to `hostUrl` (`source: "openclaw"`). Redaction applies structured field filtering + pattern matching as defense-in-depth; avoid including live secrets in prompts.

## Installation & Configuration
```bash
openclaw plugins install @memwyre/openclaw-plugin
```
Set `MEMWYRE_API_KEY` or configure `plugins.entries.openclaw-plugin.config` (`apiKey`, optional `hostUrl` defaulting to `https://api.memwyre.tech`).
