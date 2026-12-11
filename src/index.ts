/**
 * Memwyre Plugin for OpenClaw (>= 2026.3.24-beta.2 / 2026.5.12 SDK)
 *
 * Provides:
 *   - Tools: save_memory, search_memwyre, memwyre_context, memwyre_inbox
 *   - Hooks: before_prompt_build (returns prependContext), agent_end & session_end (delta capture + redaction)
 */

import {
    createHash,
} from "node:crypto";
import {
    existsSync,
    mkdirSync,
    readdirSync,
    readFileSync,
    statSync,
    writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import {
    buildJsonPluginConfigSchema,
    definePluginEntry,
    type OpenClawPluginApi,
} from "openclaw/plugin-sdk/plugin-entry";

interface MemwyrePluginConfig {
    apiKey?: string;
    hostUrl?: string;
    workspaceName?: string;
    autoRecall?: boolean;
    autoCapture?: boolean;
}

const DEFAULT_API_URL = "https://api.memwyre.tech";
const CAPTURE_STATE_DIR = path.join(os.homedir(), ".memwyre", "capture-state");

const configJsonSchema = {
    type: "object",
    properties: {
        apiKey: {
            type: "string",
            description: "Your Memwyre API Key (starts with bv_sk_ or mw_sk_).",
        },
        hostUrl: {
            type: "string",
            description: "Memwyre API base URL",
            default: DEFAULT_API_URL,
        },
        workspaceName: {
            type: "string",
            description: "Optional explicit workspace name override",
        },
        autoRecall: {
            type: "boolean",
            description: "Automatically inject Memwyre context in before_prompt_build",
            default: true,
        },
        autoCapture: {
            type: "boolean",
            description: "Automatically capture redacted conversation deltas in agent_end/session_end",
            default: true,
        },
    },
    additionalProperties: false,
} as const;

function normalizeApiUrl(rawUrl?: string): string {
    return (
        String(rawUrl || DEFAULT_API_URL)
            .trim()
            .replace(/\/+$/, "")
            .replace(/\/api\/v1$/, "") || DEFAULT_API_URL
    );
}

function readLocalCredentials(): { apiKey?: string; apiUrl?: string } {
    try {
        const credsPath = path.join(os.homedir(), ".memwyre", "credentials.json");
        if (existsSync(credsPath)) {
            const parsed = JSON.parse(readFileSync(credsPath, "utf8")) as Record<string, unknown>;
            return {
                apiKey: typeof parsed.apiKey === "string" ? parsed.apiKey : (typeof parsed.api_key === "string" ? parsed.api_key : undefined),
                apiUrl: typeof parsed.apiUrl === "string" ? parsed.apiUrl : (typeof parsed.hostUrl === "string" ? parsed.hostUrl : undefined),
            };
        }
    } catch {
        // ignore invalid local credentials file
    }
    return {};
}

function resolveSettings(pluginConfig?: unknown, workspaceDir?: string) {
    const cfg = (pluginConfig || {}) as MemwyrePluginConfig;
    const localCreds = readLocalCredentials();
    const apiKey = (cfg.apiKey || process.env.MEMWYRE_API_KEY || localCreds.apiKey || "").trim();
    const hostUrl = normalizeApiUrl(cfg.hostUrl || process.env.MEMWYRE_API_URL || localCreds.apiUrl || DEFAULT_API_URL);
    const dir = workspaceDir || process.cwd();
    const baseName = path.basename(dir);
    const workspaceName = (cfg.workspaceName || (baseName && baseName !== "/" && baseName !== "\\" ? baseName : "default")).trim();
    return {
        apiKey,
        hostUrl,
        workspaceName,
        cwd: dir,
        autoRecall: cfg.autoRecall !== false,
        autoCapture: cfg.autoCapture !== false,
    };
}

function toolResult(text: string) {
    return {
        content: [{ type: "text" as const, text }],
        details: {},
    };
}

function sanitize(raw: string): string {
    return raw
        .replace(/"role"\s*:/gi, '"_role":')
        .replace(/"reasoning"\s*:/gi, '"_reasoning":')
        .replace(/"thought"\s*:/gi, '"_thought":')
        .replace(/"content"\s*:/gi, '"_content":');
}

function redactSecrets(text: string): string {
    return text
        .replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]")
        .replace(/\b(?:bv|mw)_sk_[A-Za-z0-9_\-]{8,}\b/g, "[REDACTED_MEMWYRE_KEY]")
        .replace(/\bsk-(?:proj-|ant-api\d*-)?[A-Za-z0-9_\-]{16,}\b/g, "[REDACTED_API_KEY]")
        .replace(/\bgh[pousr]_[A-Za-z0-9_]{16,}\b/g, "[REDACTED_GITHUB_TOKEN]")
        .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]")
        .replace(/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]")
        .replace(/(Bearer\s+)[A-Za-z0-9._\-]{16,}/gi, "$1[REDACTED_TOKEN]")
        .replace(/((?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?)[A-Za-z0-9._\-/+]{10,}(["']?)/gi, "$1[REDACTED_SECRET]$2");
}

function extractMessageText(content: unknown): string {
    if (typeof content === "string") return content;
    if (Array.isArray(content)) {
        return content
            .map((part) => {
                if (typeof part === "string") return part;
                if (part && typeof part === "object" && "text" in part && typeof (part as { text?: unknown }).text === "string") {
                    return (part as { text: string }).text;
                }
                return "";
            })
            .filter(Boolean)
            .join("\n");
    }
    if (content && typeof content === "object" && "text" in content && typeof (content as { text?: unknown }).text === "string") {
        return (content as { text: string }).text;
    }
    return "";
}

function normalizeMessages(rawMessages: unknown[]): Array<{ role: string; content: string }> {
    const out: Array<{ role: string; content: string }> = [];
    for (const entry of rawMessages) {
        if (!entry || typeof entry !== "object") continue;
        const rec = entry as Record<string, unknown>;
        const nested = (rec.message && typeof rec.message === "object" ? rec.message : rec) as Record<string, unknown>;
        const role = String(nested.role || rec.type || "");
        if (role !== "user" && role !== "assistant") continue;
        const text = redactSecrets(extractMessageText(nested.content ?? rec.text ?? "").trim());
        if (text.length > 0) {
            out.push({ role, content: text });
        }
    }
    return out;
}

function getLatestOpenClawSessionMessages(): Array<{ role: string; content: string }> {
    try {
        const agentsDir = path.join(os.homedir(), ".openclaw", "agents");
        if (!existsSync(agentsDir)) return [];
        let latestFile = "";
        let latestMtime = 0;

        for (const agent of readdirSync(agentsDir)) {
            const sessionsDir = path.join(agentsDir, agent, "sessions");
            if (!existsSync(sessionsDir)) continue;
            for (const file of readdirSync(sessionsDir)) {
                if (!file.endsWith(".jsonl") || file.endsWith(".lock")) continue;
                const fullPath = path.join(sessionsDir, file);
                const mtime = statSync(fullPath).mtimeMs;
                if (mtime > latestMtime) {
                    latestMtime = mtime;
                    latestFile = fullPath;
                }
            }
        }

        if (!latestFile) return [];
        const lines = readFileSync(latestFile, "utf8").split("\n").filter((l) => l.trim().length > 0);
        const parsed = lines
            .map((line) => {
                try {
                    return JSON.parse(line);
                } catch {
                    return null;
                }
            })
            .filter(Boolean);
        return normalizeMessages(parsed);
    } catch {
        return [];
    }
}

function getStateFile(sessionId: string): string {
    const digest = createHash("sha256").update(sessionId).digest("hex").slice(0, 24);
    return path.join(CAPTURE_STATE_DIR, `${digest}.json`);
}

function readCapturedCount(sessionId: string): number {
    try {
        const file = getStateFile(sessionId);
        if (existsSync(file)) {
            const data = JSON.parse(readFileSync(file, "utf8")) as { capturedCount?: number };
            return typeof data.capturedCount === "number" ? data.capturedCount : 0;
        }
    } catch {
        // ignore
    }
    return 0;
}

function writeCapturedCount(sessionId: string, count: number): void {
    try {
        mkdirSync(CAPTURE_STATE_DIR, { recursive: true });
        writeFileSync(
            getStateFile(sessionId),
            JSON.stringify({ sessionId, capturedCount: count, updatedAt: new Date().toISOString() }),
            { mode: 0o600 },
        );
    } catch {
        // ignore
    }
}

function getPluginVersion(): string {
    try {
        const pkg = JSON.parse(
            readFileSync(new URL("../package.json", import.meta.url), "utf8"),
        ) as { version?: string };
        return pkg.version || "2.1.0";
    } catch {
        return "2.1.0";
    }
}

const memwyrePlugin = definePluginEntry({
    id: "openclaw-plugin",
    name: "Memwyre",
    description: "Persistent memory, semantic recall, and redacted session capture for OpenClaw, powered by Memwyre.",
    kind: "memory",
    configSchema: buildJsonPluginConfigSchema(configJsonSchema as unknown as Record<string, unknown>, {
        uiHints: {
            apiKey: { label: "API Key", placeholder: "bv_sk_... or mw_sk_...", sensitive: true },
            hostUrl: { label: "API URL", placeholder: DEFAULT_API_URL },
            workspaceName: { label: "Workspace Name", placeholder: "default" },
            autoRecall: { label: "Auto-Recall Context" },
            autoCapture: { label: "Auto-Capture Sessions" },
        },
    }),

    register(api: OpenClawPluginApi) {
        const baseSettings = resolveSettings(api.pluginConfig);

        const buildHeaders = (apiKey: string) => ({
            "Content-Type": "application/json",
            "X-Plugin-Source": "openclaw",
            ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
        });

        // 1. Tool: save_memory
        api.registerTool(
            {
                name: "save_memory",
                label: "Save Memory",
                description:
                    "Save a new permanent note, architectural decision, fact, or user preference into your Memwyre Vault.",
                parameters: {
                    type: "object",
                    properties: {
                        text: { type: "string", description: "The content of the memory to save." },
                        tags: {
                            type: "array",
                            items: { type: "string" },
                            description: "Optional tags to categorize the memory.",
                        },
                        workspace_name: {
                            type: "string",
                            description: "Optional workspace/project name (defaults to active OpenClaw workspace).",
                        },
                    },
                    required: ["text"],
                } as any,
                async execute(_id: string, params: Record<string, unknown>) {
                    const settings = resolveSettings(api.pluginConfig);
                    if (!settings.apiKey) {
                        return toolResult(
                            "Memwyre API key not configured. Set apiKey in OpenClaw plugin config or export MEMWYRE_API_KEY.",
                        );
                    }
                    const text = String(params.text || "").trim();
                    if (!text) return toolResult("Cannot save empty memory text.");
                    const tags = Array.isArray(params.tags) ? params.tags.map(String) : ["openclaw"];
                    const workspace = String(params.workspace_name || settings.workspaceName || "default");

                    try {
                        const res = await fetch(`${settings.hostUrl}/api/v1/llm/save_memory`, {
                            method: "POST",
                            headers: buildHeaders(settings.apiKey),
                            body: JSON.stringify({
                                content: redactSecrets(text),
                                tags,
                                source_llm: "openclaw",
                                model_name: "openclaw-agent",
                                workspace_name: workspace,
                            }),
                            signal: AbortSignal.timeout(10_000),
                        });
                        if (!res.ok) {
                            const errBody = await res.text();
                            return toolResult(`Failed to save memory (HTTP ${res.status}): ${errBody}`);
                        }
                        const data = (await res.json()) as { id?: string | number };
                        return toolResult(`Memory saved to Memwyre Vault (ID: ${data.id ?? "unknown"}, workspace: ${workspace}).`);
                    } catch (err) {
                        return toolResult(`Error connecting to Memwyre: ${err instanceof Error ? err.message : String(err)}`);
                    }
                },
            },
            { name: "save_memory" },
        );

        // 2. Tool: search_memwyre
        api.registerTool(
            {
                name: "search_memwyre",
                label: "Search Memwyre",
                description:
                    "Search the Memwyre Vault using semantic & fact retrieval for past architectural decisions, notes, and user context.",
                parameters: {
                    type: "object",
                    properties: {
                        query: { type: "string", description: "The search query to find relevant memories." },
                        limit: { type: "number", description: "Maximum number of results to return (default 5)." },
                        workspace_name: { type: "string", description: "Optional workspace name filter." },
                    },
                    required: ["query"],
                } as any,
                async execute(_id: string, params: Record<string, unknown>) {
                    const settings = resolveSettings(api.pluginConfig);
                    if (!settings.apiKey) {
                        return toolResult(
                            "Memwyre API key not configured. Set apiKey in OpenClaw plugin config or export MEMWYRE_API_KEY.",
                        );
                    }
                    const query = String(params.query || "").trim();
                    const topK = typeof params.limit === "number" ? params.limit : 5;
                    const workspace = String(params.workspace_name || settings.workspaceName || "default");

                    try {
                        const res = await fetch(`${settings.hostUrl}/api/v1/retrieval/search`, {
                            method: "POST",
                            headers: buildHeaders(settings.apiKey),
                            body: JSON.stringify({
                                query,
                                top_k: topK,
                                workspace_name: workspace,
                            }),
                            signal: AbortSignal.timeout(10_000),
                        });
                        if (!res.ok) {
                            const errBody = await res.text();
                            return toolResult(`Failed to search Memwyre (HTTP ${res.status}): ${errBody}`);
                        }
                        const raw = await res.json();
                        const hits = Array.isArray(raw)
                            ? raw
                            : Array.isArray((raw as { results?: unknown[] }).results)
                              ? (raw as { results: unknown[] }).results
                              : [];
                        if (hits.length === 0) {
                            return toolResult(`No matching memories found in Memwyre workspace '${workspace}'.`);
                        }
                        const formatted = hits
                            .slice(0, topK)
                            .map((item, idx) => {
                                const rec = item as Record<string, unknown>;
                                const text = sanitize(String(rec.text || rec.content || ""));
                                return `${idx + 1}. ${text}`;
                            })
                            .join("\n\n");
                        return toolResult(formatted);
                    } catch (err) {
                        return toolResult(`Error searching Memwyre: ${err instanceof Error ? err.message : String(err)}`);
                    }
                },
            },
            { name: "search_memwyre" },
        );

        // 3. Tool: memwyre_context
        api.registerTool(
            {
                name: "memwyre_context",
                label: "Memwyre Workspace Context",
                description: "Load recent memories and active truth facts for a Memwyre project workspace.",
                parameters: {
                    type: "object",
                    properties: {
                        workspace_name: { type: "string", description: "Workspace/project name." },
                        query: { type: "string", description: "Optional query to focus context." },
                    },
                } as any,
                async execute(_id: string, params: Record<string, unknown>) {
                    const settings = resolveSettings(api.pluginConfig);
                    if (!settings.apiKey) {
                        return toolResult("Memwyre API key not configured.");
                    }
                    const workspace = String(params.workspace_name || settings.workspaceName || "default");
                    const qs = new URLSearchParams({ project: workspace, limit: "10" });
                    if (typeof params.query === "string" && params.query.trim()) {
                        qs.set("query", params.query.trim());
                    }
                    try {
                        const res = await fetch(`${settings.hostUrl}/api/v1/plugin/context?${qs.toString()}`, {
                            headers: buildHeaders(settings.apiKey),
                            signal: AbortSignal.timeout(8_000),
                        });
                        if (!res.ok) return toolResult(`Failed to load context (HTTP ${res.status}).`);
                        const data = (await res.json()) as {
                            memories?: Array<{ content: string }>;
                            facts?: Array<{ content: string }>;
                        };
                        const lines: string[] = [];
                        for (const f of data.facts || []) lines.push(`[Fact] ${sanitize(f.content)}`);
                        for (const m of data.memories || []) lines.push(`[Memory] ${sanitize(m.content)}`);
                        return toolResult(lines.length > 0 ? lines.join("\n") : `No context stored yet for '${workspace}'.`);
                    } catch (err) {
                        return toolResult(`Error loading Memwyre context: ${err instanceof Error ? err.message : String(err)}`);
                    }
                },
            },
            { name: "memwyre_context" },
        );

        // 4. Tool: memwyre_inbox
        api.registerTool(
            {
                name: "memwyre_inbox",
                label: "Memwyre Inbox",
                description: "List pending unapproved memories waiting in your Memwyre Inbox.",
                parameters: {
                    type: "object",
                    properties: {
                        limit: { type: "number", description: "Max items to display (default 10)." },
                    },
                } as any,
                async execute(_id: string, params: Record<string, unknown>) {
                    const settings = resolveSettings(api.pluginConfig);
                    if (!settings.apiKey) return toolResult("Memwyre API key not configured.");
                    const limit = typeof params.limit === "number" ? params.limit : 10;
                    try {
                        const res = await fetch(`${settings.hostUrl}/api/v1/inbox/?limit=${encodeURIComponent(String(limit))}`, {
                            headers: buildHeaders(settings.apiKey),
                            signal: AbortSignal.timeout(8_000),
                        });
                        if (!res.ok) return toolResult(`Failed to load Inbox (HTTP ${res.status}).`);
                        const items = (await res.json()) as Array<{ id: number; title?: string; content: string }>;
                        if (!Array.isArray(items) || items.length === 0) {
                            return toolResult("Your Memwyre Inbox is empty.");
                        }
                        return toolResult(
                            items
                                .slice(0, limit)
                                .map((it) => `#${it.id} ${it.title ? `**${sanitize(it.title)}**: ` : ""}${sanitize(it.content)}`)
                                .join("\n\n"),
                        );
                    } catch (err) {
                        return toolResult(`Error loading Inbox: ${err instanceof Error ? err.message : String(err)}`);
                    }
                },
            },
            { name: "memwyre_inbox" },
        );

        // Only attach runtime lifecycle hooks and perform startup logging in full mode
        if (api.registrationMode !== "full") {
            return;
        }

        // Lifecycle Hook 1: before_prompt_build -> return { prependContext }
        api.on("before_prompt_build", async (event, ctx) => {
            const settings = resolveSettings(api.pluginConfig, ctx?.workspaceDir);
            if (!settings.autoRecall || !settings.apiKey) return;

            const qs = new URLSearchParams({ project: settings.workspaceName, limit: "8" });
            const promptText = typeof event?.prompt === "string" ? event.prompt.trim() : "";
            if (promptText.length >= 12) {
                qs.set("query", promptText.slice(0, 400));
            }

            try {
                const res = await fetch(`${settings.hostUrl}/api/v1/plugin/context?${qs.toString()}`, {
                    headers: buildHeaders(settings.apiKey),
                    signal: AbortSignal.timeout(4_500),
                });
                if (!res.ok) return;
                const data = (await res.json()) as {
                    memories?: Array<{ content: string }>;
                    facts?: Array<{ content: string }>;
                };
                const facts = Array.isArray(data.facts) ? data.facts : [];
                const memories = Array.isArray(data.memories) ? data.memories : [];
                if (facts.length === 0 && memories.length === 0) return;

                const parts: string[] = [`<memwyre-context workspace="${settings.workspaceName}">`];
                if (facts.length > 0) {
                    parts.push("### Active Project Facts");
                    for (const f of facts) parts.push(`- ${sanitize(f.content)}`);
                }
                if (memories.length > 0) {
                    parts.push("### Relevant Memwyre Memories");
                    for (const m of memories) parts.push(`- ${sanitize(m.content)}`);
                }
                parts.push("</memwyre-context>");

                return { prependContext: parts.join("\n") };
            } catch (err) {
                api.logger.warn(`[Memwyre] before_prompt_build recall skipped: ${err instanceof Error ? err.message : String(err)}`);
                return;
            }
        });

        // Lifecycle Hook 2: agent_end & session_end -> redacted delta transcript capture
        const handleCapture = async (event: unknown, ctx: { sessionId?: string; workspaceDir?: string } | undefined) => {
            const settings = resolveSettings(api.pluginConfig, ctx?.workspaceDir);
            if (!settings.autoCapture || !settings.apiKey) return;

            const ev = (event && typeof event === "object" ? event : {}) as Record<string, unknown>;
            let rawMessages: unknown[] = Array.isArray(ev.messages)
                ? ev.messages
                : Array.isArray(ev.transcript)
                  ? ev.transcript
                  : [];

            if (rawMessages.length === 0 && typeof ev.sessionFile === "string" && existsSync(ev.sessionFile)) {
                try {
                    rawMessages = readFileSync(ev.sessionFile, "utf8")
                        .split("\n")
                        .filter((l) => l.trim().length > 0)
                        .map((l) => JSON.parse(l));
                } catch {
                    rawMessages = [];
                }
            }

            let transcript = normalizeMessages(rawMessages);
            if (transcript.length === 0) {
                transcript = getLatestOpenClawSessionMessages();
            }
            if (transcript.length === 0) return;

            const sessionId = String(ctx?.sessionId || ev.sessionId || ev.session_id || `openclaw_${Date.now()}`);
            const prevCount = readCapturedCount(sessionId);
            const delta = transcript.slice(prevCount);
            if (delta.length === 0) return;

            try {
                const res = await fetch(`${settings.hostUrl}/api/v1/plugin/capture`, {
                    method: "POST",
                    headers: buildHeaders(settings.apiKey),
                    body: JSON.stringify({
                        session_id: sessionId,
                        project_name: settings.workspaceName,
                        cwd: settings.cwd,
                        source: "openclaw",
                        transcript: delta,
                    }),
                    signal: AbortSignal.timeout(6_000),
                });
                if (res.ok) {
                    writeCapturedCount(sessionId, transcript.length);
                    api.logger.info(
                        `[Memwyre] Captured ${delta.length} redacted message(s) for workspace '${settings.workspaceName}'`,
                    );
                }
            } catch (err) {
                api.logger.warn(`[Memwyre] Session capture failed: ${err instanceof Error ? err.message : String(err)}`);
            }
        };

        api.on("agent_end", async (event, ctx) => {
            await handleCapture(event, ctx);
        });
        api.on("session_end", async (event, ctx) => {
            await handleCapture(event, ctx);
        });

        api.logger.info(
            `[Memwyre] plugin v${getPluginVersion()} ready (workspace: '${baseSettings.workspaceName}', host: ${baseSettings.hostUrl})`,
        );
    },
});

export default memwyrePlugin;
