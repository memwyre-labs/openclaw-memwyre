/**
 * Memwyre Plugin for OpenClaw (>= 2026.3.24-beta.2 / 2026.5.12 SDK)
 *
 * Provides:
 *   - Tools: save_memory, search_memwyre, memwyre_context, memwyre_inbox
 *   - Hooks: before_prompt_build (returns untrusted-bounded prependContext),
 *            agent_end & session_end (current-session delta capture + redaction)
 */
declare const memwyrePlugin: {
    id: string;
    name: string;
    description: string;
    configSchema: import("openclaw/plugin-sdk/plugin-entry").OpenClawPluginConfigSchema;
    register: NonNullable<import("openclaw/plugin-sdk/plugin-entry").OpenClawPluginDefinition["register"]>;
} & Pick<import("openclaw/plugin-sdk/plugin-entry").OpenClawPluginDefinition, "kind" | "reload" | "nodeHostCommands" | "securityAuditCollectors">;
export default memwyrePlugin;
