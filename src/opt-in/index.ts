/**
 * Opt-in guardrails: shipped in this package, and off unless a consumer turns them on.
 *
 * A guardrail belongs here when what it holds is ordinary work for some users, so that turning it on
 * for everyone would interrupt them. Each has a pack id as its `category`, but it is not in that
 * pack's list, so `RULES`, `RULES_BY_PACK`, `rulesForPack` and `getRule` do not include it.
 */

import type { Rule } from "../schema.js";
import { acMcpAgentSession } from "./ac-mcp-agent-session.js";

/** The opt-in guardrails. */
export const rules: readonly Rule[] = [acMcpAgentSession];
