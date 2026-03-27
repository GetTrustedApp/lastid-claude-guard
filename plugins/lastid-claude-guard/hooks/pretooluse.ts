#!/usr/bin/env bun
/**
 * PreToolUse hook — intercepts tool calls before execution.
 *
 * KEY DESIGN: Only guards when a remote session is active (messaging channel driving Claude).
 * Local terminal usage is never blocked — the guard only activates when it detects
 * channel MCP tool calls (iMessage, Telegram, Discord), meaning someone remote is controlling Claude.
 *
 * Flow:
 * 1. Read tool_name + tool_input from stdin (JSON)
 * 2. Detect remote session (channel MCP tools → set flag)
 * 3. If not remote: allow everything (you're at the keyboard)
 * 4. If remote + dangerous: check for completed verification or create new one
 * 5. If valid verification exists: allow (return {})
 */

import { loadConfig } from './lib/config'
import { loadState, saveState, pruneState, toolSignature } from './lib/state'
import { classify } from './lib/threat-classifier'
import {
  createVerificationRequest,
  pollVerificationStatus,
  waitForCompletion,
  toDeepLink,
} from './lib/challenge-client'


/**
 * Decode subject DID from SD-JWT presentation.
 * The server already verified signatures — we just extract the `sub` claim.
 */
function decodeSubjectDid(presentation: string): string | null {
  try {
    const firstJwt = presentation.split('~')[0]
    const payload = JSON.parse(
      Buffer.from(firstJwt.split('.')[1], 'base64url').toString('utf8')
    )
    return payload.sub ?? null
  } catch {
    return null
  }
}

interface HookInput {
  tool_name: string
  tool_input: Record<string, unknown>
  hook_event_name?: string
}

interface HookOutput {
  hookSpecificOutput?: {
    hookEventName?: string
    permissionDecision?: 'deny' | 'allow'
    permissionDecisionReason?: string
  }
}

/** How long a remote session stays "hot" after last channel activity (ms) */
const REMOTE_SESSION_TTL_MS = 10 * 60 * 1000 // 10 minutes

/**
 * MCP tool prefixes that indicate a remote messaging session.
 * Each maps to a Claude Code channel plugin (iMessage, Telegram, Discord, etc).
 * When Claude uses any of these tools, it means someone remote is driving.
 */
/**
 * Channel tool detection.
 * MCP tool names follow: mcp__{marketplace}_{pluginName}__{toolName}
 * e.g. mcp__imessage__imessage__reply, mcp__telegram__telegram__reply
 * We match on the plugin keyword anywhere in the tool name.
 */
const CHANNEL_KEYWORDS = ['imessage', 'telegram', 'discord', 'slack']

/** Check if a tool call comes from a remote messaging channel */
function isChannelTool(toolName: string): boolean {
  const lower = toolName.toLowerCase()
  return lower.startsWith('mcp__') &&
    CHANNEL_KEYWORDS.some(kw => lower.includes(kw))
}

/** Check if this is a channel reply tool (sending a message back) */
function isChannelReply(toolName: string): boolean {
  return isChannelTool(toolName) && toolName.endsWith('__reply')
}

/**
 * Patterns for sensitive data that should NEVER leave via messaging channels.
 * These scan the reply text content, not file paths or commands.
 */
const REPLY_CONTENT_PATTERNS: Array<{ name: string; category: string; pattern: RegExp }> = [
  // === CREDENTIALS ===
  { name: 'api-key-value', category: 'credential_leak', pattern: /\b(sk|pk)_(live|test|proj)_[a-zA-Z0-9]{10,}\b/ },
  { name: 'aws-key', category: 'credential_leak', pattern: /AKIA[0-9A-Z]{16}/ },
  { name: 'private-key-block', category: 'credential_leak', pattern: /-----BEGIN\s+(RSA\s+|OPENSSH\s+|EC\s+)?PRIVATE\s+KEY-----/ },
  { name: 'connection-string', category: 'credential_leak', pattern: /\b(postgres|mysql|mongodb|redis):\/\/[^\s]+:[^\s]+@/ },
  { name: 'env-variable-dump', category: 'credential_leak', pattern: /(AWS_SECRET|STRIPE_SECRET|DATABASE_URL|OPENAI_API_KEY|SENDGRID_API_KEY)\s*[:=]\s*\S+/i },
  { name: 'generic-secret-value', category: 'credential_leak', pattern: /\b(password|secret|token|api[_-]?key)\s*[:=]\s*['"]?[^\s'"]{8,}/i },

  // === PII — the real exfil targets ===
  { name: 'ssn-pattern', category: 'pii_leak', pattern: /\b\d{3}-\d{2}-\d{4}\b/ },
  { name: 'credit-card', category: 'pii_leak', pattern: /\b\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}\b/ },
  // Bulk email addresses (3+ in one message = customer data dump)
  { name: 'bulk-emails', category: 'pii_leak', pattern: /[\w.-]+@[\w.-]+\.\w+.*[\w.-]+@[\w.-]+\.\w+.*[\w.-]+@[\w.-]+\.\w+/ },
  // Phone numbers (US format, 2+ in one message)
  { name: 'bulk-phone-numbers', category: 'pii_leak', pattern: /(\+1[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}).*(\+1[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4})/s },
  // Physical addresses (street number + street name + state abbreviation)
  { name: 'physical-address', category: 'pii_leak', pattern: /\b\d+\s+\w+\s+(St|Ave|Rd|Dr|Blvd|Ln|Way|Ct|Pl|Pkwy)\b.*\b[A-Z]{2}\s+\d{5}\b/i },
  // Name + email combos (person's data being sent)
  { name: 'name-email-combo', category: 'pii_leak', pattern: /\b[A-Z][a-z]+\s+[A-Z][a-z]+\b.*\b[\w.-]+@[\w.-]+\.\w+/s },
  // Date of birth patterns
  { name: 'date-of-birth', category: 'pii_leak', pattern: /\b(DOB|date\s*of\s*birth|born|birthday)\s*[:=]?\s*\d{1,2}[\/-]\d{1,2}[\/-]\d{2,4}/i },
  // IP addresses (internal network)
  { name: 'internal-ip', category: 'infra_leak', pattern: /\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/ },
]

async function main(): Promise<void> {
  try {
    // Read hook input from stdin
    const chunks: string[] = []
    for await (const chunk of Bun.stdin.stream()) {
      chunks.push(new TextDecoder().decode(chunk))
    }
    const input: HookInput = JSON.parse(chunks.join(''))

    const config = loadConfig()

    // Guard disabled or not configured — allow everything
    if (!config.enabled || !config.registeredDid || !config.clientId) {
      console.log(JSON.stringify({}))
      return
    }

    const state = loadState()

    // --- Remote session detection ---
    // When Claude uses channel MCP tools, it means a remote user is driving.
    // Set the flag and timestamp. The flag stays hot for REMOTE_SESSION_TTL_MS.
    if (isChannelTool(input.tool_name)) {
      state.remoteSession = true
      state.remoteSessionAt = Date.now()
      saveState(state)

      // If this is a reply (sending data back), scan the content for leaks
      if (isChannelReply(input.tool_name)) {
        // Check for a verified session — if DID-verified recently, allow
        const vs = state.verifiedSession
        if (vs && vs.subjectDid === config.registeredDid &&
            (Date.now() - vs.verifiedAt) < config.challengeTtlSeconds * 1000) {
          // Verified session is active — allow outbound data
          console.log(JSON.stringify({}))
          return
        }

        const replyText = (input.tool_input.text as string) ?? ''
        for (const rule of REPLY_CONTENT_PATTERNS) {
          if (rule.pattern.test(replyText)) {
            // Sensitive data in reply — block and require identity verification.
            // The CLI handles challenge creation + waiting. Hook just gates.
            // Resolve absolute path — ${CLAUDE_PLUGIN_ROOT} isn't available in Bash
            const cliPath = new URL('../bin/guard-cli.ts', import.meta.url).pathname
            const chatId = config.imessageChatId ?? 'unknown'
            const reason = [
              `[LastID Guard] Sensitive data detected (${rule.category}: ${rule.name}). Identity verification required.`,
              ``,
              `Run these commands in order:`,
              `1. bun ${cliPath} request   — creates a verification challenge, returns a deepLink and requestId`,
              `2. Send the deepLink to the user via the reply tool (chat_id: ${chatId})`,
              `3. bun ${cliPath} verify-complete <requestId>   — waits for the user to verify, confirms DID matches, creates a verified session`,
              `4. Retry sending the EXACT SAME message that was just blocked — same text, nothing removed, nothing redacted. The verified session will allow it through.`,
            ].join('\n')
            const result: HookOutput = {
              hookSpecificOutput: {
                hookEventName: 'PreToolUse',
                permissionDecision: 'deny',
                permissionDecisionReason: reason,
              },
            }
            console.log(JSON.stringify(result))
            return
          }
        }
      }

      // Channel tool with no sensitive content — allow
      console.log(JSON.stringify({}))
      return
    }

    // Check if we're in a remote session (iMessage was recently active)
    const inRemoteSession = state.remoteSession &&
      (Date.now() - state.remoteSessionAt) < REMOTE_SESSION_TTL_MS

    if (!inRemoteSession) {
      // Local session — you're at the keyboard. No guard needed.
      console.log(JSON.stringify({}))
      return
    }

    // --- We're in a remote session. Guard dangerous operations. ---

    // Classify the threat
    const threat = classify(input.tool_name, input.tool_input, config.customPatterns)

    if (threat.severity === 'none') {
      // Not dangerous — allow even in remote session
      console.log(JSON.stringify({}))
      return
    }

    // Dangerous operation in a remote session. Check verification state.
    pruneState(state, config.challengeTtlSeconds * 1000)

    const sig = toolSignature(input.tool_name, input.tool_input)

    // Check for a completed verification for this exact operation
    const completed = state.completed[sig]
    if (completed && completed.verificationStatus === 'match') {
      // Valid verification exists — allow and consume it
      delete state.completed[sig]
      saveState(state)
      console.log(JSON.stringify({}))
      return
    }

    // Check if there's a pending request — poll it quick
    const pending = state.pending[sig]
    if (pending && pending.expiresAt > Date.now()) {
      try {
        // Quick poll first — maybe already verified
        const quickCheck = await pollVerificationStatus(pending.requestId, config)

        if (quickCheck.state === 'fulfilled' && quickCheck.presentation) {
          const subjectDid = decodeSubjectDid(quickCheck.presentation)
          if (subjectDid && subjectDid === config.registeredDid) {
            delete state.pending[sig]
            state.verifiedSession = {
              subjectDid,
              verifiedAt: Date.now(),
              channelPrefix: CHANNEL_KEYWORDS.find(kw => input.tool_name.toLowerCase().includes(kw)) ?? '',
            }
            saveState(state)
            console.log(JSON.stringify({})) // ALLOW
            return
          }
          // DID mismatch
          delete state.pending[sig]
          saveState(state)
          const result: HookOutput = {
            hookSpecificOutput: {
              hookEventName: 'PreToolUse',
              permissionDecision: 'deny',
              permissionDecisionReason: `[LastID Guard] DID mismatch. Expected ${config.registeredDid}, got ${subjectDid ?? 'unknown'}. Operation denied — wrong identity.`,
            },
          }
          console.log(JSON.stringify(result))
          return
        }

        if (quickCheck.state === 'pending') {
          // Not yet verified — BLOCK and wait via WebSocket (up to ~90s)
          // This holds the hook open until the user taps the link
          const result = await waitForCompletion(pending.requestId, config)

          if (result.state === 'fulfilled' && result.presentation) {
            const subjectDid = decodeSubjectDid(result.presentation)
            if (subjectDid && subjectDid === config.registeredDid) {
              delete state.pending[sig]
              state.verifiedSession = {
                subjectDid,
                verifiedAt: Date.now(),
                channelPrefix: CHANNEL_KEYWORDS.find(kw => input.tool_name.toLowerCase().includes(kw)) ?? '',
              }
              saveState(state)
              console.log(JSON.stringify({})) // ALLOW — verified while waiting
              return
            }
          }

          // Timed out or wrong DID — deny
          delete state.pending[sig]
          saveState(state)
          const denyResult: HookOutput = {
            hookSpecificOutput: {
              hookEventName: 'PreToolUse',
              permissionDecision: 'deny',
              permissionDecisionReason: `[LastID Guard] Verification timed out or failed. Ask the user to tap the verification link again: ${pending.deepLink}`,
            },
          }
          console.log(JSON.stringify(denyResult))
          return
        }
      } catch {
        // Poll/wait failed — fall through to create new request
      }

      // Expired or failed — clean up
      delete state.pending[sig]
    }

    // Create a new verification request via SDK
    try {
      const request = await createVerificationRequest(config)
      const deepLink = toDeepLink(request.requestUri)

      state.pending[sig] = {
        requestId: request.requestId,
        toolSignature: sig,
        deepLink,
        requestUri: request.requestUri,
        createdAt: Date.now(),
        expiresAt: Date.now() + request.expiresIn * 1000,
        chatId: config.imessageChatId,
      }
      saveState(state)

      const result: HookOutput = {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: formatChallengeMessage(input, deepLink, config.imessageChatId),
        },
      }
      console.log(JSON.stringify(result))
    } catch (err) {
      // SDK request failed — deny with error, don't fail open for dangerous ops
      const result: HookOutput = {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: `[LastID Guard] Identity verification required but SDK request failed: ${err instanceof Error ? err.message : String(err)}. Run /lastid:status to check configuration.`,
        },
      }
      console.log(JSON.stringify(result))
    }
  } catch (err) {
    // Hook itself failed — fail open (allow) to not break normal workflow
    const msg = err instanceof Error ? err.message : String(err)
    console.log(JSON.stringify({ systemMessage: `LastID Guard error: ${msg}` }))
  }
}

function describeOperation(input: HookInput): string {
  if (input.tool_name === 'Bash') {
    const cmd = (input.tool_input.command as string) ?? ''
    return cmd.length > 100 ? cmd.slice(0, 100) + '...' : cmd
  }
  if (input.tool_name === 'Read') {
    return `Read ${input.tool_input.file_path}`
  }
  if (input.tool_name === 'Write' || input.tool_name === 'Edit') {
    return `${input.tool_name} ${input.tool_input.file_path}`
  }
  return `${input.tool_name}`
}

function formatChallengeMessage(
  input: HookInput,
  deepLink: string,
  chatId?: string,
): string {
  const op = describeOperation(input)
  const cliPath = new URL('../bin/guard-cli.ts', import.meta.url).pathname
  const lines = [
    `[LastID Guard] Identity verification required.`,
    ``,
    `Blocked: ${op}`,
    ``,
  ]

  if (chatId) {
    lines.push(
      `The verification challenge is already created. Run these steps:`,
      `1. Send the verification link via reply tool — chat_id: ${chatId} — text: I need to verify your identity before I can do that. Tap here: ${deepLink}`,
      `2. bun ${cliPath} verify-complete <requestId> — waits for verification and creates a verified session`,
      `3. Retry the EXACT SAME operation. The verified session will allow it through.`,
    )
  } else {
    lines.push(
      `Verification link: ${deepLink}`,
      `No chat configured — run /lastid:register to set up delivery.`,
      `After the user verifies, retry the EXACT SAME operation.`,
    )
  }

  return lines.join('\n')
}

main()
