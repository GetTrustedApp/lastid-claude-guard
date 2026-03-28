/**
 * Verification state management.
 *
 * Tracks pending and completed SDK verification requests so we can:
 * 1. Deny a dangerous op and tell Claude to send the deep link
 * 2. On retry, check if the verification was completed and allow
 */

import { readFileSync, writeFileSync, renameSync } from 'fs'
import { createHash } from 'crypto'
import { STATE_FILE, ensureDir } from './config'

/**
 * A pending verification challenge. SINGLE-USE ONLY.
 * Each challenge is created fresh for every block event.
 * Old/stale challenges are always deleted before creating a new one.
 * Never reuse a requestId or deepLink from a previous attempt —
 * they expire server-side and cannot be recycled.
 */
export interface PendingChallenge {
  requestId: string
  toolSignature: string
  deepLink: string
  requestUri: string       // openid4vp:// URI
  createdAt: number        // epoch ms
  expiresAt: number        // epoch ms
  chatId?: string          // iMessage chat to send to
}

export interface CompletedChallenge {
  challengeId: string      // same as requestId
  toolSignature: string
  completedAt: number      // epoch ms
  verificationStatus: 'match' | 'mismatch'
  subjectDid?: string
}

export interface GuardState {
  pending: Record<string, PendingChallenge>    // keyed by toolSignature
  completed: Record<string, CompletedChallenge> // keyed by toolSignature
  /** Set when channel MCP tools are detected — means a remote user is driving Claude */
  remoteSession: boolean
  /** When the remote session flag was last set (epoch ms) */
  remoteSessionAt: number
  /** DID-verified session — once verified, trust for this window */
  verifiedSession?: {
    /** Which DID was verified */
    subjectDid: string
    /** When the session was verified (epoch ms) */
    verifiedAt: number
    /** Which channel initiated (e.g. "mcp__imessage__") */
    channelPrefix: string
    /** Which sender (phone/user) was active when verified */
    senderId?: string
  }
}

function defaultState(): GuardState {
  return { pending: {}, completed: {}, remoteSession: false, remoteSessionAt: 0 }
}

export function loadState(): GuardState {
  try {
    const raw = readFileSync(STATE_FILE, 'utf8')
    return JSON.parse(raw) as GuardState
  } catch {
    return defaultState()
  }
}

export function saveState(state: GuardState): void {
  ensureDir()
  const tmp = STATE_FILE + '.tmp'
  writeFileSync(tmp, JSON.stringify(state, null, 2) + '\n', { mode: 0o600 })
  renameSync(tmp, STATE_FILE)
}

/**
 * Compute a stable signature for a tool call.
 * Same tool + same input = same signature.
 */
export function toolSignature(toolName: string, toolInput: Record<string, unknown>): string {
  const normalized = JSON.stringify({ tool_name: toolName, tool_input: sortKeys(toolInput) })
  return createHash('sha256').update(normalized).digest('hex').slice(0, 16)
}

function sortKeys(obj: unknown): unknown {
  if (obj === null || typeof obj !== 'object') return obj
  if (Array.isArray(obj)) return obj.map(sortKeys)
  const sorted: Record<string, unknown> = {}
  for (const key of Object.keys(obj as Record<string, unknown>).sort()) {
    sorted[key] = sortKeys((obj as Record<string, unknown>)[key])
  }
  return sorted
}

/**
 * Prune expired pending challenges and stale completed challenges.
 */
export function pruneState(state: GuardState, ttlMs: number): boolean {
  const now = Date.now()
  let changed = false

  for (const [sig, p] of Object.entries(state.pending)) {
    if (p.expiresAt < now) {
      delete state.pending[sig]
      changed = true
    }
  }

  for (const [sig, c] of Object.entries(state.completed)) {
    if (c.completedAt + ttlMs < now) {
      delete state.completed[sig]
      changed = true
    }
  }

  return changed
}
