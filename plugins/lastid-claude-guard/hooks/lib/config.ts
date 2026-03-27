/**
 * Configuration management for lastid-claude-guard.
 *
 * Config lives at ~/.claude/channels/lastid-guard/config.json
 * State (pending/completed challenges) at ~/.claude/channels/lastid-guard/state.json
 */

import { readFileSync, writeFileSync, mkdirSync, renameSync } from 'fs'
import { homedir } from 'os'
import { join } from 'path'

export const STATE_DIR = join(homedir(), '.claude', 'channels', 'lastid-guard')
export const CONFIG_FILE = join(STATE_DIR, 'config.json')
export const STATE_FILE = join(STATE_DIR, 'state.json')

export interface GuardConfig {
  /** SDK client_id registered at https://human.lastid.co */
  clientId: string
  /** IDP endpoint (always https://human.lastid.co) */
  idpEndpoint: string
  /** Registered user DID (set after /lastid:register) */
  registeredDid?: string
  /** When registration happened */
  registeredAt?: string
  /** iMessage chat GUID for sending verification links */
  imessageChatId?: string
  /** Master switch */
  enabled: boolean
  /** How long a completed challenge stays valid (seconds) */
  challengeTtlSeconds: number
  /** Callback URL for SDK requests (localhost — we poll/subscribe, don't redirect) */
  callbackUrl: string
  /** Custom threat patterns (added by user) */
  customPatterns?: ThreatPattern[]
}

export interface ThreatPattern {
  name: string
  tool: string       // "Bash", "Edit|Write", "*"
  field: string      // "command", "file_path", "content"
  pattern: string    // regex
  category: string
  severity: 'high' | 'critical'
}

const DEFAULT_CONFIG: GuardConfig = {
  clientId: '',
  idpEndpoint: 'https://human.lastid.co',
  enabled: true,
  challengeTtlSeconds: 300,
  callbackUrl: 'http://localhost:19432/callback',
}

export function ensureDir(): void {
  mkdirSync(STATE_DIR, { recursive: true, mode: 0o700 })
}

export function loadConfig(): GuardConfig {
  try {
    const raw = readFileSync(CONFIG_FILE, 'utf8')
    const parsed = JSON.parse(raw) as Partial<GuardConfig>
    return { ...DEFAULT_CONFIG, ...parsed }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return DEFAULT_CONFIG
    return DEFAULT_CONFIG
  }
}

export function saveConfig(config: GuardConfig): void {
  ensureDir()
  const tmp = CONFIG_FILE + '.tmp'
  writeFileSync(tmp, JSON.stringify(config, null, 2) + '\n', { mode: 0o600 })
  renameSync(tmp, CONFIG_FILE)
}
