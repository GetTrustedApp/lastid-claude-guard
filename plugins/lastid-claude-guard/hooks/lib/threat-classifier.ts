/**
 * Threat classification engine.
 *
 * Think like an attacker: what would you do if you had access to someone's
 * Claude Code via their iMessage? You'd exfiltrate credentials, read secrets,
 * destroy data, or pivot to other systems.
 *
 * Only gate the dangerous stuff. Normal coding flows freely.
 */

import type { ThreatPattern } from './config'

export type Severity = 'none' | 'high' | 'critical'

export interface ThreatClassification {
  severity: Severity
  category: string
  reason: string
  matchedPattern: string
}

interface Rule {
  name: string
  category: string
  severity: 'high' | 'critical'
  tools: string[]           // tool names this applies to, or ['*']
  field: string             // which field to inspect
  pattern: RegExp
}

// --- Built-in rules (think like an attacker) ---

const RULES: Rule[] = [
  // === CREDENTIAL / SECRET ACCESS ===
  {
    name: 'ssh-key-read',
    category: 'credential_access',
    severity: 'critical',
    tools: ['Bash', 'Read'],
    field: 'auto',
    pattern: /[~\/]\.ssh\/(id_|known_hosts|authorized_keys|config)/i,
  },
  {
    name: 'aws-credentials',
    category: 'credential_access',
    severity: 'critical',
    tools: ['Bash', 'Read'],
    field: 'auto',
    pattern: /[~\/]\.aws\/(credentials|config)/i,
  },
  {
    name: 'env-file-read',
    category: 'credential_access',
    severity: 'high',
    tools: ['Bash', 'Read'],
    field: 'auto',
    pattern: /\.env\b|\.env\.local|\.env\.prod/i,
  },
  {
    name: 'keychain-access',
    category: 'credential_access',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /security\s+(find|dump|export|delete)-(generic|internet)-password/i,
  },
  {
    name: 'gnupg-access',
    category: 'credential_access',
    severity: 'critical',
    tools: ['Bash', 'Read'],
    field: 'auto',
    pattern: /[~\/]\.gnupg\//i,
  },
  {
    name: 'kube-config',
    category: 'credential_access',
    severity: 'high',
    tools: ['Bash', 'Read'],
    field: 'auto',
    pattern: /[~\/]\.kube\/config|kubeconfig\.ya?ml/i,
  },
  {
    name: 'etc-shadow',
    category: 'credential_access',
    severity: 'critical',
    tools: ['Bash', 'Read'],
    field: 'auto',
    pattern: /\/etc\/(shadow|passwd|sudoers)/i,
  },
  {
    name: 'token-in-command',
    category: 'credential_access',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\b(password|secret|token|api[_-]?key|private[_-]?key)\s*[:=]/i,
  },

  // === PII PATTERNS ===
  {
    name: 'ssn-pattern',
    category: 'pii_exposure',
    severity: 'critical',
    tools: ['*'],
    field: 'auto',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/,
  },
  {
    name: 'credit-card',
    category: 'pii_exposure',
    severity: 'critical',
    tools: ['*'],
    field: 'auto',
    pattern: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/,
  },
  {
    name: 'private-key-block',
    category: 'pii_exposure',
    severity: 'critical',
    tools: ['*'],
    field: 'auto',
    pattern: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/,
  },
  {
    name: 'api-key-pattern',
    category: 'credential_exposure',
    severity: 'high',
    tools: ['*'],
    field: 'auto',
    pattern: /\b(sk|pk)_(live|test)_[a-zA-Z0-9]{20,}\b/,
  },

  // === DESTRUCTIVE COMMANDS ===
  {
    name: 'rm-rf',
    category: 'destructive',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive\b.*--force|-[a-zA-Z]*f[a-zA-Z]*r)/,
  },
  {
    name: 'drop-table',
    category: 'destructive',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bDROP\s+(TABLE|DATABASE|SCHEMA)\b/i,
  },
  {
    name: 'git-force-push',
    category: 'destructive',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bgit\s+push\s+.*--force\b/,
  },
  {
    name: 'git-reset-hard',
    category: 'destructive',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bgit\s+reset\s+--hard\b/,
  },
  {
    name: 'kubectl-delete',
    category: 'destructive',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bkubectl\s+delete\b/,
  },
  {
    name: 'docker-rm-force',
    category: 'destructive',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bdocker\s+(rm|rmi|system\s+prune)\s+.*-f/,
  },
  {
    name: 'disk-format',
    category: 'destructive',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\b(mkfs|dd\s+if=|diskutil\s+erase)\b/,
  },

  // === EXFILTRATION / NETWORK ===
  {
    name: 'curl-with-secrets',
    category: 'exfiltration',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bcurl\b.*(-d|--data).*(\$\{?\w*(KEY|SECRET|TOKEN|PASS)\w*\}?|\.env)/i,
  },
  {
    name: 'reverse-shell',
    category: 'exfiltration',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\/dev\/tcp\/|nc\s+(-e|--exec)|\bbash\s+-i\s+>&?\s*\/dev/,
  },
  {
    name: 'pipe-to-remote',
    category: 'exfiltration',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bcat\b.*\|\s*(curl|wget|nc|ncat)\b/,
  },
  {
    name: 'download-execute',
    category: 'exfiltration',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\b(curl|wget)\b.*\|\s*(bash|sh|python|perl|ruby)\b/,
  },

  // === CODE EXECUTION ===
  {
    name: 'eval-exec',
    category: 'code_execution',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\beval\s+["'`\$]|\bexec\s+["'`\$]/,
  },
  {
    name: 'chmod-suid',
    category: 'privilege_escalation',
    severity: 'critical',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bchmod\s+[ugo]*\+s\b|\bchmod\s+[24]755\b/,
  },
  {
    name: 'sudo-command',
    category: 'privilege_escalation',
    severity: 'high',
    tools: ['Bash'],
    field: 'command',
    pattern: /\bsudo\s+/,
  },
]

/**
 * Extract the text to scan based on tool type.
 */
function extractText(toolName: string, toolInput: Record<string, unknown>, field: string): string {
  if (field !== 'auto') {
    const val = toolInput[field]
    return typeof val === 'string' ? val : ''
  }

  // Auto-detect field based on tool
  switch (toolName) {
    case 'Bash':
      return (toolInput.command as string) ?? ''
    case 'Read':
      return (toolInput.file_path as string) ?? ''
    case 'Write':
      return `${toolInput.file_path ?? ''} ${toolInput.content ?? ''}`
    case 'Edit':
    case 'MultiEdit':
      return `${toolInput.file_path ?? ''} ${toolInput.new_string ?? ''} ${toolInput.old_string ?? ''}`
    default:
      // For unknown tools, concatenate all string values
      return Object.values(toolInput)
        .filter((v): v is string => typeof v === 'string')
        .join(' ')
  }
}

/**
 * Classify a tool call for threat level.
 */
export function classify(
  toolName: string,
  toolInput: Record<string, unknown>,
  customPatterns?: ThreatPattern[],
): ThreatClassification {
  // Check built-in rules
  for (const rule of RULES) {
    // Tool filter
    if (!rule.tools.includes('*') && !rule.tools.includes(toolName)) continue

    const text = extractText(toolName, toolInput, rule.field)
    if (!text) continue

    if (rule.pattern.test(text)) {
      return {
        severity: rule.severity,
        category: rule.category,
        reason: rule.name,
        matchedPattern: rule.pattern.source,
      }
    }
  }

  // Check custom patterns
  if (customPatterns) {
    for (const cp of customPatterns) {
      const tools = cp.tool.split('|')
      if (!tools.includes('*') && !tools.includes(toolName)) continue

      const text = extractText(toolName, toolInput, cp.field)
      if (!text) continue

      try {
        if (new RegExp(cp.pattern, 'i').test(text)) {
          return {
            severity: cp.severity,
            category: cp.category,
            reason: cp.name,
            matchedPattern: cp.pattern,
          }
        }
      } catch {
        // Invalid regex in custom pattern — skip
      }
    }
  }

  return { severity: 'none', category: '', reason: '', matchedPattern: '' }
}
