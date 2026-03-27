---
name: status
description: Check LastID Guard status — registered DID, pending challenges, threat detection config, and remote session state.
user-invocable: true
allowed-tools:
  - Bash(bun *)
---

# /lastid-claude-guard:status — Guard Status

Arguments: `$ARGUMENTS`

---

## Show status

```bash
bun ${CLAUDE_PLUGIN_ROOT}/bin/guard-cli.ts status
```

Display the result readably:
- **Guard:** enabled/disabled
- **Registered DID:** the DID or "not registered — run /lastid-claude-guard:register"
- **Client ID:** masked or "not configured"
- **Remote session:** active/inactive
- **Pending/Completed challenges:** counts

### What's protected (always list)
- **credential_access** — SSH keys, AWS creds, env files, keychains
- **pii_exposure** — SSN patterns, credit cards, private keys
- **destructive** — rm -rf, DROP TABLE, git force push
- **exfiltration** — curl with secrets, reverse shells
- **code_execution** — eval/exec, download-and-execute
- **privilege_escalation** — sudo, chmod +s

## If arguments contain "disable"

```bash
bun ${CLAUDE_PLUGIN_ROOT}/bin/guard-cli.ts disable
```

## If arguments contain "enable"

```bash
bun ${CLAUDE_PLUGIN_ROOT}/bin/guard-cli.ts enable
```

## If arguments contain "reset"

```bash
bun ${CLAUDE_PLUGIN_ROOT}/bin/guard-cli.ts reset
```
