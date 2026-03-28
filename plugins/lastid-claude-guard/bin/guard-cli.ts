#!/usr/bin/env bun
/**
 * LastID Guard CLI — simple commands for skills to call.
 *
 * Usage:
 *   bun guard-cli.ts status              — show current config/state
 *   bun guard-cli.ts save-config <json>  — save config updates
 *   bun guard-cli.ts request             — create request + show QR
 *   bun guard-cli.ts complete <id>       — wait for presentation, decode DID, save
 *   bun guard-cli.ts qr <text>           — render QR code in terminal
 *   bun guard-cli.ts enable|disable      — toggle guard
 *   bun guard-cli.ts reset               — clear all pending/completed state
 */

import { loadConfig, saveConfig, type GuardConfig } from '../hooks/lib/config'
import { loadState, saveState } from '../hooks/lib/state'
import {
  createVerificationRequest,
  waitForCompletion,
  toDeepLink,
} from '../hooks/lib/challenge-client'

const cmd = process.argv[2]

/**
 * Decode the subject DID directly from the SD-JWT presentation.
 * The server already verified the presentation when it returned "fulfilled".
 * We just need to extract the `sub` claim from the first JWT's payload.
 * No client-side signature verification needed — the SDK did that.
 */
function decodeSubjectDid(presentation: string): { subjectDid: string; issuer: string; credentialType: string } {
  // SD-JWT format: header.payload.signature~disclosure1~disclosure2~kb-jwt
  // First JWT (before first ~) is the issuer-signed credential
  const firstJwt = presentation.split('~')[0]
  const parts = firstJwt.split('.')
  if (parts.length < 2) throw new Error('Invalid presentation format')

  // Base64url decode the payload
  const payload = JSON.parse(
    Buffer.from(parts[1], 'base64url').toString('utf8')
  )

  if (!payload.sub) throw new Error('No subject DID in presentation')

  return {
    subjectDid: payload.sub,
    issuer: payload.iss ?? 'unknown',
    credentialType: payload.vct ?? 'unknown',
  }
}

async function main() {
  switch (cmd) {
    case 'status': {
      const config = loadConfig()
      const state = loadState()
      const pendingCount = Object.keys(state.pending).length
      const completedCount = Object.keys(state.completed).length
      console.log(JSON.stringify({
        enabled: config.enabled,
        registeredDid: config.registeredDid ?? null,
        registeredAt: config.registeredAt ?? null,
        clientId: config.clientId ? `${config.clientId.slice(0, 8)}...` : null,
        idpEndpoint: config.idpEndpoint,
        imessageChatId: config.imessageChatId ?? null,
        challengeTtlSeconds: config.challengeTtlSeconds,
        remoteSession: state.remoteSession,
        remoteSessionAt: state.remoteSessionAt,
        pendingChallenges: pendingCount,
        completedChallenges: completedCount,
        customPatterns: config.customPatterns?.length ?? 0,
      }, null, 2))
      break
    }

    case 'save-config': {
      const json = process.argv[3]
      if (!json) { console.error('Usage: save-config <json>'); process.exit(1) }
      const updates = JSON.parse(json) as Partial<GuardConfig>
      const config = loadConfig()
      Object.assign(config, updates)
      saveConfig(config)
      console.log(JSON.stringify({ ok: true, saved: Object.keys(updates) }))
      break
    }

    // Step 1: Create request + show QR. Returns JSON so skill can send deepLink via iMessage.
    case 'request': {
      const config = loadConfig()
      if (!config.clientId) {
        console.error(JSON.stringify({ error: 'No clientId configured. Run /lastid-claude-guard:register first.' }))
        process.exit(1)
      }
      const req = await createVerificationRequest(config)
      const deepLink = toDeepLink(req.requestUri)

      // JSON for the skill to parse
      console.log(JSON.stringify({
        requestId: req.requestId,
        requestUri: req.requestUri,
        deepLink,
        expiresIn: req.expiresIn,
      }, null, 2))

      // QR code — openid4vp:// URI for wallet scanning
      console.log('\n--- Scan this QR code with LastID app (single-use — expires, cannot be reused) ---\n')
      const qr = await import('qrcode-terminal')
      await new Promise<void>(resolve => {
        qr.generate(req.requestUri, { small: true }, (code: string) => {
          console.log(code)
          resolve()
        })
      })
      console.log(`\nDeep link (tap on phone): ${deepLink}`)
      break
    }

    // Step 2: Wait for presentation, decode DID from JWT, save to config.
    // Called AFTER skill has sent the deepLink via iMessage/Telegram/Discord.
    case 'complete': {
      const requestId = process.argv[3]
      if (!requestId) { console.error('Usage: complete <requestId>'); process.exit(1) }
      const config = loadConfig()

      console.log('Waiting for credential presentation...')
      const result = await waitForCompletion(requestId, config)

      if (result.state !== 'fulfilled' || !result.presentation) {
        console.error(JSON.stringify({ error: `Verification ${result.state}`, details: result }))
        process.exit(1)
      }

      // Decode DID from the JWT — server already verified the presentation
      const decoded = decodeSubjectDid(result.presentation)

      // Save DID to config (registration)
      config.registeredDid = decoded.subjectDid
      config.registeredAt = new Date().toISOString()
      saveConfig(config)

      console.log(JSON.stringify({
        registered: true,
        subjectDid: decoded.subjectDid,
        issuer: decoded.issuer,
        credentialType: decoded.credentialType,
        registeredAt: config.registeredAt,
      }, null, 2))
      break
    }

    // Verify identity for an active session — waits for presentation,
    // checks DID matches registered owner, sets verifiedSession in state.
    // Used by the hook's deny flow: request → send link → verify-complete → retry
    case 'verify-complete': {
      const requestId = process.argv[3]
      if (!requestId) { console.error('Usage: verify-complete <requestId>'); process.exit(1) }
      const config = loadConfig()

      if (!config.registeredDid) {
        console.error(JSON.stringify({ error: 'No registered DID. Run /lastid-claude-guard:register first.' }))
        process.exit(1)
      }

      console.error('Waiting for identity verification...')
      const result = await waitForCompletion(requestId, config)

      if (result.state !== 'fulfilled' || !result.presentation) {
        console.log(JSON.stringify({ verified: false, error: `Verification ${result.state}` }))
        process.exit(1)
      }

      const decoded = decodeSubjectDid(result.presentation)

      if (decoded.subjectDid !== config.registeredDid) {
        console.log(JSON.stringify({
          verified: false,
          error: 'DID mismatch — wrong identity',
          expected: config.registeredDid,
          got: decoded.subjectDid,
        }))
        process.exit(1)
      }

      // DID matches — set verified session
      const state = loadState()
      state.verifiedSession = {
        subjectDid: decoded.subjectDid,
        verifiedAt: Date.now(),
        channelPrefix: process.argv[4] ?? '',
      }
      saveState(state)

      console.log(JSON.stringify({
        verified: true,
        subjectDid: decoded.subjectDid,
        sessionTtl: `${config.challengeTtlSeconds}s`,
      }, null, 2))
      break
    }

    case 'qr': {
      const text = process.argv[3]
      if (!text) { console.error('Usage: qr <text>'); process.exit(1) }
      const qrcode = await import('qrcode-terminal')
      qrcode.generate(text, { small: true }, (code: string) => {
        console.log(code)
      })
      break
    }

    // Force a remote session flag — for demos when not using iMessage
    case 'demo-on': {
      const state = loadState()
      state.remoteSession = true
      state.remoteSessionAt = Date.now()
      saveState(state)
      console.log(JSON.stringify({ ok: true, remoteSession: true, note: 'Guard will block dangerous ops for 10 minutes' }))
      break
    }

    case 'demo-off': {
      const state = loadState()
      state.remoteSession = false
      state.remoteSessionAt = 0
      saveState(state)
      console.log(JSON.stringify({ ok: true, remoteSession: false, note: 'Guard deactivated — local mode' }))
      break
    }

    case 'enable': {
      const config = loadConfig()
      config.enabled = true
      saveConfig(config)
      console.log(JSON.stringify({ ok: true, enabled: true }))
      break
    }

    case 'disable': {
      const config = loadConfig()
      config.enabled = false
      saveConfig(config)
      console.log(JSON.stringify({ ok: true, enabled: false }))
      break
    }

    case 'reset': {
      const state = loadState()
      state.pending = {}
      state.completed = {}
      saveState(state)
      console.log(JSON.stringify({ ok: true, cleared: true }))
      break
    }

    default:
      console.error(`Unknown command: ${cmd}`)
      console.error('Commands: status, save-config, request, complete, qr, enable, disable, reset')
      process.exit(1)
  }
}

main().catch(err => {
  console.error(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }))
  process.exit(1)
})
