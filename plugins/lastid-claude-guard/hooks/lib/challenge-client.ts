/**
 * SDK-based credential verification client.
 *
 * Uses the LastID Rust SDK (via napi-rs native binding) to create
 * credential requests and poll/subscribe for completion.
 *
 * No service tokens. No direct IDP HTTP calls. Just the SDK.
 */

import type { GuardConfig } from './config'

// The napi native addon — installed as @lastid/lastid-sdk
// Falls back gracefully if not installed yet (during setup)
let sdk: typeof import('@lastid/lastid-sdk') | null = null

async function loadSdk() {
  if (sdk) return sdk
  try {
    sdk = await import('@lastid/lastid-sdk')
    return sdk
  } catch {
    throw new Error(
      'LastID SDK not installed. Run: npm install -g @lastid/lastid-sdk'
    )
  }
}

export interface VerificationRequest {
  requestId: string
  requestUri: string
  expiresIn: number
  nonce: string
}

export interface VerificationResult {
  state: 'fulfilled' | 'denied' | 'expired' | 'timeout' | 'pending' | 'not_found'
  requestId: string
  subjectDid?: string
  presentation?: string
  error?: string
}

/**
 * Create a credential verification request via the SDK.
 *
 * This calls the IDP's OpenID4VP endpoint with DPoP auth.
 * Returns a request with an openid4vp:// URI that becomes
 * a lastid:// deep link for iMessage delivery.
 */
export async function createVerificationRequest(
  config: GuardConfig,
): Promise<VerificationRequest> {
  const { NapiClient } = await loadSdk()

  const client = new NapiClient({
    idpEndpoint: config.idpEndpoint,
    clientId: config.clientId,
  })

  const response = await client.requestCredential(
    config.callbackUrl,
    undefined, // state
    undefined, // nonce — SDK generates one
  )

  return {
    requestId: response.requestId,
    requestUri: response.requestUri,
    expiresIn: response.expiresIn,
    nonce: response.nonce,
  }
}

/**
 * Poll for verification completion (single check).
 */
export async function pollVerificationStatus(
  requestId: string,
  config: GuardConfig,
): Promise<VerificationResult> {
  const { NapiClient } = await loadSdk()

  const client = new NapiClient({
    idpEndpoint: config.idpEndpoint,
    clientId: config.clientId,
  })

  const status = await client.pollStatus(requestId)

  return {
    state: status.state as VerificationResult['state'],
    requestId: status.requestId,
    presentation: status.presentation ?? undefined,
    error: status.error ?? undefined,
  }
}

/**
 * Subscribe for real-time completion via WebSocket (with HTTP polling fallback).
 * This is the preferred method — blocks until terminal state.
 */
export async function waitForCompletion(
  requestId: string,
  config: GuardConfig,
): Promise<VerificationResult> {
  const { NapiClient } = await loadSdk()

  const client = new NapiClient({
    idpEndpoint: config.idpEndpoint,
    clientId: config.clientId,
  })

  // subscribeForCompletion uses WebSocket with automatic HTTP fallback
  const status = await client.subscribeForCompletion(requestId)

  return {
    state: status.state as VerificationResult['state'],
    requestId: status.requestId,
    presentation: status.presentation ?? undefined,
    error: status.error ?? undefined,
  }
}

/**
 * Verify a presentation and extract the subject DID.
 * Used after a fulfilled verification to confirm the DID matches.
 */
export async function verifyPresentation(
  presentation: string,
  config: GuardConfig,
): Promise<{ subjectDid: string; issuerDid: string; credentialType: string }> {
  const { NapiClient } = await loadSdk()

  const client = new NapiClient({
    idpEndpoint: config.idpEndpoint,
    clientId: config.clientId,
  })

  const verified = await client.verifyPresentation(presentation)

  return {
    subjectDid: verified.subjectDid,
    issuerDid: verified.issuerDid,
    credentialType: verified.credentialType,
  }
}

/**
 * Convert an openid4vp:// URI to a lastid:// deep link.
 * The mobile app handles lastid://present?url=<encoded_openid4vp_url>
 */
export function toDeepLink(requestUri: string): string {
  return `lastid://present?url=${encodeURIComponent(requestUri)}`
}
