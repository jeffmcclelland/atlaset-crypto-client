import * as opaque from '@serenity-kit/opaque'
import type { ProtocolContext } from './protocolContext'
import { decodeBase64Url, encodeBase64Url, equalBytes, utf8 } from './protocolEncoding'
import { OPAQUE_CANDIDATE_PROFILE } from './protocolProfile'
import { OpaqueExportKeyHandle } from './secretHandles'

const MAX_PASSWORD_UTF8_BYTES = 1_024

export interface OpaqueProtocolIdentifiers {
  client: string
  server: string
}

function assertPassword(password: string): void {
  if (typeof password !== 'string' || utf8(password).length === 0) {
    throw new Error('Password must not be empty')
  }
  if (utf8(password).length > MAX_PASSWORD_UTF8_BYTES) {
    throw new Error(`Password must not exceed ${MAX_PASSWORD_UTF8_BYTES} UTF-8 bytes`)
  }
}

function assertOpaqueContext(context: ProtocolContext): void {
  if (context.kind !== 'opaque-credential') {
    throw new Error('OPAQUE requires an opaque-credential context')
  }
}

function assertOpaqueMessage(value: string, decodedBytes: number, label: string): void {
  try {
    decodeBase64Url(value, decodedBytes)
  } catch {
    throw new Error(`${label} is not a canonical ${decodedBytes}-byte OPAQUE message`)
  }
}

function assertPinnedServerKey(actual: string, expected?: string): void {
  assertOpaqueMessage(actual, 32, 'OPAQUE server static public key')
  if (expected !== undefined) {
    const actualBytes = decodeBase64Url(actual, 32)
    const expectedBytes = decodeBase64Url(expected, 32)
    if (!equalBytes(actualBytes, expectedBytes)) {
      throw new Error('OPAQUE server static public key does not match the pinned key')
    }
  }
}

export function opaqueProtocolIdentifiers(
  context: ProtocolContext<'opaque-credential'>,
): OpaqueProtocolIdentifiers {
  assertOpaqueContext(context)
  const encodedContext = encodeBase64Url(context.bytes())
  return {
    client: JSON.stringify(['atlaset', 2, 'opaque-client', encodedContext]),
    server: JSON.stringify(['atlaset', 2, 'opaque-server', encodedContext]),
  }
}

export function importOpaqueExportKey(exportKeyB64u: string): OpaqueExportKeyHandle {
  return new OpaqueExportKeyHandle(
    decodeBase64Url(exportKeyB64u, OPAQUE_CANDIDATE_PROFILE.exportKey.bytes),
  )
}

export class OpaqueRegistrationHandle {
  #password: string | null
  #state: string | null
  readonly #context: ProtocolContext<'opaque-credential'>

  constructor(
    password: string,
    state: string,
    context: ProtocolContext<'opaque-credential'>,
  ) {
    this.#password = password
    this.#state = state
    this.#context = context
  }

  dispose(): void {
    this.#password = null
    this.#state = null
  }

  async finish(
    registrationResponse: string,
    expectedServerStaticPublicKeyB64u?: string,
  ): Promise<OpaqueRegistrationFinish> {
    if (this.#password === null || this.#state === null) {
      throw new Error('OPAQUE registration handle has been consumed or disposed')
    }
    const password = this.#password
    const state = this.#state
    assertOpaqueMessage(registrationResponse, 64, 'OPAQUE registration response')
    await opaque.ready
    try {
      const result = opaque.client.finishRegistration({
        password,
        clientRegistrationState: state,
        registrationResponse,
        identifiers: opaqueProtocolIdentifiers(this.#context),
        keyStretching: OPAQUE_CANDIDATE_PROFILE.keyStretching,
      })
      assertOpaqueMessage(result.registrationRecord, 192, 'OPAQUE registration record')
      assertPinnedServerKey(result.serverStaticPublicKey, expectedServerStaticPublicKeyB64u)
      return {
        registrationRecord: result.registrationRecord,
        serverStaticPublicKeyB64u: result.serverStaticPublicKey,
        exportKey: importOpaqueExportKey(result.exportKey),
      }
    } finally {
      this.dispose()
    }
  }
}

export interface OpaqueRegistrationStart {
  registrationRequest: string
  handle: OpaqueRegistrationHandle
}

export interface OpaqueRegistrationFinish {
  registrationRecord: string
  serverStaticPublicKeyB64u: string
  exportKey: OpaqueExportKeyHandle
}

export async function startOpaqueRegistration(
  password: string,
  context: ProtocolContext<'opaque-credential'>,
): Promise<OpaqueRegistrationStart> {
  assertPassword(password)
  assertOpaqueContext(context)
  await opaque.ready
  const result = opaque.client.startRegistration({ password })
  assertOpaqueMessage(result.registrationRequest, 32, 'OPAQUE registration request')
  assertOpaqueMessage(result.clientRegistrationState, 64, 'OPAQUE registration state')
  return {
    registrationRequest: result.registrationRequest,
    handle: new OpaqueRegistrationHandle(password, result.clientRegistrationState, context),
  }
}

export class OpaqueLoginHandle {
  #password: string | null
  #state: string | null
  readonly #context: ProtocolContext<'opaque-credential'>

  constructor(password: string, state: string, context: ProtocolContext<'opaque-credential'>) {
    this.#password = password
    this.#state = state
    this.#context = context
  }

  dispose(): void {
    this.#password = null
    this.#state = null
  }

  async finish(
    loginResponse: string,
    expectedServerStaticPublicKeyB64u?: string,
  ): Promise<OpaqueLoginFinish> {
    if (this.#password === null || this.#state === null) {
      throw new Error('OPAQUE login handle has been consumed or disposed')
    }
    const password = this.#password
    const state = this.#state
    assertOpaqueMessage(loginResponse, 320, 'OPAQUE login response')
    await opaque.ready
    try {
      const result = opaque.client.finishLogin({
        password,
        clientLoginState: state,
        loginResponse,
        identifiers: opaqueProtocolIdentifiers(this.#context),
        keyStretching: OPAQUE_CANDIDATE_PROFILE.keyStretching,
      })
      if (!result) {
        throw new Error('OPAQUE authentication failed')
      }
      assertOpaqueMessage(result.finishLoginRequest, 64, 'OPAQUE login finalization')
      assertPinnedServerKey(result.serverStaticPublicKey, expectedServerStaticPublicKeyB64u)
      return {
        finishLoginRequest: result.finishLoginRequest,
        serverStaticPublicKeyB64u: result.serverStaticPublicKey,
        exportKey: importOpaqueExportKey(result.exportKey),
      }
    } finally {
      this.dispose()
    }
  }
}

export interface OpaqueLoginStart {
  startLoginRequest: string
  handle: OpaqueLoginHandle
}

export interface OpaqueLoginFinish {
  finishLoginRequest: string
  serverStaticPublicKeyB64u: string
  exportKey: OpaqueExportKeyHandle
}

export async function startOpaqueLogin(
  password: string,
  context: ProtocolContext<'opaque-credential'>,
): Promise<OpaqueLoginStart> {
  assertPassword(password)
  assertOpaqueContext(context)
  await opaque.ready
  const result = opaque.client.startLogin({ password })
  assertOpaqueMessage(result.startLoginRequest, 96, 'OPAQUE login request')
  assertOpaqueMessage(result.clientLoginState, 192, 'OPAQUE login state')
  return {
    startLoginRequest: result.startLoginRequest,
    handle: new OpaqueLoginHandle(password, result.clientLoginState, context),
  }
}
