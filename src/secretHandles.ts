import { assertBytes, copyBytes } from './protocolEncoding'

const SECRET_ACCESS = Symbol('atlaset-internal-secret-access')

abstract class DisposableSecretHandle {
  #secret: Uint8Array | null

  protected constructor(secret: Uint8Array, length: number, label: string) {
    assertBytes(secret, length, label)
    this.#secret = copyBytes(secret)
  }

  get isDisposed(): boolean {
    return this.#secret === null
  }

  dispose(): void {
    this.#secret?.fill(0)
    this.#secret = null
  }

  [SECRET_ACCESS](label: string): Uint8Array {
    if (!this.#secret) {
      throw new Error(`${label} has been disposed`)
    }
    return copyBytes(this.#secret)
  }
}

export class AccountRootHandle extends DisposableSecretHandle {
  constructor(secret: Uint8Array) {
    super(secret, 32, 'Account root')
  }

}

export class OpaqueExportKeyHandle extends DisposableSecretHandle {
  constructor(secret: Uint8Array) {
    super(secret, 64, 'OPAQUE export key')
  }

}

export class TransferSecretHandle extends DisposableSecretHandle {
  constructor(secret: Uint8Array) {
    super(secret, 16, 'Transfer secret')
  }

}

export class RecipientPrivateKeyHandle extends DisposableSecretHandle {
  constructor(secret: Uint8Array) {
    super(secret, 32, 'Recipient private key')
  }

}

export function copyAccountRoot(handle: AccountRootHandle): Uint8Array {
  return handle[SECRET_ACCESS]('Account root')
}

export function copyOpaqueExportKey(handle: OpaqueExportKeyHandle): Uint8Array {
  return handle[SECRET_ACCESS]('OPAQUE export key')
}

export function copyTransferSecret(handle: TransferSecretHandle): Uint8Array {
  return handle[SECRET_ACCESS]('Transfer secret')
}

export function copyRecipientPrivateKey(handle: RecipientPrivateKeyHandle): Uint8Array {
  return handle[SECRET_ACCESS]('Recipient private key')
}
