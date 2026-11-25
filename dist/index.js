import { base64urlnopad as qe, base32crockford as Le } from "@scure/base";
import * as X from "@serenity-kit/opaque";
import s from "libsodium-wrappers-sumo";
import { d as pe, e as De } from "./dataEncryption-9noXaor7.js";
import { entropyToMnemonic as Je, validateMnemonic as jr, mnemonicToEntropy as Pr } from "@scure/bip39";
import { wordlist as de } from "@scure/bip39/wordlists/english.js";
const Br = 2, Xe = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", _e = Object.freeze({
  id: Xe,
  status: "candidate-requires-independent-review",
  implementation: "@serenity-kit/opaque",
  implementationVersion: "1.1.0",
  upstreamSourceCommit: "ca1cb22f03b9e456159ce367e2975124f87f5ad8",
  npmIntegrity: "sha512-Y6v/+hRMn0MdMEk5+/ArM0vPIiFfFEbdTZc7oAx+cWyvGODGezAQ/sMjXBVogf7NsS9z9EV0Ve5paZCVULuedw==",
  protocol: "OPAQUE",
  protocolVersion: "RFC 9807",
  oprfGroup: "ristretto255-SHA512",
  ake: "3DH-ristretto255-SHA512",
  keyStretching: "memory-constrained",
  keyStretchingParameters: Object.freeze({
    algorithm: "argon2id",
    memoryKiB: 65536,
    iterations: 3,
    parallelism: 4
  }),
  exportKey: Object.freeze({ bytes: 64, encoding: "base64url-no-padding" }),
  passwordEncoding: "unmodified-JavaScript-string-to-upstream-UTF8"
}), Fe = "atlaset/password-root-wrap/v2", Ne = "atlaset/object-key-wrap/v2", Kt = "atlaset/contact-recipient-key-wrap/v2", vt = "atlaset/inheritance-recipient-key-wrap/v2", $e = "atlaset/word-root-wrap/v2", Sr = "atlaset/recovery-proof/v2", Or = "atlaset/inheritance-manifest-proof/v2", Ye = "atlaset/migration-secret-wrap/v1", kt = "atlaset/server-root-wrap/v1", xt = "atlaset/contact-transfer/v1", Ar = new TextEncoder(), Mr = new TextDecoder("utf-8", { fatal: !0 });
function Z(e) {
  return Ar.encode(e);
}
function _t(e) {
  return Mr.decode(e);
}
function y(e) {
  return qe.encode(e);
}
function l(e, t) {
  if (typeof e != "string" || e.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = qe.decode(e);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (qe.encode(r) !== e)
    throw new Error("Invalid canonical base64url data");
  if (t !== void 0 && r.length !== t)
    throw new Error(`Expected ${t} decoded bytes`);
  return r;
}
function ee(e, t) {
  let r = e.length ^ t.length;
  const i = Math.max(e.length, t.length);
  for (let n = 0; n < i; n += 1)
    r |= (e[n] ?? 0) ^ (t[n] ?? 0);
  return r === 0;
}
function Ke(e) {
  return new Uint8Array(e);
}
function A(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== t)
    throw new Error(`${r} must be ${t} bytes`);
}
function m(e, t, r) {
  const i = Object.keys(e).sort(), n = [...t].sort();
  if (i.length !== n.length || i.some((a, p) => a !== n[p]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function Re(e) {
  return Z(JSON.stringify(e));
}
function Ee(e) {
  return Uint8Array.from(e).buffer;
}
async function z(e) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", Ee(e)));
}
async function k(e, t, r) {
  const i = await z(t), n = await crypto.subtle.importKey(
    "raw",
    Ee(e),
    "HKDF",
    !1,
    ["deriveBits"]
  ), a = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: Ee(i),
      info: Ee(Z(r))
    },
    n,
    256
  );
  return new Uint8Array(a);
}
const Cr = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Dr = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, Rt = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Hr {
  kind;
  #e;
  constructor(t, r, i) {
    if (t !== Rt)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = Ke(i), Object.freeze(this);
  }
  bytes() {
    return Ke(this.#e);
  }
  equals(t) {
    return ee(this.#e, t.#e);
  }
}
function O(e, t, r) {
  return jt(t), new Hr(
    Rt,
    e,
    Re([
      "atlaset",
      Br,
      t.deploymentId,
      e,
      t.ownerId,
      t.rootEpoch,
      ...r
    ])
  );
}
function E(e, t) {
  if (typeof e != "string" || !Cr.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function I(e, t) {
  if (!Number.isSafeInteger(e) || e < 0)
    throw new Error(`${t} must be a safe non-negative integer`);
}
function ue(e, t) {
  try {
    l(e, 32);
  } catch {
    throw new Error(`${t} must be a canonical 32-byte base64url digest`);
  }
}
function jt(e) {
  if (typeof e.deploymentId != "string" || !Dr.test(e.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  E(e.ownerId, "ownerId"), I(e.rootEpoch, "rootEpoch");
}
function Tr(e, t) {
  return I(t, "credentialGeneration"), O("opaque-credential", e, [
    Xe,
    t
  ]);
}
function Vr(e, t) {
  return I(t, "credentialGeneration"), O("password-root", e, [
    Xe,
    t
  ]);
}
function Ze(e, t) {
  return E(t, "objectId"), O("object-key", e, [t]);
}
const Pt = /* @__PURE__ */ new WeakMap();
function Ur(e, t) {
  if (E(t.relationshipId, "relationshipId"), E(t.ownerId, "ownerId"), E(t.helperId, "helperId"), E(t.helperKeyId, "helperKeyId"), l(t.helperPublicKeyB64u, 32), I(t.relationshipEpoch, "relationshipEpoch"), e.ownerId !== t.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = O("contact-recipient-key", e, [
    t.ownerId,
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.helperPublicKeyB64u,
    t.relationshipEpoch,
    "recovery"
  ]);
  return Pt.set(r, t.helperPublicKeyB64u), r;
}
function Bt(e) {
  const t = Pt.get(e);
  if (!t)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return t;
}
const St = /* @__PURE__ */ new WeakMap();
function qr(e, t) {
  if (E(t.ownerId, "ownerId"), E(t.recipientId, "recipientId"), E(t.relationshipId, "relationshipId"), E(t.recipientKeyId, "recipientKeyId"), l(t.recipientPublicKeyB64u, 32), I(t.relationshipEpoch, "relationshipEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (e.ownerId !== t.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = O("inheritance-recipient-key", e, [
    t.ownerId,
    t.recipientId,
    t.relationshipId,
    t.recipientKeyId,
    t.recipientPublicKeyB64u,
    t.relationshipEpoch,
    t.purpose
  ]);
  return St.set(r, t.recipientPublicKeyB64u), r;
}
function Ot(e) {
  const t = St.get(e);
  if (!t)
    throw new Error("Inheritance recipient-key context must come from its fixed-schema builder");
  return t;
}
function Lr(e, t) {
  return I(t, "kitEpoch"), O("word-root", e, [t]);
}
function At(e) {
  return O("recovery-proof-key", e, []);
}
function Mt(e) {
  return O("inheritance-manifest-key", e, ["inheritance"]);
}
function et(e, t) {
  if (ue(t.manifestDigestB64u, "manifestDigestB64u"), E(t.objectId, "objectId"), I(t.objectVersion, "objectVersion"), E(t.recipientId, "recipientId"), E(t.recipientKeyId, "recipientKeyId"), l(t.recipientPublicKeyB64u, 32), E(t.relationshipId, "relationshipId"), I(t.relationshipEpoch, "relationshipEpoch"), I(t.scopeEpoch, "scopeEpoch"), I(t.grantEpoch, "grantEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return O("inheritance-manifest", e, [
    t.manifestDigestB64u,
    t.objectId,
    t.objectVersion,
    t.recipientId,
    t.recipientKeyId,
    t.recipientPublicKeyB64u,
    t.relationshipId,
    t.relationshipEpoch,
    t.scopeEpoch,
    t.grantEpoch,
    t.purpose
  ]);
}
function tt(e, t) {
  if (E(t.operationId, "operationId"), l(t.nonceB64u, 32), I(t.expiresAt, "expiresAt"), I(t.expectedSecurityEpoch, "expectedSecurityEpoch"), I(t.expectedRelationshipEpoch, "expectedRelationshipEpoch"), I(t.newCredentialGeneration, "newCredentialGeneration"), ue(t.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), ue(t.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(t.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return ue(t.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), O("recovery-proof", e, [
    t.operationId,
    t.nonceB64u,
    t.expiresAt,
    t.expectedSecurityEpoch,
    t.expectedRelationshipEpoch,
    t.newCredentialGeneration,
    t.newOpaqueRegistrationDigestB64u,
    t.newPasswordEnvelopeDigestB64u,
    t.factorResetPolicy,
    t.replacementKeyManifestDigestB64u
  ]);
}
function Fr(e, t) {
  return E(t.relationshipId, "relationshipId"), E(t.helperId, "helperId"), E(t.helperKeyId, "helperKeyId"), I(t.relationshipEpoch, "relationshipEpoch"), O("contact-root", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch
  ]);
}
function Nr(e, t) {
  return Fr(e, t), E(t.requestId, "requestId"), I(t.requestEpoch, "requestEpoch"), ue(t.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), I(t.expiresAt, "expiresAt"), O("contact-transfer", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch,
    t.requestId,
    t.requestEpoch,
    t.requestingDeviceKeyDigestB64u,
    t.expiresAt
  ]);
}
function $r(e, t) {
  return E(t.recipientId, "recipientId"), E(t.recipientKeyId, "recipientKeyId"), E(t.objectId, "objectId"), I(t.objectVersion, "objectVersion"), I(t.scopeEpoch, "scopeEpoch"), I(t.grantEpoch, "grantEpoch"), O("inheritance-grant", e, [
    t.recipientId,
    t.recipientKeyId,
    t.objectId,
    t.objectVersion,
    t.scopeEpoch,
    t.grantEpoch
  ]);
}
function Ct(e, t) {
  if (E(t.operationId, "operationId"), I(t.sourceRootEpoch, "sourceRootEpoch"), I(t.targetRootEpoch, "targetRootEpoch"), t.targetRootEpoch <= t.sourceRootEpoch || e.rootEpoch !== t.targetRootEpoch)
    throw new Error("Migration target root epoch must advance and match the account context");
  if (!/^[0-9a-f]{64}$/.test(t.manifestDigestHex))
    throw new Error("manifestDigestHex must be a lowercase SHA-256 digest");
  if (t.purpose !== "retained-account-hierarchy-rotation")
    throw new Error("Migration purpose is unsupported");
}
const Dt = /* @__PURE__ */ new WeakMap(), Ht = /* @__PURE__ */ new WeakMap();
function ne(e, t) {
  if (Ct(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  I(t.objectVersion, "objectVersion"), t.secretKind === "sharing-private-key" && l(t.publicKeyB64u, 32);
  const r = O("migration-secret", e, [
    t.operationId,
    t.sourceRootEpoch,
    t.targetRootEpoch,
    t.manifestDigestHex,
    t.family,
    t.objectId,
    t.objectVersion,
    t.secretKind,
    t.secretKind === "sharing-private-key" ? t.publicKeyB64u : null,
    t.purpose
  ]);
  return Dt.set(r, t.secretKind), t.secretKind === "sharing-private-key" && Ht.set(r, t.publicKeyB64u), r;
}
function Yr(e) {
  const t = Dt.get(e);
  if (!t) throw new Error("Migration secret context must come from its fixed-schema builder");
  return t;
}
function Gr(e) {
  const t = Ht.get(e);
  if (!t) throw new Error("Migration sharing-key context has no pinned public key");
  return t;
}
function rt(e, t) {
  if (Ct(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  return I(t.objectVersion, "objectVersion"), E(t.recipientId, "recipientId"), E(t.recipientKeyId, "recipientKeyId"), l(t.recipientPublicKeyB64u, 32), O("migration-recipient-grant", e, [
    t.operationId,
    t.sourceRootEpoch,
    t.targetRootEpoch,
    t.manifestDigestHex,
    t.family,
    t.objectId,
    t.objectVersion,
    t.recipientId,
    t.recipientKeyId,
    t.recipientPublicKeyB64u,
    t.purpose
  ]);
}
const fe = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class je {
  #e;
  constructor(t, r, i) {
    A(t, r, i), this.#e = Ke(t);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [fe](t) {
    if (!this.#e)
      throw new Error(`${t} has been disposed`);
    return Ke(this.#e);
  }
}
class le extends je {
  constructor(t) {
    super(t, 32, "Account root");
  }
}
class Wr extends je {
  constructor(t) {
    super(t, 64, "OPAQUE export key");
  }
}
class Tt extends je {
  constructor(t) {
    super(t, 16, "Transfer secret");
  }
}
class he extends je {
  constructor(t) {
    super(t, 32, "Recipient private key");
  }
}
function N(e) {
  return e[fe]("Account root");
}
function zr(e) {
  return e[fe]("OPAQUE export key");
}
function Qr(e) {
  return e[fe]("Transfer secret");
}
function it(e) {
  return e[fe]("Recipient private key");
}
const Et = 1024;
function Vt(e) {
  if (typeof e != "string" || Z(e).length === 0)
    throw new Error("Password must not be empty");
  if (Z(e).length > Et)
    throw new Error(`Password must not exceed ${Et} UTF-8 bytes`);
}
function nt(e) {
  if (e.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function W(e, t, r) {
  try {
    l(e, t);
  } catch {
    throw new Error(`${r} is not a canonical ${t}-byte OPAQUE message`);
  }
}
function Ut(e, t) {
  if (W(e, 32, "OPAQUE server static public key"), t !== void 0) {
    const r = l(e, 32), i = l(t, 32);
    if (!ee(r, i))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function ot(e) {
  nt(e);
  const t = y(e.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", t]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", t])
  };
}
function qt(e) {
  return new Wr(
    l(e, _e.exportKey.bytes)
  );
}
class Jr {
  #e;
  #t;
  #r;
  constructor(t, r, i) {
    this.#e = t, this.#t = r, this.#r = i;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(t, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE registration handle has been consumed or disposed");
    const i = this.#e, n = this.#t;
    W(t, 64, "OPAQUE registration response"), await X.ready;
    try {
      const a = X.client.finishRegistration({
        password: i,
        clientRegistrationState: n,
        registrationResponse: t,
        identifiers: ot(this.#r),
        keyStretching: _e.keyStretching
      });
      return W(a.registrationRecord, 192, "OPAQUE registration record"), Ut(a.serverStaticPublicKey, r), {
        registrationRecord: a.registrationRecord,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: qt(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Ai(e, t) {
  Vt(e), nt(t), await X.ready;
  const r = X.client.startRegistration({ password: e });
  return W(r.registrationRequest, 32, "OPAQUE registration request"), W(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new Jr(e, r.clientRegistrationState, t)
  };
}
class Xr {
  #e;
  #t;
  #r;
  constructor(t, r, i) {
    this.#e = t, this.#t = r, this.#r = i;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(t, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE login handle has been consumed or disposed");
    const i = this.#e, n = this.#t;
    W(t, 320, "OPAQUE login response"), await X.ready;
    try {
      const a = X.client.finishLogin({
        password: i,
        clientLoginState: n,
        loginResponse: t,
        identifiers: ot(this.#r),
        keyStretching: _e.keyStretching
      });
      if (!a)
        throw new Error("OPAQUE authentication failed");
      return W(a.finishLoginRequest, 64, "OPAQUE login finalization"), Ut(a.serverStaticPublicKey, r), {
        finishLoginRequest: a.finishLoginRequest,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: qt(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Mi(e, t) {
  Vt(e), nt(t), await X.ready;
  const r = X.client.startLogin({ password: e });
  return W(r.startLoginRequest, 96, "OPAQUE login request"), W(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new Xr(e, r.clientLoginState, t)
  };
}
const Lt = "xchacha20poly1305-ietf", Ge = 1048576;
function Ft(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protocol envelope must be an object");
  if (m(
    e,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), e.v !== 2 || e.alg !== Lt)
    throw new Error("Unsupported protocol envelope profile");
  const r = l(
    e.nonce_b64u,
    t.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), i = l(e.ciphertext_b64u);
  if (i.length < t.crypto_aead_xchacha20poly1305_ietf_ABYTES || i.length > Ge + t.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: i };
}
async function F(e, t, r) {
  await s.ready;
  const i = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return G(e, t, r, i);
}
async function G(e, t, r, i) {
  await s.ready;
  const n = s;
  if (A(e, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), A(i, n.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(t instanceof Uint8Array) || t.length > Ge)
    throw new Error(`Protocol plaintext must not exceed ${Ge} bytes`);
  const a = n.crypto_aead_xchacha20poly1305_ietf_encrypt(
    t,
    r.bytes(),
    null,
    i,
    e
  );
  return {
    v: 2,
    alg: Lt,
    nonce_b64u: y(i),
    ciphertext_b64u: y(a)
  };
}
async function $(e, t, r) {
  await s.ready;
  const i = s;
  A(e, i.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: n, ciphertext: a } = Ft(t, i);
  try {
    return i.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      a,
      r.bytes(),
      n,
      e
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function Ci(e) {
  await s.ready, Ft(e, s);
  const t = JSON.stringify({
    v: e.v,
    alg: e.alg,
    nonce_b64u: e.nonce_b64u,
    ciphertext_b64u: e.ciphertext_b64u
  });
  return y(await z(Z(t)));
}
function Nt(e) {
  if (e.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function $t(e, t) {
  const r = zr(e);
  try {
    return await k(r, t.bytes(), Fe);
  } finally {
    r.fill(0);
  }
}
async function Zr() {
  return await s.ready, new le(s.randombytes_buf(32));
}
function mt(e) {
  return new le(e);
}
async function ei(e, t, r) {
  Nt(r);
  const i = await $t(t, r), n = N(e);
  try {
    return await F(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function ti(e, t, r) {
  Nt(r);
  const i = await $t(t, r);
  let n;
  try {
    return n = await $(i, e, r), new le(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Di(e, t, r, i, n) {
  const a = await ti(e, t, r);
  try {
    return await ei(a, i, n);
  } finally {
    a.dispose();
  }
}
function Yt(e) {
  if (e.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Gt(e, t) {
  const r = N(e);
  try {
    return await k(r, t.bytes(), Ne);
  } finally {
    r.fill(0);
  }
}
async function ri(e, t, r) {
  Yt(r), A(t, 32, "Object encryption key");
  const i = await Gt(e, r);
  try {
    return await F(i, t, r);
  } finally {
    i.fill(0);
  }
}
async function ii(e, t, r) {
  Yt(r);
  const i = await Gt(e, r);
  let n;
  try {
    return n = await $(i, t, r), A(n, 32, "Object encryption key"), n;
  } catch (a) {
    throw n?.fill(0), a;
  } finally {
    i.fill(0);
  }
}
const Pe = "x25519-xsalsa20poly1305-sealedbox", We = 65536;
async function Hi() {
  await s.ready;
  const e = s.crypto_box_keypair(), t = {
    publicKeyB64u: y(e.publicKey),
    privateKey: new he(e.privateKey)
  };
  return e.privateKey.fill(0), t;
}
function Ti(e) {
  return new he(l(e, 32));
}
async function He(e) {
  await s.ready, A(e, s.crypto_box_SEEDBYTES, "Recipient key seed");
  const t = s.crypto_box_seed_keypair(e), r = {
    publicKeyB64u: y(t.publicKey),
    privateKeyB64u: y(t.privateKey)
  };
  return t.privateKey.fill(0), r;
}
function Wt(e, t) {
  if (!(t instanceof Uint8Array) || t.length > We)
    throw new Error(`Sealed grant payload must not exceed ${We} bytes`);
  return Re([
    "atlaset",
    2,
    "sealed-grant",
    y(e.bytes()),
    y(t)
  ]);
}
function ni(e, t) {
  let r;
  try {
    r = JSON.parse(_t(t));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const i = l(r[3]);
  if (!ee(i, e.bytes()))
    throw new Error("Sealed grant context does not match");
  const n = l(r[4]);
  if (n.length > We)
    throw new Error("Sealed grant payload is too large");
  return n;
}
async function at(e, t, r) {
  await s.ready;
  const i = l(t, s.crypto_box_PUBLICKEYBYTES), n = s.crypto_box_seal(Wt(r, e), i);
  return { v: 2, alg: Pe, ciphertext_b64u: y(n) };
}
async function Te(e, t, r, i) {
  await s.ready;
  const n = s;
  A(i, n.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const a = l(
    t,
    n.crypto_box_PUBLICKEYBYTES
  ), p = n.crypto_box_seed_keypair(i), d = new Uint8Array(p.publicKey.length + a.length);
  d.set(p.publicKey), d.set(a, p.publicKey.length);
  const b = n.crypto_generichash(n.crypto_box_NONCEBYTES, d), j = n.crypto_box_easy(
    Wt(r, e),
    b,
    a,
    p.privateKey
  ), B = new Uint8Array(p.publicKey.length + j.length);
  return B.set(p.publicKey), B.set(j, p.publicKey.length), p.privateKey.fill(0), b.fill(0), d.fill(0), { v: 2, alg: Pe, ciphertext_b64u: y(B) };
}
async function zt(e, t, r, i) {
  if (await s.ready, !e || typeof e != "object" || Array.isArray(e))
    throw new Error("Sealed grant must be an object");
  if (m(
    e,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), e.v !== 2 || e.alg !== Pe)
    throw new Error("Unsupported sealed grant profile");
  const n = l(t, s.crypto_box_PUBLICKEYBYTES), a = it(r), p = l(e.ciphertext_b64u);
  try {
    const d = s.crypto_box_seal_open(p, n, a);
    if (!d)
      throw new Error("Sealed grant authentication failed");
    return ni(i, d);
  } catch (d) {
    throw d instanceof Error && d.message.includes("context") ? d : new Error("Sealed grant authentication failed");
  } finally {
    a.fill(0);
  }
}
async function Vi(e, t, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return A(e, 32, "Object encryption key"), at(e, t, r);
}
async function Ui(e, t, r, i) {
  if (i.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const n = await zt(
    e,
    t,
    r,
    i
  );
  return A(n, 32, "Object encryption key"), n;
}
const Qt = "atlaset-account-migration-catalogue-v1", ze = "retained-account-hierarchy-rotation", ve = /^[a-z][a-z0-9_]{0,63}$/, Qe = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/, be = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, ke = /^[0-9a-f]{64}$/, C = "", oi = 48;
class Jt {
  #e;
  constructor(t) {
    if (t.length !== 32) throw new Error("Legacy migration key must be 32 bytes");
    this.#e = new Uint8Array(t);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  copy() {
    if (!this.#e) throw new Error("Legacy migration key has been disposed");
    return new Uint8Array(this.#e);
  }
}
function Xt(e) {
  return Array.from(e, (t) => t.toString(16).padStart(2, "0")).join("");
}
function S(e) {
  return `${e.family}${C}${e.objectId}${C}${e.objectVersion}`;
}
function se(e, t, r = 0) {
  if (!Number.isSafeInteger(e) || e < r) throw new Error(`${t} is invalid`);
}
function M(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error(`${t} must be an object`);
}
function me(e, t) {
  if (M(e, t), m(e, ["algorithm", "ciphertext", "nonce"], t), e.algorithm !== "xsalsa20-poly1305" || typeof e.ciphertext != "string" || typeof e.nonce != "string")
    throw new Error(`${t} is unsupported or malformed`);
}
function ai(e) {
  switch (M(e, "Migration adapter"), e.kind) {
    case "legacy-object":
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      m(e, ["kind"], "Migration adapter");
      return;
    case "legacy-attachment":
      m(e, ["kind", "parentFamily", "parentObjectId", "parentObjectVersion"], "Migration adapter");
      return;
    case "key-reference":
      m(e, ["kind", "targetFamily", "targetObjectId", "targetObjectVersion"], "Migration adapter");
      return;
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      m(e, ["kind", "groupId"], "Migration adapter");
      return;
    case "recipient-grant":
      m(e, [
        "kind",
        "targetFamily",
        "targetObjectId",
        "targetObjectVersion",
        "recipientId",
        "recipientKeyId",
        "recipientPublicKeyB64u"
      ], "Migration adapter");
      return;
    default:
      throw new Error("Migration adapter is unsupported");
  }
}
function ci(e) {
  switch (e.kind) {
    case "legacy-object":
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      return [e.kind];
    case "legacy-attachment":
      return [e.kind, e.parentFamily, e.parentObjectId, e.parentObjectVersion];
    case "key-reference":
      return [e.kind, e.targetFamily, e.targetObjectId, e.targetObjectVersion];
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      return [e.kind, e.groupId];
    case "recipient-grant":
      return [
        e.kind,
        e.targetFamily,
        e.targetObjectId,
        e.targetObjectVersion,
        e.recipientId,
        e.recipientKeyId,
        e.recipientPublicKeyB64u
      ];
  }
}
function si(e) {
  return [
    e.schema,
    e.deploymentId,
    e.ownerId,
    e.operationId,
    e.sourceRootEpoch,
    e.targetRootEpoch,
    e.purpose,
    e.sourceManifestDigestHex,
    e.entries.map((t) => [
      t.family,
      t.objectId,
      t.objectVersion,
      t.disposition,
      t.sourceDigestHex,
      t.sourceBytes,
      t.requiresKey,
      t.keyPresent,
      t.isBlob,
      t.blockerCode,
      ci(t.adapter)
    ])
  ];
}
async function Zt(e) {
  return Xt(await z(Re(si(e))));
}
function pi(e) {
  if (M(e, "Migration catalogue entry"), m(e, [
    "family",
    "objectId",
    "objectVersion",
    "disposition",
    "sourceDigestHex",
    "sourceBytes",
    "requiresKey",
    "keyPresent",
    "isBlob",
    "blockerCode",
    "adapter"
  ], "Migration catalogue entry"), !ve.test(e.family)) throw new Error("Migration entry family is invalid");
  if (typeof e.objectId != "string" || !Qe.test(e.objectId))
    throw new Error("Migration entry objectId is invalid");
  if (se(e.objectVersion, "Migration entry objectVersion", 1), !["rotate", "recreate", "retire", "preserve"].includes(e.disposition))
    throw new Error("Migration entry disposition is unsupported");
  if (!ke.test(e.sourceDigestHex)) throw new Error("Migration source digest is invalid");
  if (se(e.sourceBytes, "Migration sourceBytes"), typeof e.requiresKey != "boolean" || typeof e.keyPresent != "boolean" || typeof e.isBlob != "boolean")
    throw new Error("Migration entry flags are invalid");
  if (e.blockerCode !== null || e.requiresKey && !e.keyPresent)
    throw new Error("Migration catalogue contains a blocked or missing-key entry");
  const t = e.adapter;
  if (ai(t), t.kind === "legacy-object" && (e.disposition !== "rotate" || !e.requiresKey || e.isBlob))
    throw new Error("Legacy object adapter does not match its manifest entry");
  if (t.kind === "legacy-attachment" && (e.disposition !== "rotate" || !e.requiresKey || !e.isBlob))
    throw new Error("Legacy attachment adapter does not match its manifest entry");
  if (t.kind === "legacy-metadata-key" && (e.disposition !== "rotate" || !e.requiresKey))
    throw new Error("Metadata-key adapter does not match its manifest entry");
  if (t.kind === "retire" && e.disposition !== "retire") throw new Error("Retire adapter mismatch");
  if (t.kind === "preserve" && e.disposition !== "preserve") throw new Error("Preserve adapter mismatch");
  if (t.kind === "recreate-sharing-public" && e.disposition !== "recreate")
    throw new Error("Sharing public-key adapter must recreate authority");
  if (t.kind === "rotate-sharing-private" && e.disposition !== "rotate")
    throw new Error("Sharing private-key adapter must rotate authority");
  if (t.kind === "key-reference" && e.disposition !== "rotate")
    throw new Error("Key reference adapter must rotate authority");
  if (t.kind === "recipient-grant" && e.disposition !== "recreate")
    throw new Error("Recipient-grant adapter must recreate authority");
}
async function ct(e) {
  if (M(e, "Account migration catalogue"), m(e, [
    "schema",
    "deploymentId",
    "ownerId",
    "operationId",
    "sourceRootEpoch",
    "targetRootEpoch",
    "purpose",
    "sourceManifestDigestHex",
    "entries",
    "digestHex"
  ], "Account migration catalogue"), !e || e.schema !== Qt)
    throw new Error("Unsupported account migration catalogue");
  if (jt({
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }), !be.test(e.operationId))
    throw new Error("Migration operationId is invalid");
  if (se(e.sourceRootEpoch, "sourceRootEpoch"), se(e.targetRootEpoch, "targetRootEpoch", 1), e.targetRootEpoch <= e.sourceRootEpoch) throw new Error("Migration target epoch must advance");
  if (e.purpose !== ze) throw new Error("Migration purpose is unsupported");
  if (!ke.test(e.sourceManifestDigestHex))
    throw new Error("Migration source manifest digest is invalid");
  if (!Array.isArray(e.entries) || e.entries.length < 1 || e.entries.length > 1e5)
    throw new Error("Migration catalogue size is invalid");
  let t = "";
  const r = /* @__PURE__ */ new Set();
  for (const a of e.entries) {
    pi(a);
    const p = S(a);
    if (r.has(p)) throw new Error("Migration catalogue contains a duplicate entry");
    if (t && p <= t) throw new Error("Migration catalogue is not canonically ordered");
    r.add(p), t = p;
  }
  if (!ke.test(e.digestHex) || await Zt(e) !== e.digestHex)
    throw new Error("Migration catalogue digest does not match");
  for (const a of e.entries) {
    const p = a.adapter;
    if ("targetFamily" in p) {
      if (!ve.test(p.targetFamily) || !Qe.test(p.targetObjectId))
        throw new Error("Migration adapter target is invalid");
      se(p.targetObjectVersion, "Migration adapter targetObjectVersion", 1);
    }
    if (p.kind === "legacy-attachment") {
      if (!ve.test(p.parentFamily) || !Qe.test(p.parentObjectId))
        throw new Error("Migration attachment parent is invalid");
      se(p.parentObjectVersion, "Migration attachment parentObjectVersion", 1);
    }
    if ((p.kind === "recreate-sharing-public" || p.kind === "rotate-sharing-private") && !be.test(p.groupId))
      throw new Error("Migration sharing groupId is invalid");
    if (p.kind === "recipient-grant") {
      if (!be.test(p.recipientId) || !be.test(p.recipientKeyId))
        throw new Error("Migration recipient grant identity is invalid");
      l(p.recipientPublicKeyB64u, 32);
    }
    if ("targetFamily" in p) {
      const d = `${p.targetFamily}${C}${p.targetObjectId}${C}${p.targetObjectVersion}`;
      if (!r.has(d)) throw new Error("Migration adapter references an absent object");
    }
    if (p.kind === "legacy-attachment") {
      const d = `${p.parentFamily}${C}${p.parentObjectId}${C}${p.parentObjectVersion}`;
      if (!r.has(d)) throw new Error("Migration attachment references an absent parent");
    }
  }
  const i = e.entries.flatMap((a) => a.adapter.kind === "recreate-sharing-public" ? [{ entry: a, groupId: a.adapter.groupId }] : []), n = e.entries.flatMap((a) => a.adapter.kind === "rotate-sharing-private" ? [{ entry: a, groupId: a.adapter.groupId }] : []);
  if (i.length !== n.length || i.some((a) => !n.some((p) => p.groupId === a.groupId)))
    throw new Error("Migration sharing hierarchy is incomplete");
  if (i.length > 1) throw new Error("Multiple migration sharing hierarchies are unsupported");
}
async function qi(e, t) {
  if (await s.ready, typeof e != "string" || e.length < 1) throw new Error("Migration password is required");
  if (!(t instanceof Uint8Array) || t.length !== s.crypto_pwhash_SALTBYTES)
    throw new Error(`Migration salt must be ${s.crypto_pwhash_SALTBYTES} bytes`);
  const r = s.from_string(e), i = s.crypto_pwhash(
    32,
    r,
    t,
    s.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    s.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    s.crypto_pwhash_ALG_DEFAULT
  );
  try {
    return new Jt(i);
  } finally {
    i.fill(0), r.fill(0);
  }
}
function er(e) {
  if (!(e instanceof Jt)) throw new Error("Legacy migration key is not package-owned");
  return e.copy();
}
async function Ve(e, t) {
  await s.ready;
  let r;
  try {
    r = s.from_base64(t);
  } catch {
    throw new Error("Legacy envelope is invalid");
  }
  if (r.length <= s.crypto_secretbox_NONCEBYTES + s.crypto_secretbox_MACBYTES)
    throw new Error("Legacy envelope is invalid");
  const i = r.slice(0, s.crypto_secretbox_NONCEBYTES), n = r.slice(s.crypto_secretbox_NONCEBYTES), a = s.crypto_secretbox_open_easy(n, i, e);
  if (!a) throw new Error("Legacy envelope authentication failed");
  return a;
}
function st(e) {
  return {
    operationId: e.operationId,
    sourceRootEpoch: e.sourceRootEpoch,
    targetRootEpoch: e.targetRootEpoch,
    manifestDigestHex: e.digestHex,
    purpose: e.purpose
  };
}
async function xe(e, t) {
  const r = N(e);
  try {
    return await k(r, t.bytes(), Ye);
  } finally {
    r.fill(0);
  }
}
async function yi(e, t, r) {
  if (r.kind !== "migration-secret") throw new Error("Migration secret context is required");
  if (Yr(r) !== "sharing-private-key")
    throw new Error("Migration sharing-private-key context is required");
  const i = await xe(e, r);
  let n;
  try {
    n = await $(i, t, r);
    const a = s.crypto_scalarmult_base(n), p = l(Gr(r), 32);
    try {
      if (!ee(a, p))
        throw new Error("Migrated sharing private key does not match its pinned public key");
    } finally {
      a.fill(0), p.fill(0);
    }
    return new he(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function tr(e) {
  const t = {
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  };
  return ne(t, {
    ...st(e),
    secretKind: "target-root",
    family: "account_root",
    objectId: e.ownerId,
    objectVersion: e.targetRootEpoch
  });
}
async function li(e, t, r) {
  await ct(r);
  const i = er(e);
  let n;
  try {
    return n = await $(i, t, tr(r)), new le(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function L(e) {
  return Xt(await z(Re(e)));
}
function J(e) {
  return [e.v, e.alg, e.nonce_b64u, e.ciphertext_b64u];
}
function di(e) {
  return [e.algorithm, e.nonce, e.ciphertext];
}
function ye(e) {
  return [e.v, e.algorithm, e.slot, di(e.envelope)];
}
function rr(e) {
  return [e.v, e.alg, e.ciphertext_b64u];
}
function Ue(e, t) {
  if (M(e, t), m(e, ["v", "algorithm", "slot", "envelope"], t), e.v !== 1 || e.algorithm !== "xsalsa20-poly1305" || typeof e.slot != "string" || !ve.test(e.slot))
    throw new Error(`${t} is unsupported or malformed`);
  me(e.envelope, `${t} envelope`);
}
function It(e, t, r) {
  const i = S(t);
  if (e && i <= e) throw new Error(`${r} is duplicated or not canonically ordered`);
  return i;
}
async function Li(e, t, r) {
  if (await s.ready, await ct(t), M(r, "Staged account hierarchy"), m(r, [
    "v",
    "targetRootEnvelope",
    "sourceManifestDigestHex",
    "catalogueDigestHex",
    "stagingDigestHex",
    "stagedObjects",
    "stagedAttachments",
    "recipientGrants",
    "metadataLookupKeyEnvelope",
    "sharingHierarchy"
  ], "Staged account hierarchy"), r.v !== 1 || r.sourceManifestDigestHex !== t.sourceManifestDigestHex || r.catalogueDigestHex !== t.digestHex || !ke.test(r.stagingDigestHex) || !Array.isArray(r.stagedObjects) || !Array.isArray(r.stagedAttachments) || !Array.isArray(r.recipientGrants))
    throw new Error("Staged account hierarchy does not match its catalogue");
  const i = t.entries.filter((u) => u.adapter.kind === "legacy-object"), n = t.entries.filter((u) => u.adapter.kind === "legacy-attachment"), a = t.entries.filter((u) => u.adapter.kind === "recipient-grant"), p = t.entries.filter((u) => u.adapter.kind === "legacy-metadata-key"), d = t.entries.filter((u) => u.adapter.kind === "recreate-sharing-public"), b = t.entries.filter((u) => u.adapter.kind === "rotate-sharing-private");
  if (r.stagedObjects.length !== i.length || r.stagedAttachments.length !== n.length || r.recipientGrants.length !== a.length || r.metadataLookupKeyEnvelope !== null != (p.length === 1) || r.sharingHierarchy !== null != (d.length === 1))
    throw new Error("Staged account hierarchy is incomplete or contains extras");
  const j = await li(
    e,
    r.targetRootEnvelope,
    t
  ), B = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, H = st(t), T = /* @__PURE__ */ new Map();
  try {
    let u = "";
    for (const o of r.stagedObjects) {
      if (M(o, "Staged migration object"), m(o, [
        "v",
        "family",
        "objectId",
        "objectVersion",
        "sourceDigestHex",
        "wrappedOek",
        "ciphertext",
        "outputDigestHex"
      ], "Staged migration object"), o.v !== 1 || typeof o.family != "string" || typeof o.objectId != "string" || !Number.isSafeInteger(o.objectVersion) || typeof o.sourceDigestHex != "string" || typeof o.outputDigestHex != "string" || !Array.isArray(o.ciphertext) || o.ciphertext.length < 1 || o.ciphertext.length > 256)
        throw new Error("Staged migration object is malformed");
      u = It(u, o, "Staged migration objects");
      const K = i.find((f) => S(f) === S(o));
      if (!K || o.sourceDigestHex !== K.sourceDigestHex)
        throw new Error("Staged migration object does not match its catalogue");
      const g = await ii(
        j,
        o.wrappedOek,
        Ze(B, o.objectId)
      );
      try {
        const f = /* @__PURE__ */ new Set();
        for (const h of o.ciphertext) {
          if (Ue(h, "Staged migration ciphertext"), f.has(h.slot)) throw new Error("Staged migration ciphertext slot is duplicated");
          f.add(h.slot), await pe(h.envelope, g);
        }
        const c = await L([
          1,
          t.digestHex,
          o.family,
          o.objectId,
          o.objectVersion,
          o.sourceDigestHex,
          J(o.wrappedOek),
          o.ciphertext.map(ye)
        ]);
        if (o.outputDigestHex !== c) throw new Error("Staged migration object digest does not match");
        T.set(S(o), new Uint8Array(g));
      } finally {
        g.fill(0);
      }
    }
    u = "";
    for (const o of r.stagedAttachments) {
      if (M(o, "Staged migration attachment"), m(o, [
        "v",
        "family",
        "objectId",
        "objectVersion",
        "sourceDigestHex",
        "parentFamily",
        "parentObjectId",
        "parentObjectVersion",
        "encryptedFileKey",
        "encryptedFileData",
        "outputDigestHex"
      ], "Staged migration attachment"), o.v !== 1 || typeof o.family != "string" || typeof o.objectId != "string" || !Number.isSafeInteger(o.objectVersion) || typeof o.sourceDigestHex != "string" || typeof o.parentFamily != "string" || typeof o.parentObjectId != "string" || !Number.isSafeInteger(o.parentObjectVersion) || typeof o.outputDigestHex != "string")
        throw new Error("Staged migration attachment is malformed");
      u = It(u, o, "Staged migration attachments");
      const K = n.find((w) => S(w) === S(o));
      if (!K || K.adapter.kind !== "legacy-attachment" || o.sourceDigestHex !== K.sourceDigestHex || o.parentFamily !== K.adapter.parentFamily || o.parentObjectId !== K.adapter.parentObjectId || o.parentObjectVersion !== K.adapter.parentObjectVersion)
        throw new Error("Staged migration attachment does not match its catalogue");
      if (Ue(o.encryptedFileKey, "Staged migration file-key ciphertext"), Ue(o.encryptedFileData, "Staged migration file-data ciphertext"), o.encryptedFileKey.slot !== "encrypted_file_key" || o.encryptedFileData.slot !== "encrypted_file_data")
        throw new Error("Staged migration attachment slots are invalid");
      const g = `${o.parentFamily}${C}${o.parentObjectId}${C}${o.parentObjectVersion}`, f = T.get(g);
      if (!f) throw new Error("Staged migration attachment parent key is unavailable");
      const c = await pe(o.encryptedFileKey.envelope, f);
      if (!c || typeof c != "object" || Array.isArray(c) || Object.keys(c).length !== 1 || !Array.isArray(c.dek) || c.dek.length !== 32 || c.dek.some((w) => !Number.isInteger(w) || w < 0 || w > 255))
        throw new Error("Staged migration attachment key payload is invalid");
      const h = Uint8Array.from(c.dek);
      try {
        await pe(o.encryptedFileData.envelope, h);
      } finally {
        h.fill(0);
      }
      const x = await L([
        1,
        t.digestHex,
        o.family,
        o.objectId,
        o.objectVersion,
        o.sourceDigestHex,
        o.parentFamily,
        o.parentObjectId,
        o.parentObjectVersion,
        ye(o.encryptedFileKey),
        ye(o.encryptedFileData)
      ]);
      if (o.outputDigestHex !== x) throw new Error("Staged migration attachment digest does not match");
    }
    if (r.metadataLookupKeyEnvelope) {
      const o = p[0], K = ne(B, {
        ...H,
        secretKind: "metadata-lookup-key",
        family: o.family,
        objectId: o.objectId,
        objectVersion: o.objectVersion
      }), g = await xe(j, K);
      let f;
      try {
        if (f = await $(g, r.metadataLookupKeyEnvelope, K), f.length !== 32) throw new Error("Staged metadata lookup key has invalid length");
      } finally {
        g.fill(0), f?.fill(0);
      }
    }
    if (r.sharingHierarchy) {
      const o = r.sharingHierarchy;
      M(o, "Staged sharing hierarchy"), m(o, [
        "v",
        "groupId",
        "publicKeyB64u",
        "privateKeyEnvelope",
        "outputDigestHex"
      ], "Staged sharing hierarchy");
      const K = d[0], g = b[0];
      if (o.v !== 1 || K.adapter.kind !== "recreate-sharing-public" || g.adapter.kind !== "rotate-sharing-private" || o.groupId !== K.adapter.groupId || o.groupId !== g.adapter.groupId || typeof o.publicKeyB64u != "string" || typeof o.outputDigestHex != "string")
        throw new Error("Staged sharing hierarchy does not match its catalogue");
      l(o.publicKeyB64u, 32);
      const f = await L([
        1,
        t.digestHex,
        o.groupId,
        o.publicKeyB64u,
        J(o.privateKeyEnvelope)
      ]);
      if (o.outputDigestHex !== f) throw new Error("Staged sharing hierarchy digest does not match");
      const c = ne(B, {
        ...H,
        secretKind: "sharing-private-key",
        family: g.family,
        objectId: g.objectId,
        objectVersion: g.objectVersion,
        publicKeyB64u: o.publicKeyB64u
      });
      (await yi(
        j,
        o.privateKeyEnvelope,
        c
      )).dispose();
    }
    const P = new Set(a);
    for (const o of r.recipientGrants) {
      if (M(o, "Staged migration recipient grant"), m(o, [
        "v",
        "family",
        "objectId",
        "objectVersion",
        "recipientId",
        "recipientKeyId",
        "recipientPublicKeyB64u",
        "grant",
        "outputDigestHex"
      ], "Staged migration recipient grant"), o.v !== 1 || typeof o.family != "string" || typeof o.objectId != "string" || !Number.isSafeInteger(o.objectVersion) || typeof o.recipientId != "string" || typeof o.recipientKeyId != "string" || typeof o.recipientPublicKeyB64u != "string" || typeof o.outputDigestHex != "string")
        throw new Error("Staged migration recipient grant is malformed");
      if (M(o.grant, "Staged migration sealed grant"), m(o.grant, ["v", "alg", "ciphertext_b64u"], "Staged migration sealed grant"), o.grant.v !== 2 || o.grant.alg !== Pe || typeof o.grant.ciphertext_b64u != "string")
        throw new Error("Staged migration sealed grant is unsupported");
      l(o.recipientPublicKeyB64u, 32);
      const K = l(o.grant.ciphertext_b64u);
      if (K.length <= oi || K.length > 65536)
        throw new Error("Staged migration sealed grant has invalid length");
      const g = [];
      for (const f of P) {
        if (f.adapter.kind !== "recipient-grant" || f.adapter.targetFamily !== o.family || f.adapter.targetObjectId !== o.objectId || f.adapter.targetObjectVersion !== o.objectVersion || f.adapter.recipientId !== o.recipientId || f.adapter.recipientKeyId !== o.recipientKeyId || f.adapter.recipientPublicKeyB64u !== o.recipientPublicKeyB64u) continue;
        const c = rt(B, {
          ...H,
          family: o.family,
          objectId: o.objectId,
          objectVersion: o.objectVersion,
          recipientId: o.recipientId,
          recipientKeyId: o.recipientKeyId,
          recipientPublicKeyB64u: o.recipientPublicKeyB64u
        });
        await L([
          1,
          t.digestHex,
          f.family,
          f.objectId,
          f.sourceDigestHex,
          c.kind,
          rr(o.grant)
        ]) === o.outputDigestHex && g.push(f);
      }
      if (g.length !== 1) throw new Error("Staged migration recipient grant does not match its catalogue");
      P.delete(g[0]);
    }
    if (P.size !== 0) throw new Error("Staged migration recipient grants are incomplete");
    const V = await L([
      1,
      t.digestHex,
      J(r.targetRootEnvelope),
      r.stagedObjects.map((o) => o.outputDigestHex),
      r.stagedAttachments.map((o) => o.outputDigestHex),
      r.recipientGrants.map((o) => o.outputDigestHex),
      r.metadataLookupKeyEnvelope ? J(r.metadataLookupKeyEnvelope) : null,
      r.sharingHierarchy?.outputDigestHex ?? null
    ]);
    if (V !== r.stagingDigestHex)
      throw new Error("Staged account hierarchy digest does not match");
    return {
      v: 1,
      targetRoot: j,
      sourceManifestDigestHex: r.sourceManifestDigestHex,
      catalogueDigestHex: r.catalogueDigestHex,
      stagingDigestHex: V,
      targetRootEpoch: t.targetRootEpoch,
      stagedObjectCount: r.stagedObjects.length,
      stagedAttachmentCount: r.stagedAttachments.length,
      recipientGrantCount: r.recipientGrants.length,
      metadataLookupKeyPresent: r.metadataLookupKeyEnvelope !== null,
      sharingHierarchyPresent: r.sharingHierarchy !== null
    };
  } catch (u) {
    throw j.dispose(), u;
  } finally {
    for (const u of T.values()) u.fill(0);
  }
}
function ui(e, t) {
  if (!Array.isArray(t)) throw new Error("Migration sources must be an array");
  const r = /* @__PURE__ */ new Map();
  for (const n of t) {
    M(n, "Migration source");
    const a = ["kind", "family", "objectId", "objectVersion", "sourceDigestHex"];
    if (n.kind === "legacy-object") {
      if (m(n, [...a, "encryptedOek", "payloads"], "Migration source"), typeof n.encryptedOek != "string" || !Array.isArray(n.payloads) || n.payloads.length < 1 || n.payloads.length > 256)
        throw new Error("Migration object source is malformed");
      for (const b of n.payloads)
        M(b, "Migration object payload"), m(b, ["slot", "envelope"], "Migration object payload"), me(b.envelope, "Migration object envelope");
    } else if (n.kind === "legacy-attachment")
      m(n, [...a, "encryptedFileKey", "encryptedFileData"], "Migration source"), me(n.encryptedFileKey, "Migration attachment key envelope"), me(n.encryptedFileData, "Migration attachment data envelope");
    else if (n.kind === "legacy-metadata-key") {
      if (m(n, [...a, "encryptedMetadataLookupKey"], "Migration source"), typeof n.encryptedMetadataLookupKey != "string")
        throw new Error("Migration metadata-key source is malformed");
    } else
      throw new Error("Migration source adapter is unsupported");
    const p = S(n);
    if (r.has(p)) throw new Error("Migration sources contain a duplicate entry");
    const d = e.entries.find((b) => S(b) === p);
    if (!d || d.adapter.kind !== n.kind || d.sourceDigestHex !== n.sourceDigestHex)
      throw new Error("Migration source does not match the immutable catalogue");
    r.set(p, n);
  }
  const i = e.entries.filter((n) => ["legacy-object", "legacy-attachment", "legacy-metadata-key"].includes(n.adapter.kind));
  if (r.size !== i.length || i.some((n) => !r.has(S(n))))
    throw new Error("Migration sources are incomplete or contain extras");
  return r;
}
async function Fi(e, t, r) {
  await s.ready, await ct(t);
  const i = ui(t, r), n = er(e), a = await Zr(), p = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, d = st(t), b = /* @__PURE__ */ new Map(), j = [], B = [], H = [];
  let T = null, u = null;
  try {
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-object") continue;
      const h = i.get(S(c)), x = await Ve(n, h.encryptedOek), w = s.randombytes_buf(32);
      try {
        if (x.length !== 32) throw new Error("Legacy object key has invalid length");
        const _ = /* @__PURE__ */ new Set(), D = [];
        for (const R of h.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(R.slot) || _.has(R.slot))
            throw new Error("Migration payload slot is invalid or duplicated");
          _.add(R.slot);
          const Y = await pe(R.envelope, x);
          D.push({
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: R.slot,
            envelope: await De(Y, w)
          });
        }
        if (D.length < 1) throw new Error("Migration object has no ciphertext payload");
        const te = await ri(
          a,
          w,
          Ze(p, c.objectId)
        ), U = await L([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.objectVersion,
          c.sourceDigestHex,
          J(te),
          D.map(ye)
        ]);
        j.push({
          v: 1,
          family: c.family,
          objectId: c.objectId,
          objectVersion: c.objectVersion,
          sourceDigestHex: c.sourceDigestHex,
          wrappedOek: te,
          ciphertext: D,
          outputDigestHex: U
        }), b.set(S(c), new Uint8Array(w));
      } finally {
        x.fill(0), w.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-attachment") continue;
      const h = i.get(S(c)), x = `${c.adapter.parentFamily}${C}${c.adapter.parentObjectId}${C}${c.adapter.parentObjectVersion}`, w = b.get(x);
      if (!w) throw new Error("Migration attachment parent key is unavailable");
      const _ = t.entries.find((R) => S(R) === x), D = i.get(x), te = await Ve(n, D.encryptedOek), U = s.randombytes_buf(32);
      try {
        const R = await pe(h.encryptedFileKey, te);
        if (!R || !Array.isArray(R.dek) || R.dek.length !== 32 || R.dek.some((Q) => !Number.isInteger(Q) || Q < 0 || Q > 255))
          throw new Error("Legacy attachment key payload is invalid");
        const Y = Uint8Array.from(R.dek);
        try {
          const Q = await pe(h.encryptedFileData, Y), oe = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_key",
            envelope: await De({ dek: Array.from(U) }, w)
          }, ae = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_data",
            envelope: await De(Q, U)
          }, ge = await L([
            1,
            t.digestHex,
            c.family,
            c.objectId,
            c.objectVersion,
            c.sourceDigestHex,
            _.family,
            _.objectId,
            _.objectVersion,
            ye(oe),
            ye(ae)
          ]);
          B.push({
            v: 1,
            family: c.family,
            objectId: c.objectId,
            objectVersion: c.objectVersion,
            sourceDigestHex: c.sourceDigestHex,
            parentFamily: _.family,
            parentObjectId: _.objectId,
            parentObjectVersion: _.objectVersion,
            encryptedFileKey: oe,
            encryptedFileData: ae,
            outputDigestHex: ge
          });
        } finally {
          Y.fill(0);
        }
      } finally {
        te.fill(0), U.fill(0);
      }
    }
    const P = t.entries.find((c) => c.adapter.kind === "legacy-metadata-key");
    if (P) {
      if (t.entries.filter((D) => D.adapter.kind === "legacy-metadata-key").length !== 1)
        throw new Error("Multiple metadata lookup keys are unsupported");
      const c = i.get(S(P)), h = await Ve(n, c.encryptedMetadataLookupKey), x = s.randombytes_buf(32), w = ne(p, {
        ...d,
        secretKind: "metadata-lookup-key",
        family: P.family,
        objectId: P.objectId,
        objectVersion: P.objectVersion
      }), _ = await xe(a, w);
      try {
        if (h.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
        T = await F(_, x, w);
      } finally {
        h.fill(0), x.fill(0), _.fill(0);
      }
    }
    const V = t.entries.find((c) => c.adapter.kind === "recreate-sharing-public"), o = t.entries.find((c) => c.adapter.kind === "rotate-sharing-private");
    if (V && o && V.adapter.kind === "recreate-sharing-public" && o.adapter.kind === "rotate-sharing-private") {
      const c = s.crypto_box_keypair(), h = y(c.publicKey), x = ne(p, {
        ...d,
        secretKind: "sharing-private-key",
        family: o.family,
        objectId: o.objectId,
        objectVersion: o.objectVersion,
        publicKeyB64u: h
      }), w = await xe(a, x);
      try {
        const _ = await F(w, c.privateKey, x);
        u = {
          v: 1,
          groupId: V.adapter.groupId,
          publicKeyB64u: h,
          privateKeyEnvelope: _,
          outputDigestHex: await L([
            1,
            t.digestHex,
            V.adapter.groupId,
            h,
            J(_)
          ])
        };
      } finally {
        c.privateKey.fill(0), w.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "recipient-grant") continue;
      const h = `${c.adapter.targetFamily}${C}${c.adapter.targetObjectId}${C}${c.adapter.targetObjectVersion}`, x = b.get(h);
      if (!x) throw new Error("Migration recipient grant target key is unavailable");
      const w = rt(p, {
        ...d,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u
      }), _ = await at(x, c.adapter.recipientPublicKeyB64u, w);
      H.push({
        v: 1,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u,
        grant: _,
        outputDigestHex: await L([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          w.kind,
          rr(_)
        ])
      });
    }
    const K = N(a);
    let g;
    try {
      g = await F(
        n,
        K,
        tr(t)
      );
    } finally {
      K.fill(0);
    }
    const f = await L([
      1,
      t.digestHex,
      J(g),
      j.map((c) => c.outputDigestHex),
      B.map((c) => c.outputDigestHex),
      H.map((c) => c.outputDigestHex),
      T ? J(T) : null,
      u?.outputDigestHex ?? null
    ]);
    return {
      v: 1,
      targetRoot: a,
      targetRootEnvelope: g,
      sourceManifestDigestHex: t.sourceManifestDigestHex,
      catalogueDigestHex: t.digestHex,
      stagingDigestHex: f,
      stagedObjects: j,
      stagedAttachments: B,
      recipientGrants: H,
      metadataLookupKeyEnvelope: T,
      sharingHierarchy: u
    };
  } catch (P) {
    throw a.dispose(), P;
  } finally {
    n.fill(0);
    for (const P of b.values()) P.fill(0);
  }
}
function ir(e) {
  if (e.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  Bt(e);
}
async function nr(e, t) {
  const r = N(e);
  try {
    return await k(r, t.bytes(), Kt);
  } finally {
    r.fill(0);
  }
}
async function or(e, t) {
  await s.ready, A(e, s.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = s.crypto_scalarmult_base(e), i = l(
    Bt(t),
    s.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!ee(r, i))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function Ni(e, t, r) {
  ir(r);
  const i = it(t);
  let n;
  try {
    return await or(i, r), n = await nr(e, r), await F(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function $i(e, t, r) {
  ir(r);
  const i = await nr(e, r);
  let n;
  try {
    return n = await $(i, t, r), await or(n, r), new he(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function ar(e) {
  if (e.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  Ot(e);
}
async function cr(e, t) {
  const r = N(e);
  try {
    return await k(
      r,
      t.bytes(),
      vt
    );
  } finally {
    r.fill(0);
  }
}
async function sr(e, t) {
  await s.ready, A(e, s.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = s.crypto_scalarmult_base(e), i = l(
    Ot(t),
    s.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!ee(r, i))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function Yi(e, t, r) {
  ar(r);
  const i = it(t);
  let n;
  try {
    return await sr(i, r), n = await cr(e, r), await F(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Gi(e, t, r) {
  ar(r);
  const i = await cr(e, r);
  let n;
  try {
    return n = await $(i, t, r), await sr(n, r), new he(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
const pt = 16;
function pr(e) {
  if (e.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function fi(e) {
  if (typeof e != "string" || !jr(e, de))
    throw new Error("Recovery phrase is invalid");
  let t;
  try {
    t = new Uint8Array(Pr(e, de));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (t.length !== pt || Je(t, de) !== e)
    throw t.fill(0), new Error("Recovery phrase is invalid");
  return t;
}
async function yr(e, t) {
  return k(e, t.bytes(), $e);
}
async function Wi(e, t) {
  const r = crypto.getRandomValues(new Uint8Array(pt));
  return hi(e, t, r);
}
async function hi(e, t, r) {
  pr(t), A(r, pt, "Recovery entropy");
  const i = new Uint8Array(r), n = N(e);
  let a;
  try {
    const p = Je(i, de);
    return a = await yr(i, t), {
      phrase: p,
      envelope: await F(a, n, t)
    };
  } finally {
    i.fill(0), n.fill(0), a?.fill(0);
  }
}
async function zi(e, t, r) {
  pr(r);
  const i = fi(e);
  let n, a;
  try {
    return n = await yr(i, r), a = await $(n, t, r), new le(a);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    i.fill(0), n?.fill(0), a?.fill(0);
  }
}
const lr = "ed25519-sha256-context-v2";
async function dr(e, t) {
  await s.ready;
  const r = N(e);
  let i;
  try {
    return i = await k(
      r,
      At(t).bytes(),
      Sr
    ), s.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function gi(e, t) {
  const r = await dr(e, t);
  try {
    return y(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function wi(e, t, r) {
  await s.ready;
  const i = tt(t, r), n = await z(i.bytes()), a = await dr(e, t);
  try {
    return {
      v: 2,
      alg: lr,
      challenge_digest_b64u: y(n),
      signature_b64u: y(s.crypto_sign_detached(n, a.privateKey))
    };
  } finally {
    n.fill(0), a.privateKey.fill(0);
  }
}
async function Qi(e, t, r, i, n) {
  if (await s.ready, !Number.isSafeInteger(n) || n < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!i || typeof i != "object" || Array.isArray(i))
    throw new Error("Recovery proof must be an object");
  if (m(
    i,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), i.v !== 2 || i.alg !== lr)
    throw new Error("Unsupported recovery proof profile");
  const a = l(e, s.crypto_sign_PUBLICKEYBYTES), p = l(i.signature_b64u, s.crypto_sign_BYTES), d = l(i.challenge_digest_b64u, 32), b = await z(tt(t, r).bytes());
  return r.expiresAt < n || !ee(d, b) ? !1 : s.crypto_sign_verify_detached(p, b, a);
}
const ur = "ed25519-sha256-inheritance-context-v2";
async function bi(e, t) {
  await s.ready;
  const r = N(e);
  let i;
  try {
    return i = await k(
      r,
      Mt(t).bytes(),
      Or
    ), s.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function Ei(e, t, r) {
  await s.ready;
  const i = await z(et(t, r).bytes()), n = await bi(e, t);
  try {
    return {
      publicKeyB64u: y(n.publicKey),
      proof: {
        v: 2,
        alg: ur,
        context_digest_b64u: y(i),
        signature_b64u: y(s.crypto_sign_detached(i, n.privateKey))
      }
    };
  } finally {
    i.fill(0), n.privateKey.fill(0);
  }
}
async function Ji(e, t, r, i) {
  if (await s.ready, !i || typeof i != "object" || Array.isArray(i))
    throw new Error("Inheritance manifest proof must be an object");
  if (m(
    i,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), i.v !== 2 || i.alg !== ur)
    throw new Error("Unsupported inheritance manifest proof profile");
  const n = l(e, s.crypto_sign_PUBLICKEYBYTES), a = l(i.signature_b64u, s.crypto_sign_BYTES), p = l(i.context_digest_b64u, 32), d = await z(et(t, r).bytes());
  return ee(p, d) ? s.crypto_sign_verify_detached(a, d, n) : !1;
}
const yt = 16, Ie = 26, mi = 4, Ii = Z("atlaset-transfer-code-v2"), Ki = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function vi(e, t) {
  const r = new Uint8Array(e.length + t.length);
  return r.set(e), r.set(t, e.length), r;
}
function ki(e) {
  return e.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function fr(e) {
  const t = vi(Ii, e), r = await z(t);
  t.fill(0);
  const i = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), i.map((n) => Ki[n]).join("");
}
function xi(e) {
  return e.match(/.{1,6}/g)?.join("-") ?? e;
}
async function Xi() {
  const e = crypto.getRandomValues(new Uint8Array(yt));
  return hr(e);
}
async function hr(e) {
  A(e, yt, "Transfer secret");
  const t = new Uint8Array(e), r = Le.encode(t);
  if (r.length !== Ie)
    throw t.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const i = await fr(t), n = new Tt(t);
  return t.fill(0), { code: xi(`${r}${i}`), secret: n };
}
async function Zi(e) {
  if (typeof e != "string" || !/^[0-9A-Za-z -]+$/.test(e))
    throw new Error("Transfer code is invalid");
  const t = ki(e.replace(/[ -]/g, ""));
  if (t.length !== Ie + mi)
    throw new Error("Transfer code is invalid");
  const r = t.slice(0, Ie);
  let i;
  try {
    i = Le.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (i.length !== yt || Le.encode(i) !== r || t.slice(Ie) !== await fr(i))
    throw i.fill(0), new Error("Transfer code is invalid");
  return new Tt(i);
}
function gr(e) {
  if (e.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function wr(e, t) {
  const r = Qr(e);
  try {
    return await k(r, t.bytes(), xt);
  } finally {
    r.fill(0);
  }
}
async function en(e, t, r) {
  gr(r);
  const i = await wr(t, r);
  try {
    return await F(i, e, r);
  } finally {
    i.fill(0);
  }
}
async function tn(e, t, r) {
  gr(r);
  const i = await wr(t, r);
  try {
    return await $(i, e, r);
  } finally {
    i.fill(0);
  }
}
function lt(e) {
  if (e.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function _i(e) {
  return Z(
    JSON.stringify({
      v: e.v,
      alg: e.alg,
      nonce_b64u: e.nonce_b64u,
      ciphertext_b64u: e.ciphertext_b64u
    })
  );
}
function Ri(e) {
  let t;
  try {
    t = JSON.parse(_t(e));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protected contact packet is malformed");
  const r = t;
  if (m(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function rn(e, t, r) {
  lt(r), await s.ready;
  const i = s.randombytes_buf(32), n = N(e);
  let a;
  try {
    a = await k(i, r.bytes(), kt);
    const p = await F(a, n, r), d = await at(
      _i(p),
      t,
      r
    );
    return {
      v: 2,
      service_complement_b64u: y(i),
      sealed_packet: d
    };
  } finally {
    i.fill(0), n.fill(0), a?.fill(0);
  }
}
async function nn(e, t, r, i) {
  lt(i);
  const n = await zt(
    e,
    t,
    r,
    i
  );
  return Ri(n);
}
async function on(e, t, r) {
  lt(r);
  const i = l(t, 32);
  let n, a;
  try {
    return n = await k(i, r.bytes(), kt), a = await $(n, e, r), new le(a);
  } finally {
    i.fill(0), n?.fill(0), a?.fill(0);
  }
}
function v(e, t = 0) {
  return Uint8Array.from({ length: e }, (r, i) => i + t & 255);
}
function ce(e) {
  return y(new Uint8Array(32).fill(e));
}
async function an() {
  const e = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, t = v(32, 64), r = mt(t), i = v(64), n = Vr(e, 7), a = Tr(e, 7), p = await k(
    i,
    n.bytes(),
    Fe
  ), d = await G(
    p,
    t,
    n,
    v(24, 31)
  ), b = "a23e4567-e89b-42d3-a456-426614174000", j = v(32, 101), B = Ze(e, b), H = await k(
    t,
    B.bytes(),
    Ne
  ), T = await G(
    H,
    j,
    B,
    v(24, 103)
  ), u = v(16, 11), P = Lr(e, 3), V = await k(
    u,
    P.bytes(),
    $e
  ), o = await G(
    V,
    t,
    P,
    v(24, 55)
  ), K = Je(u, de), g = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: ce(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: ce(2),
    newPasswordEnvelopeDigestB64u: ce(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: ce(4)
  }, f = await wi(r, e, g), c = await gi(r, e), h = v(16, 91), x = await hr(h), w = Nr(e, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: ce(8),
    expiresAt: 2e9
  }), _ = await k(
    h,
    w.bytes(),
    xt
  ), D = Z("synthetic protected contact packet"), te = await G(
    _,
    D,
    w,
    v(24, 79)
  ), U = $r(e, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: b,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), R = await He(v(32, 17)), Y = {
    deploymentId: e.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, Q = v(32, 181), oe = Ur(Y, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: e.ownerId,
    helperId: Y.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: R.publicKeyB64u,
    relationshipEpoch: 2
  }), ae = await k(
    Q,
    oe.bytes(),
    Kt
  ), ge = l(R.privateKeyB64u, 32), br = await G(
    ae,
    ge,
    oe,
    v(24, 127)
  ), Er = y(ae), re = {
    deploymentId: e.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, Be = v(32, 211), mr = mt(Be), q = await He(v(32, 37)), Se = qr(
    re,
    {
      ownerId: e.ownerId,
      recipientId: re.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: q.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), dt = await k(
    Be,
    Se.bytes(),
    vt
  ), ut = l(
    q.privateKeyB64u,
    32
  ), Ir = await G(
    dt,
    ut,
    Se,
    v(24, 139)
  ), Kr = await Te(
    j,
    q.publicKeyB64u,
    U,
    v(32, 73)
  ), Oe = {
    manifestDigestB64u: ce(10),
    objectId: b,
    objectVersion: 4,
    recipientId: re.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: q.publicKeyB64u,
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: "inheritance"
  }, ft = await Ei(
    r,
    e,
    Oe
  ), vr = await Te(
    j,
    R.publicKeyB64u,
    U,
    v(32, 49)
  ), ie = {
    schema: Qt,
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    operationId: "b23e4567-e89b-42d3-a456-426614174000",
    sourceRootEpoch: 3,
    targetRootEpoch: e.rootEpoch,
    purpose: ze,
    entries: [{
      family: "legacy_system_item",
      objectId: "c23e4567-e89b-42d3-a456-426614174000",
      objectVersion: 1,
      disposition: "retire",
      sourceDigestHex: "11".repeat(32),
      sourceBytes: 64,
      requiresKey: !1,
      keyPresent: !0,
      isBlob: !1,
      blockerCode: null,
      adapter: { kind: "retire" }
    }],
    sourceManifestDigestHex: "aa".repeat(32),
    digestHex: ""
  };
  ie.digestHex = await Zt(ie);
  const we = {
    operationId: ie.operationId,
    sourceRootEpoch: ie.sourceRootEpoch,
    targetRootEpoch: ie.targetRootEpoch,
    manifestDigestHex: ie.digestHex,
    purpose: ze
  }, Ae = ne(e, {
    ...we,
    secretKind: "metadata-lookup-key",
    family: "profile_key",
    objectId: e.ownerId,
    objectVersion: 1
  }), ht = await k(
    t,
    Ae.bytes(),
    Ye
  ), kr = await G(
    ht,
    v(32, 151),
    Ae,
    v(24, 173)
  ), Me = await He(v(32, 57)), Ce = ne(e, {
    ...we,
    secretKind: "sharing-private-key",
    family: "sharing_private_key",
    objectId: e.ownerId,
    objectVersion: 1,
    publicKeyB64u: Me.publicKeyB64u
  }), gt = await k(
    t,
    Ce.bytes(),
    Ye
  ), wt = l(Me.privateKeyB64u, 32), xr = await G(
    gt,
    wt,
    Ce,
    v(24, 197)
  ), bt = rt(e, {
    ...we,
    family: "content_item",
    objectId: b,
    objectVersion: 4,
    recipientId: re.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: q.publicKeyB64u
  }), _r = await Te(
    j,
    q.publicKeyB64u,
    bt,
    v(32, 93)
  ), Rr = {
    opaqueCredentialB64u: y(a.bytes()),
    passwordRootB64u: y(n.bytes()),
    objectKeyB64u: y(B.bytes()),
    wordRootB64u: y(P.bytes()),
    recoveryProofKeyB64u: y(At(e).bytes()),
    recoveryProofB64u: y(tt(e, g).bytes()),
    contactTransferB64u: y(w.bytes()),
    contactRecipientKeyB64u: y(oe.bytes()),
    inheritanceRecipientKeyB64u: y(Se.bytes()),
    inheritanceGrantB64u: y(U.bytes()),
    inheritanceManifestKeyB64u: y(Mt(e).bytes()),
    inheritanceManifestB64u: y(
      et(e, Oe).bytes()
    ),
    migrationMetadataKeyB64u: y(Ae.bytes()),
    migrationSharingPrivateKeyB64u: y(Ce.bytes()),
    migrationRecipientGrantB64u: y(bt.bytes())
  };
  return r.dispose(), x.secret.dispose(), p.fill(0), V.fill(0), _.fill(0), H.fill(0), ae.fill(0), ge.fill(0), mr.dispose(), dt.fill(0), ut.fill(0), ht.fill(0), gt.fill(0), wt.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: _e,
    account: e,
    inputs: {
      rootB64u: y(t),
      opaqueExportKeyB64u: y(i),
      recoveryEntropyB64u: y(u),
      transferSecretB64u: y(h),
      transferPayloadB64u: y(D),
      objectOekB64u: y(j),
      helperRootB64u: y(Q),
      recipientPrivateKeyB64u: R.privateKeyB64u,
      recipientPublicKeyB64u: R.publicKeyB64u,
      inheritanceRecipientRootB64u: y(Be),
      inheritanceRecipientPrivateKeyB64u: q.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: q.publicKeyB64u
    },
    contexts: Rr,
    opaque: {
      identifiers: ot(a),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: y(
        await k(i, n.bytes(), Fe)
      ),
      envelope: d
    },
    objectKey: {
      objectId: b,
      wrappingKeyB64u: y(
        await k(t, B.bytes(), Ne)
      ),
      envelope: T
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: K,
      wrappingKeyB64u: y(
        await k(u, P.bytes(), $e)
      ),
      envelope: o
    },
    recoveryProof: { challenge: g, publicKeyB64u: c, proof: f },
    contactTransfer: { code: x.code, envelope: te },
    contactRecipientKey: {
      helperAccount: Y,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: e.ownerId,
      helperId: Y.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: R.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: Er,
      envelope: br
    },
    inheritanceRecipientKey: {
      recipientAccount: re,
      ownerId: e.ownerId,
      recipientId: re.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: q.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: Ir,
      grant: Kr
    },
    inheritanceManifestProof: {
      challenge: Oe,
      publicKeyB64u: ft.publicKeyB64u,
      proof: ft.proof
    },
    migration: {
      catalogue: ie,
      binding: we,
      metadataLookupKeyEnvelope: kr,
      sharingHierarchy: {
        publicKeyB64u: Me.publicKeyB64u,
        privateKeyEnvelope: xr
      },
      recipientGrant: {
        recipientId: re.ownerId,
        recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
        recipientPublicKeyB64u: q.publicKeyB64u,
        objectId: b,
        objectVersion: 4,
        sealed: _r
      }
    },
    inheritanceGrant: { context: U.kind, sealed: vr },
    requiredNegativeCases: [
      "unknown-profile",
      "credential-generation-downgrade",
      "wrong-purpose-context",
      "noncanonical-base64url",
      "malformed-or-extra-envelope-fields",
      "invalid-bip39-checksum",
      "invalid-transfer-checksum-or-padding",
      "recovery-mutation-substitution",
      "recipient-or-grant-context-substitution",
      "contact-recipient-owner-helper-key-epoch-or-purpose-substitution",
      "inheritance-recipient-owner-recipient-key-epoch-or-purpose-substitution",
      "inheritance-manifest-object-recipient-key-scope-grant-relationship-or-root-epoch-substitution",
      "migration-manifest-operation-source-target-family-object-version-or-purpose-substitution",
      "migration-missing-extra-duplicate-stale-or-unsupported-catalogue-entry",
      "migration-raw-root-oek-dek-metadata-key-or-app-local-fallback"
    ]
  };
}
export {
  Qt as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  ze as ACCOUNT_MIGRATION_PURPOSE,
  le as AccountRootHandle,
  ur as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  Ge as MAX_PROTOCOL_PLAINTEXT_BYTES,
  _e as OPAQUE_CANDIDATE_PROFILE,
  Xe as OPAQUE_CANDIDATE_PROFILE_ID,
  Wr as OpaqueExportKeyHandle,
  Xr as OpaqueLoginHandle,
  Jr as OpaqueRegistrationHandle,
  Lt as PROTOCOL_ENVELOPE_ALGORITHM,
  Hr as ProtocolContext,
  lr as RECOVERY_PROOF_ALGORITHM,
  Br as RECOVERY_PROTOCOL_VERSION,
  he as RecipientPrivateKeyHandle,
  Pe as SEALED_GRANT_ALGORITHM,
  Tt as TransferSecretHandle,
  Zr as createAccountRoot,
  rn as createContactPacket,
  Ur as createContactRecipientKeyContext,
  Fr as createContactRootContext,
  Nr as createContactTransferContext,
  Vi as createInheritanceGrant,
  $r as createInheritanceGrantContext,
  et as createInheritanceManifestContext,
  Mt as createInheritanceManifestKeyContext,
  Ei as createInheritanceManifestProof,
  qr as createInheritanceRecipientKeyContext,
  rt as createMigrationRecipientGrantContext,
  ne as createMigrationSecretContext,
  Ze as createObjectKeyContext,
  Tr as createOpaqueCredentialContext,
  ei as createPasswordEnvelope,
  Vr as createPasswordRootContext,
  Wi as createRecoveryKit,
  wi as createRecoveryProof,
  tt as createRecoveryProofContext,
  At as createRecoveryProofKeyContext,
  Xi as createTransferCode,
  Lr as createWordRootContext,
  qi as deriveLegacyMigrationKey,
  gi as deriveRecoveryProofPublicKey,
  Zt as digestMigrationCatalogue,
  Ci as digestProtocolEnvelope,
  en as encryptContactTransfer,
  Hi as generateRecipientKeypair,
  an as generateRecoveryV2CandidateVectors,
  qt as importOpaqueExportKey,
  Ti as importRecipientPrivateKey,
  Yr as migrationSecretKind,
  Gr as migrationSecretPublicKey,
  ot as opaqueProtocolIdentifiers,
  nn as openContactContribution,
  on as openContactPacket,
  $i as openContactRecipientPrivateKeyEnvelope,
  tn as openContactTransfer,
  zt as openContextBoundGrant,
  Ui as openInheritanceGrant,
  Gi as openInheritanceRecipientPrivateKeyEnvelope,
  li as openMigratedAccountRootEnvelope,
  yi as openMigratedSharingPrivateKeyEnvelope,
  ii as openObjectKeyEnvelope,
  ti as openPasswordEnvelope,
  $ as openProtocolEnvelope,
  zi as openRecoveryKit,
  Zi as parseTransferCode,
  Li as reconcileStagedAccountKeyHierarchy,
  Di as rewrapAccountRoot,
  Fi as rotateAccountKeyHierarchy,
  at as sealContextBoundGrant,
  F as sealProtocolEnvelope,
  Mi as startOpaqueLogin,
  Ai as startOpaqueRegistration,
  Ji as verifyInheritanceManifestProof,
  Qi as verifyRecoveryProof,
  Ni as wrapContactRecipientPrivateKey,
  Yi as wrapInheritanceRecipientPrivateKey,
  ri as wrapObjectKey
};
//# sourceMappingURL=index.js.map
