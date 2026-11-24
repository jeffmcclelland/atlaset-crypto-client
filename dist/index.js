import { base64urlnopad as Se, base32crockford as Me } from "@scure/base";
import * as L from "@serenity-kit/opaque";
import a from "libsodium-wrappers-sumo";
import { d as Pe, e as xe } from "./dataEncryption-9noXaor7.js";
import { entropyToMnemonic as Fe, validateMnemonic as Er, mnemonicToEntropy as mr } from "@scure/bip39";
import { wordlist as oe } from "@scure/bip39/wordlists/english.js";
const Ir = 2, Ge = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", we = Object.freeze({
  id: Ge,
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
}), Ce = "atlaset/password-root-wrap/v2", Te = "atlaset/object-key-wrap/v2", ft = "atlaset/contact-recipient-key-wrap/v2", ht = "atlaset/inheritance-recipient-key-wrap/v2", De = "atlaset/word-root-wrap/v2", Kr = "atlaset/recovery-proof/v2", _r = "atlaset/inheritance-manifest-proof/v2", Ue = "atlaset/migration-secret-wrap/v1", wt = "atlaset/server-root-wrap/v1", gt = "atlaset/contact-transfer/v1", vr = new TextEncoder(), kr = new TextDecoder("utf-8", { fatal: !0 });
function N(t) {
  return vr.encode(t);
}
function bt(t) {
  return kr.decode(t);
}
function p(t) {
  return Se.encode(t);
}
function y(t, e) {
  if (typeof t != "string" || t.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = Se.decode(t);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (Se.encode(r) !== t)
    throw new Error("Invalid canonical base64url data");
  if (e !== void 0 && r.length !== e)
    throw new Error(`Expected ${e} decoded bytes`);
  return r;
}
function Y(t, e) {
  let r = t.length ^ e.length;
  const i = Math.max(t.length, e.length);
  for (let n = 0; n < i; n += 1)
    r |= (t[n] ?? 0) ^ (e[n] ?? 0);
  return r === 0;
}
function fe(t) {
  return new Uint8Array(t);
}
function k(t, e, r) {
  if (!(t instanceof Uint8Array) || t.length !== e)
    throw new Error(`${r} must be ${e} bytes`);
}
function I(t, e, r) {
  const i = Object.keys(t).sort(), n = [...e].sort();
  if (i.length !== n.length || i.some((o, s) => o !== n[s]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function ge(t) {
  return N(JSON.stringify(t));
}
function de(t) {
  return Uint8Array.from(t).buffer;
}
async function D(t) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", de(t)));
}
async function w(t, e, r) {
  const i = await D(e), n = await crypto.subtle.importKey(
    "raw",
    de(t),
    "HKDF",
    !1,
    ["deriveBits"]
  ), o = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: de(i),
      info: de(N(r))
    },
    n,
    256
  );
  return new Uint8Array(o);
}
const Rr = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Pr = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, Et = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class xr {
  kind;
  #e;
  constructor(e, r, i) {
    if (e !== Et)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = fe(i), Object.freeze(this);
  }
  bytes() {
    return fe(this.#e);
  }
  equals(e) {
    return Y(this.#e, e.#e);
  }
}
function _(t, e, r) {
  return mt(e), new xr(
    Et,
    t,
    ge([
      "atlaset",
      Ir,
      e.deploymentId,
      t,
      e.ownerId,
      e.rootEpoch,
      ...r
    ])
  );
}
function d(t, e) {
  if (typeof t != "string" || !Rr.test(t))
    throw new Error(`${e} must be a canonical lowercase UUID`);
}
function u(t, e) {
  if (!Number.isSafeInteger(t) || t < 0)
    throw new Error(`${e} must be a safe non-negative integer`);
}
function ae(t, e) {
  try {
    y(t, 32);
  } catch {
    throw new Error(`${e} must be a canonical 32-byte base64url digest`);
  }
}
function mt(t) {
  if (typeof t.deploymentId != "string" || !Pr.test(t.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  d(t.ownerId, "ownerId"), u(t.rootEpoch, "rootEpoch");
}
function Br(t, e) {
  return u(e, "credentialGeneration"), _("opaque-credential", t, [
    Ge,
    e
  ]);
}
function Or(t, e) {
  return u(e, "credentialGeneration"), _("password-root", t, [
    Ge,
    e
  ]);
}
function It(t, e) {
  return d(e, "objectId"), _("object-key", t, [e]);
}
const Kt = /* @__PURE__ */ new WeakMap();
function jr(t, e) {
  if (d(e.relationshipId, "relationshipId"), d(e.ownerId, "ownerId"), d(e.helperId, "helperId"), d(e.helperKeyId, "helperKeyId"), y(e.helperPublicKeyB64u, 32), u(e.relationshipEpoch, "relationshipEpoch"), t.ownerId !== e.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = _("contact-recipient-key", t, [
    e.ownerId,
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.helperPublicKeyB64u,
    e.relationshipEpoch,
    "recovery"
  ]);
  return Kt.set(r, e.helperPublicKeyB64u), r;
}
function _t(t) {
  const e = Kt.get(t);
  if (!e)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return e;
}
const vt = /* @__PURE__ */ new WeakMap();
function Ar(t, e) {
  if (d(e.ownerId, "ownerId"), d(e.recipientId, "recipientId"), d(e.relationshipId, "relationshipId"), d(e.recipientKeyId, "recipientKeyId"), y(e.recipientPublicKeyB64u, 32), u(e.relationshipEpoch, "relationshipEpoch"), e.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (t.ownerId !== e.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = _("inheritance-recipient-key", t, [
    e.ownerId,
    e.recipientId,
    e.relationshipId,
    e.recipientKeyId,
    e.recipientPublicKeyB64u,
    e.relationshipEpoch,
    e.purpose
  ]);
  return vt.set(r, e.recipientPublicKeyB64u), r;
}
function kt(t) {
  const e = vt.get(t);
  if (!e)
    throw new Error("Inheritance recipient-key context must come from its fixed-schema builder");
  return e;
}
function Sr(t, e) {
  return u(e, "kitEpoch"), _("word-root", t, [e]);
}
function Rt(t) {
  return _("recovery-proof-key", t, []);
}
function Pt(t) {
  return _("inheritance-manifest-key", t, ["inheritance"]);
}
function We(t, e) {
  if (ae(e.manifestDigestB64u, "manifestDigestB64u"), d(e.objectId, "objectId"), u(e.objectVersion, "objectVersion"), d(e.recipientId, "recipientId"), d(e.recipientKeyId, "recipientKeyId"), y(e.recipientPublicKeyB64u, 32), d(e.relationshipId, "relationshipId"), u(e.relationshipEpoch, "relationshipEpoch"), u(e.scopeEpoch, "scopeEpoch"), u(e.grantEpoch, "grantEpoch"), e.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return _("inheritance-manifest", t, [
    e.manifestDigestB64u,
    e.objectId,
    e.objectVersion,
    e.recipientId,
    e.recipientKeyId,
    e.recipientPublicKeyB64u,
    e.relationshipId,
    e.relationshipEpoch,
    e.scopeEpoch,
    e.grantEpoch,
    e.purpose
  ]);
}
function ze(t, e) {
  if (d(e.operationId, "operationId"), y(e.nonceB64u, 32), u(e.expiresAt, "expiresAt"), u(e.expectedSecurityEpoch, "expectedSecurityEpoch"), u(e.expectedRelationshipEpoch, "expectedRelationshipEpoch"), u(e.newCredentialGeneration, "newCredentialGeneration"), ae(e.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), ae(e.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(e.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return ae(e.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), _("recovery-proof", t, [
    e.operationId,
    e.nonceB64u,
    e.expiresAt,
    e.expectedSecurityEpoch,
    e.expectedRelationshipEpoch,
    e.newCredentialGeneration,
    e.newOpaqueRegistrationDigestB64u,
    e.newPasswordEnvelopeDigestB64u,
    e.factorResetPolicy,
    e.replacementKeyManifestDigestB64u
  ]);
}
function Mr(t, e) {
  return d(e.relationshipId, "relationshipId"), d(e.helperId, "helperId"), d(e.helperKeyId, "helperKeyId"), u(e.relationshipEpoch, "relationshipEpoch"), _("contact-root", t, [
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.relationshipEpoch
  ]);
}
function Cr(t, e) {
  return Mr(t, e), d(e.requestId, "requestId"), u(e.requestEpoch, "requestEpoch"), ae(e.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), u(e.expiresAt, "expiresAt"), _("contact-transfer", t, [
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.relationshipEpoch,
    e.requestId,
    e.requestEpoch,
    e.requestingDeviceKeyDigestB64u,
    e.expiresAt
  ]);
}
function Tr(t, e) {
  return d(e.recipientId, "recipientId"), d(e.recipientKeyId, "recipientKeyId"), d(e.objectId, "objectId"), u(e.objectVersion, "objectVersion"), u(e.scopeEpoch, "scopeEpoch"), u(e.grantEpoch, "grantEpoch"), _("inheritance-grant", t, [
    e.recipientId,
    e.recipientKeyId,
    e.objectId,
    e.objectVersion,
    e.scopeEpoch,
    e.grantEpoch
  ]);
}
function xt(t, e) {
  if (d(e.operationId, "operationId"), u(e.sourceRootEpoch, "sourceRootEpoch"), u(e.targetRootEpoch, "targetRootEpoch"), e.targetRootEpoch <= e.sourceRootEpoch || t.rootEpoch !== e.targetRootEpoch)
    throw new Error("Migration target root epoch must advance and match the account context");
  if (!/^[0-9a-f]{64}$/.test(e.manifestDigestHex))
    throw new Error("manifestDigestHex must be a lowercase SHA-256 digest");
  if (e.purpose !== "retained-account-hierarchy-rotation")
    throw new Error("Migration purpose is unsupported");
}
const Bt = /* @__PURE__ */ new WeakMap(), Ot = /* @__PURE__ */ new WeakMap();
function he(t, e) {
  if (xt(t, e), !/^[a-z][a-z0-9_]{0,63}$/.test(e.family)) throw new Error("Migration family is invalid");
  if (typeof e.objectId != "string" || e.objectId.length < 1 || e.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  u(e.objectVersion, "objectVersion"), e.secretKind === "sharing-private-key" && y(e.publicKeyB64u, 32);
  const r = _("migration-secret", t, [
    e.operationId,
    e.sourceRootEpoch,
    e.targetRootEpoch,
    e.manifestDigestHex,
    e.family,
    e.objectId,
    e.objectVersion,
    e.secretKind,
    e.secretKind === "sharing-private-key" ? e.publicKeyB64u : null,
    e.purpose
  ]);
  return Bt.set(r, e.secretKind), e.secretKind === "sharing-private-key" && Ot.set(r, e.publicKeyB64u), r;
}
function Dr(t) {
  const e = Bt.get(t);
  if (!e) throw new Error("Migration secret context must come from its fixed-schema builder");
  return e;
}
function Ur(t) {
  const e = Ot.get(t);
  if (!e) throw new Error("Migration sharing-key context has no pinned public key");
  return e;
}
function jt(t, e) {
  if (xt(t, e), !/^[a-z][a-z0-9_]{0,63}$/.test(e.family)) throw new Error("Migration family is invalid");
  if (typeof e.objectId != "string" || e.objectId.length < 1 || e.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  return u(e.objectVersion, "objectVersion"), d(e.recipientId, "recipientId"), d(e.recipientKeyId, "recipientKeyId"), y(e.recipientPublicKeyB64u, 32), _("migration-recipient-grant", t, [
    e.operationId,
    e.sourceRootEpoch,
    e.targetRootEpoch,
    e.manifestDigestHex,
    e.family,
    e.objectId,
    e.objectVersion,
    e.recipientId,
    e.recipientKeyId,
    e.recipientPublicKeyB64u,
    e.purpose
  ]);
}
const ce = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class be {
  #e;
  constructor(e, r, i) {
    k(e, r, i), this.#e = fe(e);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [ce](e) {
    if (!this.#e)
      throw new Error(`${e} has been disposed`);
    return fe(this.#e);
  }
}
class se extends be {
  constructor(e) {
    super(e, 32, "Account root");
  }
}
class Hr extends be {
  constructor(e) {
    super(e, 64, "OPAQUE export key");
  }
}
class At extends be {
  constructor(e) {
    super(e, 16, "Transfer secret");
  }
}
class pe extends be {
  constructor(e) {
    super(e, 32, "Recipient private key");
  }
}
function U(t) {
  return t[ce]("Account root");
}
function qr(t) {
  return t[ce]("OPAQUE export key");
}
function Vr(t) {
  return t[ce]("Transfer secret");
}
function Qe(t) {
  return t[ce]("Recipient private key");
}
const dt = 1024;
function St(t) {
  if (typeof t != "string" || N(t).length === 0)
    throw new Error("Password must not be empty");
  if (N(t).length > dt)
    throw new Error(`Password must not exceed ${dt} UTF-8 bytes`);
}
function Je(t) {
  if (t.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function C(t, e, r) {
  try {
    y(t, e);
  } catch {
    throw new Error(`${r} is not a canonical ${e}-byte OPAQUE message`);
  }
}
function Mt(t, e) {
  if (C(t, 32, "OPAQUE server static public key"), e !== void 0) {
    const r = y(t, 32), i = y(e, 32);
    if (!Y(r, i))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function Xe(t) {
  Je(t);
  const e = p(t.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", e]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", e])
  };
}
function Ct(t) {
  return new Hr(
    y(t, we.exportKey.bytes)
  );
}
class Lr {
  #e;
  #t;
  #r;
  constructor(e, r, i) {
    this.#e = e, this.#t = r, this.#r = i;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(e, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE registration handle has been consumed or disposed");
    const i = this.#e, n = this.#t;
    C(e, 64, "OPAQUE registration response"), await L.ready;
    try {
      const o = L.client.finishRegistration({
        password: i,
        clientRegistrationState: n,
        registrationResponse: e,
        identifiers: Xe(this.#r),
        keyStretching: we.keyStretching
      });
      return C(o.registrationRecord, 192, "OPAQUE registration record"), Mt(o.serverStaticPublicKey, r), {
        registrationRecord: o.registrationRecord,
        serverStaticPublicKeyB64u: o.serverStaticPublicKey,
        exportKey: Ct(o.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Ki(t, e) {
  St(t), Je(e), await L.ready;
  const r = L.client.startRegistration({ password: t });
  return C(r.registrationRequest, 32, "OPAQUE registration request"), C(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new Lr(t, r.clientRegistrationState, e)
  };
}
class Nr {
  #e;
  #t;
  #r;
  constructor(e, r, i) {
    this.#e = e, this.#t = r, this.#r = i;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(e, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE login handle has been consumed or disposed");
    const i = this.#e, n = this.#t;
    C(e, 320, "OPAQUE login response"), await L.ready;
    try {
      const o = L.client.finishLogin({
        password: i,
        clientLoginState: n,
        loginResponse: e,
        identifiers: Xe(this.#r),
        keyStretching: we.keyStretching
      });
      if (!o)
        throw new Error("OPAQUE authentication failed");
      return C(o.finishLoginRequest, 64, "OPAQUE login finalization"), Mt(o.serverStaticPublicKey, r), {
        finishLoginRequest: o.finishLoginRequest,
        serverStaticPublicKeyB64u: o.serverStaticPublicKey,
        exportKey: Ct(o.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function _i(t, e) {
  St(t), Je(e), await L.ready;
  const r = L.client.startLogin({ password: t });
  return C(r.startLoginRequest, 96, "OPAQUE login request"), C(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new Nr(t, r.clientLoginState, e)
  };
}
const Tt = "xchacha20poly1305-ietf", He = 1048576;
function Dt(t, e) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protocol envelope must be an object");
  if (I(
    t,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), t.v !== 2 || t.alg !== Tt)
    throw new Error("Unsupported protocol envelope profile");
  const r = y(
    t.nonce_b64u,
    e.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), i = y(t.ciphertext_b64u);
  if (i.length < e.crypto_aead_xchacha20poly1305_ietf_ABYTES || i.length > He + e.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: i };
}
async function T(t, e, r) {
  await a.ready;
  const i = a.randombytes_buf(a.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return S(t, e, r, i);
}
async function S(t, e, r, i) {
  await a.ready;
  const n = a;
  if (k(t, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), k(i, n.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(e instanceof Uint8Array) || e.length > He)
    throw new Error(`Protocol plaintext must not exceed ${He} bytes`);
  const o = n.crypto_aead_xchacha20poly1305_ietf_encrypt(
    e,
    r.bytes(),
    null,
    i,
    t
  );
  return {
    v: 2,
    alg: Tt,
    nonce_b64u: p(i),
    ciphertext_b64u: p(o)
  };
}
async function $(t, e, r) {
  await a.ready;
  const i = a;
  k(t, i.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: n, ciphertext: o } = Dt(e, i);
  try {
    return i.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      o,
      r.bytes(),
      n,
      t
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function vi(t) {
  await a.ready, Dt(t, a);
  const e = JSON.stringify({
    v: t.v,
    alg: t.alg,
    nonce_b64u: t.nonce_b64u,
    ciphertext_b64u: t.ciphertext_b64u
  });
  return p(await D(N(e)));
}
function Ut(t) {
  if (t.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function Ht(t, e) {
  const r = qr(t);
  try {
    return await w(r, e.bytes(), Ce);
  } finally {
    r.fill(0);
  }
}
async function Yr() {
  return await a.ready, new se(a.randombytes_buf(32));
}
function ut(t) {
  return new se(t);
}
async function $r(t, e, r) {
  Ut(r);
  const i = await Ht(e, r), n = U(t);
  try {
    return await T(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function Fr(t, e, r) {
  Ut(r);
  const i = await Ht(e, r);
  let n;
  try {
    return n = await $(i, t, r), new se(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function ki(t, e, r, i, n) {
  const o = await Fr(t, e, r);
  try {
    return await $r(o, i, n);
  } finally {
    o.dispose();
  }
}
function qt(t) {
  if (t.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Vt(t, e) {
  const r = U(t);
  try {
    return await w(r, e.bytes(), Te);
  } finally {
    r.fill(0);
  }
}
async function Gr(t, e, r) {
  qt(r), k(e, 32, "Object encryption key");
  const i = await Vt(t, r);
  try {
    return await T(i, e, r);
  } finally {
    i.fill(0);
  }
}
async function Ri(t, e, r) {
  qt(r);
  const i = await Vt(t, r);
  let n;
  try {
    return n = await $(i, e, r), k(n, 32, "Object encryption key"), n;
  } catch (o) {
    throw n?.fill(0), o;
  } finally {
    i.fill(0);
  }
}
const Ze = "x25519-xsalsa20poly1305-sealedbox", qe = 65536;
async function Pi() {
  await a.ready;
  const t = a.crypto_box_keypair(), e = {
    publicKeyB64u: p(t.publicKey),
    privateKey: new pe(t.privateKey)
  };
  return t.privateKey.fill(0), e;
}
function xi(t) {
  return new pe(y(t, 32));
}
async function Be(t) {
  await a.ready, k(t, a.crypto_box_SEEDBYTES, "Recipient key seed");
  const e = a.crypto_box_seed_keypair(t), r = {
    publicKeyB64u: p(e.publicKey),
    privateKeyB64u: p(e.privateKey)
  };
  return e.privateKey.fill(0), r;
}
function Lt(t, e) {
  if (!(e instanceof Uint8Array) || e.length > qe)
    throw new Error(`Sealed grant payload must not exceed ${qe} bytes`);
  return ge([
    "atlaset",
    2,
    "sealed-grant",
    p(t.bytes()),
    p(e)
  ]);
}
function Wr(t, e) {
  let r;
  try {
    r = JSON.parse(bt(e));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const i = y(r[3]);
  if (!Y(i, t.bytes()))
    throw new Error("Sealed grant context does not match");
  const n = y(r[4]);
  if (n.length > qe)
    throw new Error("Sealed grant payload is too large");
  return n;
}
async function et(t, e, r) {
  await a.ready;
  const i = y(e, a.crypto_box_PUBLICKEYBYTES), n = a.crypto_box_seal(Lt(r, t), i);
  return { v: 2, alg: Ze, ciphertext_b64u: p(n) };
}
async function Oe(t, e, r, i) {
  await a.ready;
  const n = a;
  k(i, n.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const o = y(
    e,
    n.crypto_box_PUBLICKEYBYTES
  ), s = n.crypto_box_seed_keypair(i), l = new Uint8Array(s.publicKey.length + o.length);
  l.set(s.publicKey), l.set(o, s.publicKey.length);
  const f = n.crypto_generichash(n.crypto_box_NONCEBYTES, l), R = n.crypto_box_easy(
    Lt(r, t),
    f,
    o,
    s.privateKey
  ), P = new Uint8Array(s.publicKey.length + R.length);
  return P.set(s.publicKey), P.set(R, s.publicKey.length), s.privateKey.fill(0), f.fill(0), l.fill(0), { v: 2, alg: Ze, ciphertext_b64u: p(P) };
}
async function Nt(t, e, r, i) {
  if (await a.ready, !t || typeof t != "object" || Array.isArray(t))
    throw new Error("Sealed grant must be an object");
  if (I(
    t,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), t.v !== 2 || t.alg !== Ze)
    throw new Error("Unsupported sealed grant profile");
  const n = y(e, a.crypto_box_PUBLICKEYBYTES), o = Qe(r), s = y(t.ciphertext_b64u);
  try {
    const l = a.crypto_box_seal_open(s, n, o);
    if (!l)
      throw new Error("Sealed grant authentication failed");
    return Wr(i, l);
  } catch (l) {
    throw l instanceof Error && l.message.includes("context") ? l : new Error("Sealed grant authentication failed");
  } finally {
    o.fill(0);
  }
}
async function Bi(t, e, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return k(t, 32, "Object encryption key"), et(t, e, r);
}
async function Oi(t, e, r, i) {
  if (i.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const n = await Nt(
    t,
    e,
    r,
    i
  );
  return k(n, 32, "Object encryption key"), n;
}
const Yt = "atlaset-account-migration-catalogue-v1", Ve = "retained-account-hierarchy-rotation", Le = /^[a-z][a-z0-9_]{0,63}$/, Ne = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/, le = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Ye = /^[0-9a-f]{64}$/, j = "";
class $t {
  #e;
  constructor(e) {
    if (e.length !== 32) throw new Error("Legacy migration key must be 32 bytes");
    this.#e = new Uint8Array(e);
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
function Ft(t) {
  return Array.from(t, (e) => e.toString(16).padStart(2, "0")).join("");
}
function M(t) {
  return `${t.family}${j}${t.objectId}${j}${t.objectVersion}`;
}
function Z(t, e, r = 0) {
  if (!Number.isSafeInteger(t) || t < r) throw new Error(`${e} is invalid`);
}
function ee(t, e) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error(`${e} must be an object`);
}
function je(t, e) {
  if (ee(t, e), I(t, ["algorithm", "ciphertext", "nonce"], e), t.algorithm !== "xsalsa20-poly1305" || typeof t.ciphertext != "string" || typeof t.nonce != "string")
    throw new Error(`${e} is unsupported or malformed`);
}
function zr(t) {
  switch (ee(t, "Migration adapter"), t.kind) {
    case "legacy-object":
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      I(t, ["kind"], "Migration adapter");
      return;
    case "legacy-attachment":
      I(t, ["kind", "parentFamily", "parentObjectId", "parentObjectVersion"], "Migration adapter");
      return;
    case "key-reference":
      I(t, ["kind", "targetFamily", "targetObjectId", "targetObjectVersion"], "Migration adapter");
      return;
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      I(t, ["kind", "groupId"], "Migration adapter");
      return;
    case "recipient-grant":
      I(t, [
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
function Qr(t) {
  switch (t.kind) {
    case "legacy-object":
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      return [t.kind];
    case "legacy-attachment":
      return [t.kind, t.parentFamily, t.parentObjectId, t.parentObjectVersion];
    case "key-reference":
      return [t.kind, t.targetFamily, t.targetObjectId, t.targetObjectVersion];
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      return [t.kind, t.groupId];
    case "recipient-grant":
      return [
        t.kind,
        t.targetFamily,
        t.targetObjectId,
        t.targetObjectVersion,
        t.recipientId,
        t.recipientKeyId,
        t.recipientPublicKeyB64u
      ];
  }
}
function Jr(t) {
  return [
    t.schema,
    t.deploymentId,
    t.ownerId,
    t.operationId,
    t.sourceRootEpoch,
    t.targetRootEpoch,
    t.purpose,
    t.sourceManifestDigestHex,
    t.entries.map((e) => [
      e.family,
      e.objectId,
      e.objectVersion,
      e.disposition,
      e.sourceDigestHex,
      e.sourceBytes,
      e.requiresKey,
      e.keyPresent,
      e.isBlob,
      e.blockerCode,
      Qr(e.adapter)
    ])
  ];
}
async function Gt(t) {
  return Ft(await D(ge(Jr(t))));
}
function Xr(t) {
  if (ee(t, "Migration catalogue entry"), I(t, [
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
  ], "Migration catalogue entry"), !Le.test(t.family)) throw new Error("Migration entry family is invalid");
  if (typeof t.objectId != "string" || !Ne.test(t.objectId))
    throw new Error("Migration entry objectId is invalid");
  if (Z(t.objectVersion, "Migration entry objectVersion", 1), !["rotate", "recreate", "retire", "preserve"].includes(t.disposition))
    throw new Error("Migration entry disposition is unsupported");
  if (!Ye.test(t.sourceDigestHex)) throw new Error("Migration source digest is invalid");
  if (Z(t.sourceBytes, "Migration sourceBytes"), typeof t.requiresKey != "boolean" || typeof t.keyPresent != "boolean" || typeof t.isBlob != "boolean")
    throw new Error("Migration entry flags are invalid");
  if (t.blockerCode !== null || t.requiresKey && !t.keyPresent)
    throw new Error("Migration catalogue contains a blocked or missing-key entry");
  const e = t.adapter;
  if (zr(e), e.kind === "legacy-object" && (t.disposition !== "rotate" || !t.requiresKey || t.isBlob))
    throw new Error("Legacy object adapter does not match its manifest entry");
  if (e.kind === "legacy-attachment" && (t.disposition !== "rotate" || !t.requiresKey || !t.isBlob))
    throw new Error("Legacy attachment adapter does not match its manifest entry");
  if (e.kind === "legacy-metadata-key" && (t.disposition !== "rotate" || !t.requiresKey))
    throw new Error("Metadata-key adapter does not match its manifest entry");
  if (e.kind === "retire" && t.disposition !== "retire") throw new Error("Retire adapter mismatch");
  if (e.kind === "preserve" && t.disposition !== "preserve") throw new Error("Preserve adapter mismatch");
  if (e.kind === "recreate-sharing-public" && t.disposition !== "recreate")
    throw new Error("Sharing public-key adapter must recreate authority");
  if (e.kind === "rotate-sharing-private" && t.disposition !== "rotate")
    throw new Error("Sharing private-key adapter must rotate authority");
  if (e.kind === "key-reference" && t.disposition !== "rotate")
    throw new Error("Key reference adapter must rotate authority");
  if (e.kind === "recipient-grant" && t.disposition !== "recreate")
    throw new Error("Recipient-grant adapter must recreate authority");
}
async function Zr(t) {
  if (ee(t, "Account migration catalogue"), I(t, [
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
  ], "Account migration catalogue"), !t || t.schema !== Yt)
    throw new Error("Unsupported account migration catalogue");
  if (mt({
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }), !le.test(t.operationId))
    throw new Error("Migration operationId is invalid");
  if (Z(t.sourceRootEpoch, "sourceRootEpoch"), Z(t.targetRootEpoch, "targetRootEpoch", 1), t.targetRootEpoch <= t.sourceRootEpoch) throw new Error("Migration target epoch must advance");
  if (t.purpose !== Ve) throw new Error("Migration purpose is unsupported");
  if (!Ye.test(t.sourceManifestDigestHex))
    throw new Error("Migration source manifest digest is invalid");
  if (!Array.isArray(t.entries) || t.entries.length < 1 || t.entries.length > 1e5)
    throw new Error("Migration catalogue size is invalid");
  let e = "";
  const r = /* @__PURE__ */ new Set();
  for (const o of t.entries) {
    Xr(o);
    const s = M(o);
    if (r.has(s)) throw new Error("Migration catalogue contains a duplicate entry");
    if (e && s <= e) throw new Error("Migration catalogue is not canonically ordered");
    r.add(s), e = s;
  }
  if (!Ye.test(t.digestHex) || await Gt(t) !== t.digestHex)
    throw new Error("Migration catalogue digest does not match");
  for (const o of t.entries) {
    const s = o.adapter;
    if ("targetFamily" in s) {
      if (!Le.test(s.targetFamily) || !Ne.test(s.targetObjectId))
        throw new Error("Migration adapter target is invalid");
      Z(s.targetObjectVersion, "Migration adapter targetObjectVersion", 1);
    }
    if (s.kind === "legacy-attachment") {
      if (!Le.test(s.parentFamily) || !Ne.test(s.parentObjectId))
        throw new Error("Migration attachment parent is invalid");
      Z(s.parentObjectVersion, "Migration attachment parentObjectVersion", 1);
    }
    if ((s.kind === "recreate-sharing-public" || s.kind === "rotate-sharing-private") && !le.test(s.groupId))
      throw new Error("Migration sharing groupId is invalid");
    if (s.kind === "recipient-grant") {
      if (!le.test(s.recipientId) || !le.test(s.recipientKeyId))
        throw new Error("Migration recipient grant identity is invalid");
      y(s.recipientPublicKeyB64u, 32);
    }
    if ("targetFamily" in s) {
      const l = `${s.targetFamily}${j}${s.targetObjectId}${j}${s.targetObjectVersion}`;
      if (!r.has(l)) throw new Error("Migration adapter references an absent object");
    }
    if (s.kind === "legacy-attachment") {
      const l = `${s.parentFamily}${j}${s.parentObjectId}${j}${s.parentObjectVersion}`;
      if (!r.has(l)) throw new Error("Migration attachment references an absent parent");
    }
  }
  const i = t.entries.flatMap((o) => o.adapter.kind === "recreate-sharing-public" ? [{ entry: o, groupId: o.adapter.groupId }] : []), n = t.entries.flatMap((o) => o.adapter.kind === "rotate-sharing-private" ? [{ entry: o, groupId: o.adapter.groupId }] : []);
  if (i.length !== n.length || i.some((o) => !n.some((s) => s.groupId === o.groupId)))
    throw new Error("Migration sharing hierarchy is incomplete");
  if (i.length > 1) throw new Error("Multiple migration sharing hierarchies are unsupported");
}
async function ji(t, e) {
  if (await a.ready, typeof t != "string" || t.length < 1) throw new Error("Migration password is required");
  if (!(e instanceof Uint8Array) || e.length !== a.crypto_pwhash_SALTBYTES)
    throw new Error(`Migration salt must be ${a.crypto_pwhash_SALTBYTES} bytes`);
  const r = a.from_string(t), i = a.crypto_pwhash(
    32,
    r,
    e,
    a.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    a.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    a.crypto_pwhash_ALG_DEFAULT
  );
  try {
    return new $t(i);
  } finally {
    i.fill(0), r.fill(0);
  }
}
function ei(t) {
  if (!(t instanceof $t)) throw new Error("Legacy migration key is not package-owned");
  return t.copy();
}
async function Ae(t, e) {
  await a.ready;
  let r;
  try {
    r = a.from_base64(e);
  } catch {
    throw new Error("Legacy envelope is invalid");
  }
  if (r.length <= a.crypto_secretbox_NONCEBYTES + a.crypto_secretbox_MACBYTES)
    throw new Error("Legacy envelope is invalid");
  const i = r.slice(0, a.crypto_secretbox_NONCEBYTES), n = r.slice(a.crypto_secretbox_NONCEBYTES), o = a.crypto_secretbox_open_easy(n, i, t);
  if (!o) throw new Error("Legacy envelope authentication failed");
  return o;
}
function ti(t) {
  return {
    operationId: t.operationId,
    sourceRootEpoch: t.sourceRootEpoch,
    targetRootEpoch: t.targetRootEpoch,
    manifestDigestHex: t.digestHex,
    purpose: t.purpose
  };
}
async function $e(t, e) {
  const r = U(t);
  try {
    return await w(r, e.bytes(), Ue);
  } finally {
    r.fill(0);
  }
}
async function Ai(t, e, r) {
  if (r.kind !== "migration-secret") throw new Error("Migration secret context is required");
  if (Dr(r) !== "sharing-private-key")
    throw new Error("Migration sharing-private-key context is required");
  const i = await $e(t, r);
  let n;
  try {
    n = await $(i, e, r);
    const o = a.crypto_scalarmult_base(n), s = y(Ur(r), 32);
    try {
      if (!Y(o, s))
        throw new Error("Migrated sharing private key does not match its pinned public key");
    } finally {
      o.fill(0), s.fill(0);
    }
    return new pe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function ne(t) {
  return Ft(await D(ge(t)));
}
function ri(t, e) {
  if (!Array.isArray(e)) throw new Error("Migration sources must be an array");
  const r = /* @__PURE__ */ new Map();
  for (const n of e) {
    ee(n, "Migration source");
    const o = ["kind", "family", "objectId", "objectVersion", "sourceDigestHex"];
    if (n.kind === "legacy-object") {
      if (I(n, [...o, "encryptedOek", "payloads"], "Migration source"), typeof n.encryptedOek != "string" || !Array.isArray(n.payloads) || n.payloads.length < 1 || n.payloads.length > 256)
        throw new Error("Migration object source is malformed");
      for (const f of n.payloads)
        ee(f, "Migration object payload"), I(f, ["slot", "envelope"], "Migration object payload"), je(f.envelope, "Migration object envelope");
    } else if (n.kind === "legacy-attachment")
      I(n, [...o, "encryptedFileKey", "encryptedFileData"], "Migration source"), je(n.encryptedFileKey, "Migration attachment key envelope"), je(n.encryptedFileData, "Migration attachment data envelope");
    else if (n.kind === "legacy-metadata-key") {
      if (I(n, [...o, "encryptedMetadataLookupKey"], "Migration source"), typeof n.encryptedMetadataLookupKey != "string")
        throw new Error("Migration metadata-key source is malformed");
    } else
      throw new Error("Migration source adapter is unsupported");
    const s = M(n);
    if (r.has(s)) throw new Error("Migration sources contain a duplicate entry");
    const l = t.entries.find((f) => M(f) === s);
    if (!l || l.adapter.kind !== n.kind || l.sourceDigestHex !== n.sourceDigestHex)
      throw new Error("Migration source does not match the immutable catalogue");
    r.set(s, n);
  }
  const i = t.entries.filter((n) => ["legacy-object", "legacy-attachment", "legacy-metadata-key"].includes(n.adapter.kind));
  if (r.size !== i.length || i.some((n) => !r.has(M(n))))
    throw new Error("Migration sources are incomplete or contain extras");
  return r;
}
async function Si(t, e, r) {
  await a.ready, await Zr(e);
  const i = ri(e, r), n = ei(t), o = await Yr(), s = {
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }, l = ti(e), f = /* @__PURE__ */ new Map(), R = [], P = [], J = [];
  let te = null, H = null;
  try {
    for (const c of e.entries) {
      if (c.adapter.kind !== "legacy-object") continue;
      const K = i.get(M(c)), E = await Ae(n, K.encryptedOek), b = a.randombytes_buf(32);
      try {
        if (E.length !== 32) throw new Error("Legacy object key has invalid length");
        const g = /* @__PURE__ */ new Set(), x = [];
        for (const m of K.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(m.slot) || g.has(m.slot))
            throw new Error("Migration payload slot is invalid or duplicated");
          g.add(m.slot);
          const A = await Pe(m.envelope, E);
          x.push({
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: m.slot,
            envelope: await xe(A, b)
          });
        }
        if (x.length < 1) throw new Error("Migration object has no ciphertext payload");
        const q = await Gr(
          o,
          b,
          It(s, c.objectId)
        ), V = await ne([
          1,
          e.digestHex,
          c.family,
          c.objectId,
          c.objectVersion,
          c.sourceDigestHex,
          q,
          x.map((m) => [m.slot, m.envelope])
        ]);
        R.push({
          v: 1,
          family: c.family,
          objectId: c.objectId,
          objectVersion: c.objectVersion,
          sourceDigestHex: c.sourceDigestHex,
          wrappedOek: q,
          ciphertext: x,
          outputDigestHex: V
        }), f.set(M(c), new Uint8Array(b));
      } finally {
        E.fill(0), b.fill(0);
      }
    }
    for (const c of e.entries) {
      if (c.adapter.kind !== "legacy-attachment") continue;
      const K = i.get(M(c)), E = `${c.adapter.parentFamily}${j}${c.adapter.parentObjectId}${j}${c.adapter.parentObjectVersion}`, b = f.get(E);
      if (!b) throw new Error("Migration attachment parent key is unavailable");
      const g = e.entries.find((m) => M(m) === E), x = i.get(E), q = await Ae(n, x.encryptedOek), V = a.randombytes_buf(32);
      try {
        const m = await Pe(K.encryptedFileKey, q);
        if (!m || !Array.isArray(m.dek) || m.dek.length !== 32 || m.dek.some((B) => !Number.isInteger(B) || B < 0 || B > 255))
          throw new Error("Legacy attachment key payload is invalid");
        const A = Uint8Array.from(m.dek);
        try {
          const B = await Pe(K.encryptedFileData, A), W = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_key",
            envelope: await xe({ dek: Array.from(V) }, b)
          }, re = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_data",
            envelope: await xe(B, V)
          }, ie = await ne([
            1,
            e.digestHex,
            c.family,
            c.objectId,
            c.objectVersion,
            c.sourceDigestHex,
            g.family,
            g.objectId,
            g.objectVersion,
            W,
            re
          ]);
          P.push({
            v: 1,
            family: c.family,
            objectId: c.objectId,
            objectVersion: c.objectVersion,
            sourceDigestHex: c.sourceDigestHex,
            parentFamily: g.family,
            parentObjectId: g.objectId,
            parentObjectVersion: g.objectVersion,
            encryptedFileKey: W,
            encryptedFileData: re,
            outputDigestHex: ie
          });
        } finally {
          A.fill(0);
        }
      } finally {
        q.fill(0), V.fill(0);
      }
    }
    const v = e.entries.find((c) => c.adapter.kind === "legacy-metadata-key");
    if (v) {
      if (e.entries.filter((x) => x.adapter.kind === "legacy-metadata-key").length !== 1)
        throw new Error("Multiple metadata lookup keys are unsupported");
      const c = i.get(M(v)), K = await Ae(n, c.encryptedMetadataLookupKey), E = a.randombytes_buf(32), b = he(s, {
        ...l,
        secretKind: "metadata-lookup-key",
        family: v.family,
        objectId: v.objectId,
        objectVersion: v.objectVersion
      }), g = await $e(o, b);
      try {
        if (K.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
        te = await T(g, E, b);
      } finally {
        K.fill(0), E.fill(0), g.fill(0);
      }
    }
    const F = e.entries.find((c) => c.adapter.kind === "recreate-sharing-public"), G = e.entries.find((c) => c.adapter.kind === "rotate-sharing-private");
    if (F && G && F.adapter.kind === "recreate-sharing-public" && G.adapter.kind === "rotate-sharing-private") {
      const c = a.crypto_box_keypair(), K = p(c.publicKey), E = he(s, {
        ...l,
        secretKind: "sharing-private-key",
        family: G.family,
        objectId: G.objectId,
        objectVersion: G.objectVersion,
        publicKeyB64u: K
      }), b = await $e(o, E);
      try {
        const g = await T(b, c.privateKey, E);
        H = {
          v: 1,
          groupId: F.adapter.groupId,
          publicKeyB64u: K,
          privateKeyEnvelope: g,
          outputDigestHex: await ne([
            1,
            e.digestHex,
            F.adapter.groupId,
            K,
            g
          ])
        };
      } finally {
        c.privateKey.fill(0), b.fill(0);
      }
    }
    for (const c of e.entries) {
      if (c.adapter.kind !== "recipient-grant") continue;
      const K = `${c.adapter.targetFamily}${j}${c.adapter.targetObjectId}${j}${c.adapter.targetObjectVersion}`, E = f.get(K);
      if (!E) throw new Error("Migration recipient grant target key is unavailable");
      const b = jt(s, {
        ...l,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u
      }), g = await et(E, c.adapter.recipientPublicKeyB64u, b);
      J.push({
        v: 1,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u,
        grant: g,
        outputDigestHex: await ne([
          1,
          e.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          b.kind,
          g
        ])
      });
    }
    const Ee = await ne([
      1,
      e.digestHex,
      R.map((c) => c.outputDigestHex),
      P.map((c) => c.outputDigestHex),
      J.map((c) => c.outputDigestHex),
      te,
      H?.outputDigestHex ?? null
    ]);
    return {
      v: 1,
      targetRoot: o,
      sourceManifestDigestHex: e.sourceManifestDigestHex,
      catalogueDigestHex: e.digestHex,
      stagingDigestHex: Ee,
      stagedObjects: R,
      stagedAttachments: P,
      recipientGrants: J,
      metadataLookupKeyEnvelope: te,
      sharingHierarchy: H
    };
  } catch (v) {
    throw o.dispose(), v;
  } finally {
    n.fill(0);
    for (const v of f.values()) v.fill(0);
  }
}
function Wt(t) {
  if (t.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  _t(t);
}
async function zt(t, e) {
  const r = U(t);
  try {
    return await w(r, e.bytes(), ft);
  } finally {
    r.fill(0);
  }
}
async function Qt(t, e) {
  await a.ready, k(t, a.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = a.crypto_scalarmult_base(t), i = y(
    _t(e),
    a.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!Y(r, i))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function Mi(t, e, r) {
  Wt(r);
  const i = Qe(e);
  let n;
  try {
    return await Qt(i, r), n = await zt(t, r), await T(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Ci(t, e, r) {
  Wt(r);
  const i = await zt(t, r);
  let n;
  try {
    return n = await $(i, e, r), await Qt(n, r), new pe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function Jt(t) {
  if (t.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  kt(t);
}
async function Xt(t, e) {
  const r = U(t);
  try {
    return await w(
      r,
      e.bytes(),
      ht
    );
  } finally {
    r.fill(0);
  }
}
async function Zt(t, e) {
  await a.ready, k(t, a.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = a.crypto_scalarmult_base(t), i = y(
    kt(e),
    a.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!Y(r, i))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function Ti(t, e, r) {
  Jt(r);
  const i = Qe(e);
  let n;
  try {
    return await Zt(i, r), n = await Xt(t, r), await T(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Di(t, e, r) {
  Jt(r);
  const i = await Xt(t, r);
  let n;
  try {
    return n = await $(i, e, r), await Zt(n, r), new pe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
const tt = 16;
function er(t) {
  if (t.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function ii(t) {
  if (typeof t != "string" || !Er(t, oe))
    throw new Error("Recovery phrase is invalid");
  let e;
  try {
    e = new Uint8Array(mr(t, oe));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (e.length !== tt || Fe(e, oe) !== t)
    throw e.fill(0), new Error("Recovery phrase is invalid");
  return e;
}
async function tr(t, e) {
  return w(t, e.bytes(), De);
}
async function Ui(t, e) {
  const r = crypto.getRandomValues(new Uint8Array(tt));
  return ni(t, e, r);
}
async function ni(t, e, r) {
  er(e), k(r, tt, "Recovery entropy");
  const i = new Uint8Array(r), n = U(t);
  let o;
  try {
    const s = Fe(i, oe);
    return o = await tr(i, e), {
      phrase: s,
      envelope: await T(o, n, e)
    };
  } finally {
    i.fill(0), n.fill(0), o?.fill(0);
  }
}
async function Hi(t, e, r) {
  er(r);
  const i = ii(t);
  let n, o;
  try {
    return n = await tr(i, r), o = await $(n, e, r), new se(o);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    i.fill(0), n?.fill(0), o?.fill(0);
  }
}
const rr = "ed25519-sha256-context-v2";
async function ir(t, e) {
  await a.ready;
  const r = U(t);
  let i;
  try {
    return i = await w(
      r,
      Rt(e).bytes(),
      Kr
    ), a.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function oi(t, e) {
  const r = await ir(t, e);
  try {
    return p(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function ai(t, e, r) {
  await a.ready;
  const i = ze(e, r), n = await D(i.bytes()), o = await ir(t, e);
  try {
    return {
      v: 2,
      alg: rr,
      challenge_digest_b64u: p(n),
      signature_b64u: p(a.crypto_sign_detached(n, o.privateKey))
    };
  } finally {
    n.fill(0), o.privateKey.fill(0);
  }
}
async function qi(t, e, r, i, n) {
  if (await a.ready, !Number.isSafeInteger(n) || n < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!i || typeof i != "object" || Array.isArray(i))
    throw new Error("Recovery proof must be an object");
  if (I(
    i,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), i.v !== 2 || i.alg !== rr)
    throw new Error("Unsupported recovery proof profile");
  const o = y(t, a.crypto_sign_PUBLICKEYBYTES), s = y(i.signature_b64u, a.crypto_sign_BYTES), l = y(i.challenge_digest_b64u, 32), f = await D(ze(e, r).bytes());
  return r.expiresAt < n || !Y(l, f) ? !1 : a.crypto_sign_verify_detached(s, f, o);
}
const nr = "ed25519-sha256-inheritance-context-v2";
async function ci(t, e) {
  await a.ready;
  const r = U(t);
  let i;
  try {
    return i = await w(
      r,
      Pt(e).bytes(),
      _r
    ), a.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function si(t, e, r) {
  await a.ready;
  const i = await D(We(e, r).bytes()), n = await ci(t, e);
  try {
    return {
      publicKeyB64u: p(n.publicKey),
      proof: {
        v: 2,
        alg: nr,
        context_digest_b64u: p(i),
        signature_b64u: p(a.crypto_sign_detached(i, n.privateKey))
      }
    };
  } finally {
    i.fill(0), n.privateKey.fill(0);
  }
}
async function Vi(t, e, r, i) {
  if (await a.ready, !i || typeof i != "object" || Array.isArray(i))
    throw new Error("Inheritance manifest proof must be an object");
  if (I(
    i,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), i.v !== 2 || i.alg !== nr)
    throw new Error("Unsupported inheritance manifest proof profile");
  const n = y(t, a.crypto_sign_PUBLICKEYBYTES), o = y(i.signature_b64u, a.crypto_sign_BYTES), s = y(i.context_digest_b64u, 32), l = await D(We(e, r).bytes());
  return Y(s, l) ? a.crypto_sign_verify_detached(o, l, n) : !1;
}
const rt = 16, ue = 26, pi = 4, yi = N("atlaset-transfer-code-v2"), li = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function di(t, e) {
  const r = new Uint8Array(t.length + e.length);
  return r.set(t), r.set(e, t.length), r;
}
function ui(t) {
  return t.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function or(t) {
  const e = di(yi, t), r = await D(e);
  e.fill(0);
  const i = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), i.map((n) => li[n]).join("");
}
function fi(t) {
  return t.match(/.{1,6}/g)?.join("-") ?? t;
}
async function Li() {
  const t = crypto.getRandomValues(new Uint8Array(rt));
  return ar(t);
}
async function ar(t) {
  k(t, rt, "Transfer secret");
  const e = new Uint8Array(t), r = Me.encode(e);
  if (r.length !== ue)
    throw e.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const i = await or(e), n = new At(e);
  return e.fill(0), { code: fi(`${r}${i}`), secret: n };
}
async function Ni(t) {
  if (typeof t != "string" || !/^[0-9A-Za-z -]+$/.test(t))
    throw new Error("Transfer code is invalid");
  const e = ui(t.replace(/[ -]/g, ""));
  if (e.length !== ue + pi)
    throw new Error("Transfer code is invalid");
  const r = e.slice(0, ue);
  let i;
  try {
    i = Me.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (i.length !== rt || Me.encode(i) !== r || e.slice(ue) !== await or(i))
    throw i.fill(0), new Error("Transfer code is invalid");
  return new At(i);
}
function cr(t) {
  if (t.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function sr(t, e) {
  const r = Vr(t);
  try {
    return await w(r, e.bytes(), gt);
  } finally {
    r.fill(0);
  }
}
async function Yi(t, e, r) {
  cr(r);
  const i = await sr(e, r);
  try {
    return await T(i, t, r);
  } finally {
    i.fill(0);
  }
}
async function $i(t, e, r) {
  cr(r);
  const i = await sr(e, r);
  try {
    return await $(i, t, r);
  } finally {
    i.fill(0);
  }
}
function it(t) {
  if (t.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function hi(t) {
  return N(
    JSON.stringify({
      v: t.v,
      alg: t.alg,
      nonce_b64u: t.nonce_b64u,
      ciphertext_b64u: t.ciphertext_b64u
    })
  );
}
function wi(t) {
  let e;
  try {
    e = JSON.parse(bt(t));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protected contact packet is malformed");
  const r = e;
  if (I(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function Fi(t, e, r) {
  it(r), await a.ready;
  const i = a.randombytes_buf(32), n = U(t);
  let o;
  try {
    o = await w(i, r.bytes(), wt);
    const s = await T(o, n, r), l = await et(
      hi(s),
      e,
      r
    );
    return {
      v: 2,
      service_complement_b64u: p(i),
      sealed_packet: l
    };
  } finally {
    i.fill(0), n.fill(0), o?.fill(0);
  }
}
async function Gi(t, e, r, i) {
  it(i);
  const n = await Nt(
    t,
    e,
    r,
    i
  );
  return wi(n);
}
async function Wi(t, e, r) {
  it(r);
  const i = y(e, 32);
  let n, o;
  try {
    return n = await w(i, r.bytes(), wt), o = await $(n, t, r), new se(o);
  } finally {
    i.fill(0), n?.fill(0), o?.fill(0);
  }
}
function h(t, e = 0) {
  return Uint8Array.from({ length: t }, (r, i) => i + e & 255);
}
function X(t) {
  return p(new Uint8Array(32).fill(t));
}
async function zi() {
  const t = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, e = h(32, 64), r = ut(e), i = h(64), n = Or(t, 7), o = Br(t, 7), s = await w(
    i,
    n.bytes(),
    Ce
  ), l = await S(
    s,
    e,
    n,
    h(24, 31)
  ), f = "a23e4567-e89b-42d3-a456-426614174000", R = h(32, 101), P = It(t, f), J = await w(
    e,
    P.bytes(),
    Te
  ), te = await S(
    J,
    R,
    P,
    h(24, 103)
  ), H = h(16, 11), v = Sr(t, 3), F = await w(
    H,
    v.bytes(),
    De
  ), G = await S(
    F,
    e,
    v,
    h(24, 55)
  ), Ee = Fe(H, oe), c = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: X(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: X(2),
    newPasswordEnvelopeDigestB64u: X(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: X(4)
  }, K = await ai(r, t, c), E = await oi(r, t), b = h(16, 91), g = await ar(b), x = Cr(t, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: X(8),
    expiresAt: 2e9
  }), q = await w(
    b,
    x.bytes(),
    gt
  ), V = N("synthetic protected contact packet"), m = await S(
    q,
    V,
    x,
    h(24, 79)
  ), A = Tr(t, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: f,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), B = await Be(h(32, 17)), W = {
    deploymentId: t.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, re = h(32, 181), ie = jr(W, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: t.ownerId,
    helperId: W.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: B.publicKeyB64u,
    relationshipEpoch: 2
  }), me = await w(
    re,
    ie.bytes(),
    ft
  ), nt = y(B.privateKeyB64u, 32), pr = await S(
    me,
    nt,
    ie,
    h(24, 127)
  ), yr = p(me), z = {
    deploymentId: t.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, Ie = h(32, 211), lr = ut(Ie), O = await Be(h(32, 37)), Ke = Ar(
    z,
    {
      ownerId: t.ownerId,
      recipientId: z.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: O.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), ot = await w(
    Ie,
    Ke.bytes(),
    ht
  ), at = y(
    O.privateKeyB64u,
    32
  ), dr = await S(
    ot,
    at,
    Ke,
    h(24, 139)
  ), ur = await Oe(
    R,
    O.publicKeyB64u,
    A,
    h(32, 73)
  ), _e = {
    manifestDigestB64u: X(10),
    objectId: f,
    objectVersion: 4,
    recipientId: z.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: O.publicKeyB64u,
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: "inheritance"
  }, ct = await si(
    r,
    t,
    _e
  ), fr = await Oe(
    R,
    B.publicKeyB64u,
    A,
    h(32, 49)
  ), Q = {
    schema: Yt,
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    operationId: "b23e4567-e89b-42d3-a456-426614174000",
    sourceRootEpoch: 3,
    targetRootEpoch: t.rootEpoch,
    purpose: Ve,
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
  Q.digestHex = await Gt(Q);
  const ye = {
    operationId: Q.operationId,
    sourceRootEpoch: Q.sourceRootEpoch,
    targetRootEpoch: Q.targetRootEpoch,
    manifestDigestHex: Q.digestHex,
    purpose: Ve
  }, ve = he(t, {
    ...ye,
    secretKind: "metadata-lookup-key",
    family: "profile_key",
    objectId: t.ownerId,
    objectVersion: 1
  }), st = await w(
    e,
    ve.bytes(),
    Ue
  ), hr = await S(
    st,
    h(32, 151),
    ve,
    h(24, 173)
  ), ke = await Be(h(32, 57)), Re = he(t, {
    ...ye,
    secretKind: "sharing-private-key",
    family: "sharing_private_key",
    objectId: t.ownerId,
    objectVersion: 1,
    publicKeyB64u: ke.publicKeyB64u
  }), pt = await w(
    e,
    Re.bytes(),
    Ue
  ), yt = y(ke.privateKeyB64u, 32), wr = await S(
    pt,
    yt,
    Re,
    h(24, 197)
  ), lt = jt(t, {
    ...ye,
    family: "content_item",
    objectId: f,
    objectVersion: 4,
    recipientId: z.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: O.publicKeyB64u
  }), gr = await Oe(
    R,
    O.publicKeyB64u,
    lt,
    h(32, 93)
  ), br = {
    opaqueCredentialB64u: p(o.bytes()),
    passwordRootB64u: p(n.bytes()),
    objectKeyB64u: p(P.bytes()),
    wordRootB64u: p(v.bytes()),
    recoveryProofKeyB64u: p(Rt(t).bytes()),
    recoveryProofB64u: p(ze(t, c).bytes()),
    contactTransferB64u: p(x.bytes()),
    contactRecipientKeyB64u: p(ie.bytes()),
    inheritanceRecipientKeyB64u: p(Ke.bytes()),
    inheritanceGrantB64u: p(A.bytes()),
    inheritanceManifestKeyB64u: p(Pt(t).bytes()),
    inheritanceManifestB64u: p(
      We(t, _e).bytes()
    ),
    migrationMetadataKeyB64u: p(ve.bytes()),
    migrationSharingPrivateKeyB64u: p(Re.bytes()),
    migrationRecipientGrantB64u: p(lt.bytes())
  };
  return r.dispose(), g.secret.dispose(), s.fill(0), F.fill(0), q.fill(0), J.fill(0), me.fill(0), nt.fill(0), lr.dispose(), ot.fill(0), at.fill(0), st.fill(0), pt.fill(0), yt.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: we,
    account: t,
    inputs: {
      rootB64u: p(e),
      opaqueExportKeyB64u: p(i),
      recoveryEntropyB64u: p(H),
      transferSecretB64u: p(b),
      transferPayloadB64u: p(V),
      objectOekB64u: p(R),
      helperRootB64u: p(re),
      recipientPrivateKeyB64u: B.privateKeyB64u,
      recipientPublicKeyB64u: B.publicKeyB64u,
      inheritanceRecipientRootB64u: p(Ie),
      inheritanceRecipientPrivateKeyB64u: O.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: O.publicKeyB64u
    },
    contexts: br,
    opaque: {
      identifiers: Xe(o),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: p(
        await w(i, n.bytes(), Ce)
      ),
      envelope: l
    },
    objectKey: {
      objectId: f,
      wrappingKeyB64u: p(
        await w(e, P.bytes(), Te)
      ),
      envelope: te
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: Ee,
      wrappingKeyB64u: p(
        await w(H, v.bytes(), De)
      ),
      envelope: G
    },
    recoveryProof: { challenge: c, publicKeyB64u: E, proof: K },
    contactTransfer: { code: g.code, envelope: m },
    contactRecipientKey: {
      helperAccount: W,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: t.ownerId,
      helperId: W.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: B.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: yr,
      envelope: pr
    },
    inheritanceRecipientKey: {
      recipientAccount: z,
      ownerId: t.ownerId,
      recipientId: z.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: O.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: dr,
      grant: ur
    },
    inheritanceManifestProof: {
      challenge: _e,
      publicKeyB64u: ct.publicKeyB64u,
      proof: ct.proof
    },
    migration: {
      catalogue: Q,
      binding: ye,
      metadataLookupKeyEnvelope: hr,
      sharingHierarchy: {
        publicKeyB64u: ke.publicKeyB64u,
        privateKeyEnvelope: wr
      },
      recipientGrant: {
        recipientId: z.ownerId,
        recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
        recipientPublicKeyB64u: O.publicKeyB64u,
        objectId: f,
        objectVersion: 4,
        sealed: gr
      }
    },
    inheritanceGrant: { context: A.kind, sealed: fr },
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
  Yt as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  Ve as ACCOUNT_MIGRATION_PURPOSE,
  se as AccountRootHandle,
  nr as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  He as MAX_PROTOCOL_PLAINTEXT_BYTES,
  we as OPAQUE_CANDIDATE_PROFILE,
  Ge as OPAQUE_CANDIDATE_PROFILE_ID,
  Hr as OpaqueExportKeyHandle,
  Nr as OpaqueLoginHandle,
  Lr as OpaqueRegistrationHandle,
  Tt as PROTOCOL_ENVELOPE_ALGORITHM,
  xr as ProtocolContext,
  rr as RECOVERY_PROOF_ALGORITHM,
  Ir as RECOVERY_PROTOCOL_VERSION,
  pe as RecipientPrivateKeyHandle,
  Ze as SEALED_GRANT_ALGORITHM,
  At as TransferSecretHandle,
  Yr as createAccountRoot,
  Fi as createContactPacket,
  jr as createContactRecipientKeyContext,
  Mr as createContactRootContext,
  Cr as createContactTransferContext,
  Bi as createInheritanceGrant,
  Tr as createInheritanceGrantContext,
  We as createInheritanceManifestContext,
  Pt as createInheritanceManifestKeyContext,
  si as createInheritanceManifestProof,
  Ar as createInheritanceRecipientKeyContext,
  jt as createMigrationRecipientGrantContext,
  he as createMigrationSecretContext,
  It as createObjectKeyContext,
  Br as createOpaqueCredentialContext,
  $r as createPasswordEnvelope,
  Or as createPasswordRootContext,
  Ui as createRecoveryKit,
  ai as createRecoveryProof,
  ze as createRecoveryProofContext,
  Rt as createRecoveryProofKeyContext,
  Li as createTransferCode,
  Sr as createWordRootContext,
  ji as deriveLegacyMigrationKey,
  oi as deriveRecoveryProofPublicKey,
  Gt as digestMigrationCatalogue,
  vi as digestProtocolEnvelope,
  Yi as encryptContactTransfer,
  Pi as generateRecipientKeypair,
  zi as generateRecoveryV2CandidateVectors,
  Ct as importOpaqueExportKey,
  xi as importRecipientPrivateKey,
  Dr as migrationSecretKind,
  Ur as migrationSecretPublicKey,
  Xe as opaqueProtocolIdentifiers,
  Gi as openContactContribution,
  Wi as openContactPacket,
  Ci as openContactRecipientPrivateKeyEnvelope,
  $i as openContactTransfer,
  Nt as openContextBoundGrant,
  Oi as openInheritanceGrant,
  Di as openInheritanceRecipientPrivateKeyEnvelope,
  Ai as openMigratedSharingPrivateKeyEnvelope,
  Ri as openObjectKeyEnvelope,
  Fr as openPasswordEnvelope,
  $ as openProtocolEnvelope,
  Hi as openRecoveryKit,
  Ni as parseTransferCode,
  ki as rewrapAccountRoot,
  Si as rotateAccountKeyHierarchy,
  et as sealContextBoundGrant,
  T as sealProtocolEnvelope,
  _i as startOpaqueLogin,
  Ki as startOpaqueRegistration,
  Vi as verifyInheritanceManifestProof,
  qi as verifyRecoveryProof,
  Mi as wrapContactRecipientPrivateKey,
  Ti as wrapInheritanceRecipientPrivateKey,
  Gr as wrapObjectKey
};
//# sourceMappingURL=index.js.map
