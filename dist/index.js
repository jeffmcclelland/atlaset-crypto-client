import { base64urlnopad as Me, base32crockford as Ce } from "@scure/base";
import * as L from "@serenity-kit/opaque";
import a from "libsodium-wrappers-sumo";
import { d as xe, e as Be } from "./dataEncryption-9noXaor7.js";
import { entropyToMnemonic as Ge, validateMnemonic as _r, mnemonicToEntropy as vr } from "@scure/bip39";
import { wordlist as ae } from "@scure/bip39/wordlists/english.js";
const kr = 2, We = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", be = Object.freeze({
  id: We,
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
}), Te = "atlaset/password-root-wrap/v2", De = "atlaset/object-key-wrap/v2", ft = "atlaset/contact-recipient-key-wrap/v2", ht = "atlaset/inheritance-recipient-key-wrap/v2", Ue = "atlaset/word-root-wrap/v2", Rr = "atlaset/recovery-proof/v2", Pr = "atlaset/inheritance-manifest-proof/v2", He = "atlaset/migration-secret-wrap/v1", wt = "atlaset/server-root-wrap/v1", gt = "atlaset/contact-transfer/v1", xr = new TextEncoder(), Br = new TextDecoder("utf-8", { fatal: !0 });
function N(e) {
  return xr.encode(e);
}
function bt(e) {
  return Br.decode(e);
}
function p(e) {
  return Me.encode(e);
}
function y(e, t) {
  if (typeof e != "string" || e.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = Me.decode(e);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (Me.encode(r) !== e)
    throw new Error("Invalid canonical base64url data");
  if (t !== void 0 && r.length !== t)
    throw new Error(`Expected ${t} decoded bytes`);
  return r;
}
function Y(e, t) {
  let r = e.length ^ t.length;
  const n = Math.max(e.length, t.length);
  for (let i = 0; i < n; i += 1)
    r |= (e[i] ?? 0) ^ (t[i] ?? 0);
  return r === 0;
}
function ge(e) {
  return new Uint8Array(e);
}
function k(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== t)
    throw new Error(`${r} must be ${t} bytes`);
}
function K(e, t, r) {
  const n = Object.keys(e).sort(), i = [...t].sort();
  if (n.length !== i.length || n.some((o, s) => o !== i[s]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function Ee(e) {
  return N(JSON.stringify(e));
}
function he(e) {
  return Uint8Array.from(e).buffer;
}
async function U(e) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", he(e)));
}
async function g(e, t, r) {
  const n = await U(t), i = await crypto.subtle.importKey(
    "raw",
    he(e),
    "HKDF",
    !1,
    ["deriveBits"]
  ), o = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: he(n),
      info: he(N(r))
    },
    i,
    256
  );
  return new Uint8Array(o);
}
const Or = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, jr = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, Et = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Ar {
  kind;
  #e;
  constructor(t, r, n) {
    if (t !== Et)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = ge(n), Object.freeze(this);
  }
  bytes() {
    return ge(this.#e);
  }
  equals(t) {
    return Y(this.#e, t.#e);
  }
}
function _(e, t, r) {
  return mt(t), new Ar(
    Et,
    e,
    Ee([
      "atlaset",
      kr,
      t.deploymentId,
      e,
      t.ownerId,
      t.rootEpoch,
      ...r
    ])
  );
}
function d(e, t) {
  if (typeof e != "string" || !Or.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function u(e, t) {
  if (!Number.isSafeInteger(e) || e < 0)
    throw new Error(`${t} must be a safe non-negative integer`);
}
function ce(e, t) {
  try {
    y(e, 32);
  } catch {
    throw new Error(`${t} must be a canonical 32-byte base64url digest`);
  }
}
function mt(e) {
  if (typeof e.deploymentId != "string" || !jr.test(e.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  d(e.ownerId, "ownerId"), u(e.rootEpoch, "rootEpoch");
}
function Sr(e, t) {
  return u(t, "credentialGeneration"), _("opaque-credential", e, [
    We,
    t
  ]);
}
function Mr(e, t) {
  return u(t, "credentialGeneration"), _("password-root", e, [
    We,
    t
  ]);
}
function It(e, t) {
  return d(t, "objectId"), _("object-key", e, [t]);
}
const Kt = /* @__PURE__ */ new WeakMap();
function Cr(e, t) {
  if (d(t.relationshipId, "relationshipId"), d(t.ownerId, "ownerId"), d(t.helperId, "helperId"), d(t.helperKeyId, "helperKeyId"), y(t.helperPublicKeyB64u, 32), u(t.relationshipEpoch, "relationshipEpoch"), e.ownerId !== t.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = _("contact-recipient-key", e, [
    t.ownerId,
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.helperPublicKeyB64u,
    t.relationshipEpoch,
    "recovery"
  ]);
  return Kt.set(r, t.helperPublicKeyB64u), r;
}
function _t(e) {
  const t = Kt.get(e);
  if (!t)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return t;
}
const vt = /* @__PURE__ */ new WeakMap();
function Tr(e, t) {
  if (d(t.ownerId, "ownerId"), d(t.recipientId, "recipientId"), d(t.relationshipId, "relationshipId"), d(t.recipientKeyId, "recipientKeyId"), y(t.recipientPublicKeyB64u, 32), u(t.relationshipEpoch, "relationshipEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (e.ownerId !== t.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = _("inheritance-recipient-key", e, [
    t.ownerId,
    t.recipientId,
    t.relationshipId,
    t.recipientKeyId,
    t.recipientPublicKeyB64u,
    t.relationshipEpoch,
    t.purpose
  ]);
  return vt.set(r, t.recipientPublicKeyB64u), r;
}
function kt(e) {
  const t = vt.get(e);
  if (!t)
    throw new Error("Inheritance recipient-key context must come from its fixed-schema builder");
  return t;
}
function Dr(e, t) {
  return u(t, "kitEpoch"), _("word-root", e, [t]);
}
function Rt(e) {
  return _("recovery-proof-key", e, []);
}
function Pt(e) {
  return _("inheritance-manifest-key", e, ["inheritance"]);
}
function ze(e, t) {
  if (ce(t.manifestDigestB64u, "manifestDigestB64u"), d(t.objectId, "objectId"), u(t.objectVersion, "objectVersion"), d(t.recipientId, "recipientId"), d(t.recipientKeyId, "recipientKeyId"), y(t.recipientPublicKeyB64u, 32), d(t.relationshipId, "relationshipId"), u(t.relationshipEpoch, "relationshipEpoch"), u(t.scopeEpoch, "scopeEpoch"), u(t.grantEpoch, "grantEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return _("inheritance-manifest", e, [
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
function Qe(e, t) {
  if (d(t.operationId, "operationId"), y(t.nonceB64u, 32), u(t.expiresAt, "expiresAt"), u(t.expectedSecurityEpoch, "expectedSecurityEpoch"), u(t.expectedRelationshipEpoch, "expectedRelationshipEpoch"), u(t.newCredentialGeneration, "newCredentialGeneration"), ce(t.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), ce(t.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(t.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return ce(t.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), _("recovery-proof", e, [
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
function Ur(e, t) {
  return d(t.relationshipId, "relationshipId"), d(t.helperId, "helperId"), d(t.helperKeyId, "helperKeyId"), u(t.relationshipEpoch, "relationshipEpoch"), _("contact-root", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch
  ]);
}
function Hr(e, t) {
  return Ur(e, t), d(t.requestId, "requestId"), u(t.requestEpoch, "requestEpoch"), ce(t.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), u(t.expiresAt, "expiresAt"), _("contact-transfer", e, [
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
function qr(e, t) {
  return d(t.recipientId, "recipientId"), d(t.recipientKeyId, "recipientKeyId"), d(t.objectId, "objectId"), u(t.objectVersion, "objectVersion"), u(t.scopeEpoch, "scopeEpoch"), u(t.grantEpoch, "grantEpoch"), _("inheritance-grant", e, [
    t.recipientId,
    t.recipientKeyId,
    t.objectId,
    t.objectVersion,
    t.scopeEpoch,
    t.grantEpoch
  ]);
}
function xt(e, t) {
  if (d(t.operationId, "operationId"), u(t.sourceRootEpoch, "sourceRootEpoch"), u(t.targetRootEpoch, "targetRootEpoch"), t.targetRootEpoch <= t.sourceRootEpoch || e.rootEpoch !== t.targetRootEpoch)
    throw new Error("Migration target root epoch must advance and match the account context");
  if (!/^[0-9a-f]{64}$/.test(t.manifestDigestHex))
    throw new Error("manifestDigestHex must be a lowercase SHA-256 digest");
  if (t.purpose !== "retained-account-hierarchy-rotation")
    throw new Error("Migration purpose is unsupported");
}
const Bt = /* @__PURE__ */ new WeakMap(), Ot = /* @__PURE__ */ new WeakMap();
function se(e, t) {
  if (xt(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  u(t.objectVersion, "objectVersion"), t.secretKind === "sharing-private-key" && y(t.publicKeyB64u, 32);
  const r = _("migration-secret", e, [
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
  return Bt.set(r, t.secretKind), t.secretKind === "sharing-private-key" && Ot.set(r, t.publicKeyB64u), r;
}
function Vr(e) {
  const t = Bt.get(e);
  if (!t) throw new Error("Migration secret context must come from its fixed-schema builder");
  return t;
}
function Lr(e) {
  const t = Ot.get(e);
  if (!t) throw new Error("Migration sharing-key context has no pinned public key");
  return t;
}
function jt(e, t) {
  if (xt(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  return u(t.objectVersion, "objectVersion"), d(t.recipientId, "recipientId"), d(t.recipientKeyId, "recipientKeyId"), y(t.recipientPublicKeyB64u, 32), _("migration-recipient-grant", e, [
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
const pe = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class me {
  #e;
  constructor(t, r, n) {
    k(t, r, n), this.#e = ge(t);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [pe](t) {
    if (!this.#e)
      throw new Error(`${t} has been disposed`);
    return ge(this.#e);
  }
}
class ne extends me {
  constructor(t) {
    super(t, 32, "Account root");
  }
}
class Nr extends me {
  constructor(t) {
    super(t, 64, "OPAQUE export key");
  }
}
class At extends me {
  constructor(t) {
    super(t, 16, "Transfer secret");
  }
}
class ye extends me {
  constructor(t) {
    super(t, 32, "Recipient private key");
  }
}
function S(e) {
  return e[pe]("Account root");
}
function Yr(e) {
  return e[pe]("OPAQUE export key");
}
function $r(e) {
  return e[pe]("Transfer secret");
}
function Je(e) {
  return e[pe]("Recipient private key");
}
const dt = 1024;
function St(e) {
  if (typeof e != "string" || N(e).length === 0)
    throw new Error("Password must not be empty");
  if (N(e).length > dt)
    throw new Error(`Password must not exceed ${dt} UTF-8 bytes`);
}
function Xe(e) {
  if (e.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function D(e, t, r) {
  try {
    y(e, t);
  } catch {
    throw new Error(`${r} is not a canonical ${t}-byte OPAQUE message`);
  }
}
function Mt(e, t) {
  if (D(e, 32, "OPAQUE server static public key"), t !== void 0) {
    const r = y(e, 32), n = y(t, 32);
    if (!Y(r, n))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function Ze(e) {
  Xe(e);
  const t = p(e.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", t]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", t])
  };
}
function Ct(e) {
  return new Nr(
    y(e, be.exportKey.bytes)
  );
}
class Fr {
  #e;
  #t;
  #r;
  constructor(t, r, n) {
    this.#e = t, this.#t = r, this.#r = n;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(t, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE registration handle has been consumed or disposed");
    const n = this.#e, i = this.#t;
    D(t, 64, "OPAQUE registration response"), await L.ready;
    try {
      const o = L.client.finishRegistration({
        password: n,
        clientRegistrationState: i,
        registrationResponse: t,
        identifiers: Ze(this.#r),
        keyStretching: be.keyStretching
      });
      return D(o.registrationRecord, 192, "OPAQUE registration record"), Mt(o.serverStaticPublicKey, r), {
        registrationRecord: o.registrationRecord,
        serverStaticPublicKeyB64u: o.serverStaticPublicKey,
        exportKey: Ct(o.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function vn(e, t) {
  St(e), Xe(t), await L.ready;
  const r = L.client.startRegistration({ password: e });
  return D(r.registrationRequest, 32, "OPAQUE registration request"), D(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new Fr(e, r.clientRegistrationState, t)
  };
}
class Gr {
  #e;
  #t;
  #r;
  constructor(t, r, n) {
    this.#e = t, this.#t = r, this.#r = n;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(t, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE login handle has been consumed or disposed");
    const n = this.#e, i = this.#t;
    D(t, 320, "OPAQUE login response"), await L.ready;
    try {
      const o = L.client.finishLogin({
        password: n,
        clientLoginState: i,
        loginResponse: t,
        identifiers: Ze(this.#r),
        keyStretching: be.keyStretching
      });
      if (!o)
        throw new Error("OPAQUE authentication failed");
      return D(o.finishLoginRequest, 64, "OPAQUE login finalization"), Mt(o.serverStaticPublicKey, r), {
        finishLoginRequest: o.finishLoginRequest,
        serverStaticPublicKeyB64u: o.serverStaticPublicKey,
        exportKey: Ct(o.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function kn(e, t) {
  St(e), Xe(t), await L.ready;
  const r = L.client.startLogin({ password: e });
  return D(r.startLoginRequest, 96, "OPAQUE login request"), D(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new Gr(e, r.clientLoginState, t)
  };
}
const Tt = "xchacha20poly1305-ietf", qe = 1048576;
function Dt(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protocol envelope must be an object");
  if (K(
    e,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), e.v !== 2 || e.alg !== Tt)
    throw new Error("Unsupported protocol envelope profile");
  const r = y(
    e.nonce_b64u,
    t.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), n = y(e.ciphertext_b64u);
  if (n.length < t.crypto_aead_xchacha20poly1305_ietf_ABYTES || n.length > qe + t.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: n };
}
async function A(e, t, r) {
  await a.ready;
  const n = a.randombytes_buf(a.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return C(e, t, r, n);
}
async function C(e, t, r, n) {
  await a.ready;
  const i = a;
  if (k(e, i.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), k(n, i.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(t instanceof Uint8Array) || t.length > qe)
    throw new Error(`Protocol plaintext must not exceed ${qe} bytes`);
  const o = i.crypto_aead_xchacha20poly1305_ietf_encrypt(
    t,
    r.bytes(),
    null,
    n,
    e
  );
  return {
    v: 2,
    alg: Tt,
    nonce_b64u: p(n),
    ciphertext_b64u: p(o)
  };
}
async function H(e, t, r) {
  await a.ready;
  const n = a;
  k(e, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: i, ciphertext: o } = Dt(t, n);
  try {
    return n.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      o,
      r.bytes(),
      i,
      e
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function Rn(e) {
  await a.ready, Dt(e, a);
  const t = JSON.stringify({
    v: e.v,
    alg: e.alg,
    nonce_b64u: e.nonce_b64u,
    ciphertext_b64u: e.ciphertext_b64u
  });
  return p(await U(N(t)));
}
function Ut(e) {
  if (e.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function Ht(e, t) {
  const r = Yr(e);
  try {
    return await g(r, t.bytes(), Te);
  } finally {
    r.fill(0);
  }
}
async function Wr() {
  return await a.ready, new ne(a.randombytes_buf(32));
}
function ut(e) {
  return new ne(e);
}
async function zr(e, t, r) {
  Ut(r);
  const n = await Ht(t, r), i = S(e);
  try {
    return await A(n, i, r);
  } finally {
    n.fill(0), i.fill(0);
  }
}
async function Qr(e, t, r) {
  Ut(r);
  const n = await Ht(t, r);
  let i;
  try {
    return i = await H(n, e, r), new ne(i);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
async function Pn(e, t, r, n, i) {
  const o = await Qr(e, t, r);
  try {
    return await zr(o, n, i);
  } finally {
    o.dispose();
  }
}
function qt(e) {
  if (e.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Vt(e, t) {
  const r = S(e);
  try {
    return await g(r, t.bytes(), De);
  } finally {
    r.fill(0);
  }
}
async function Jr(e, t, r) {
  qt(r), k(t, 32, "Object encryption key");
  const n = await Vt(e, r);
  try {
    return await A(n, t, r);
  } finally {
    n.fill(0);
  }
}
async function xn(e, t, r) {
  qt(r);
  const n = await Vt(e, r);
  let i;
  try {
    return i = await H(n, t, r), k(i, 32, "Object encryption key"), i;
  } catch (o) {
    throw i?.fill(0), o;
  } finally {
    n.fill(0);
  }
}
const et = "x25519-xsalsa20poly1305-sealedbox", Ve = 65536;
async function Bn() {
  await a.ready;
  const e = a.crypto_box_keypair(), t = {
    publicKeyB64u: p(e.publicKey),
    privateKey: new ye(e.privateKey)
  };
  return e.privateKey.fill(0), t;
}
function On(e) {
  return new ye(y(e, 32));
}
async function Oe(e) {
  await a.ready, k(e, a.crypto_box_SEEDBYTES, "Recipient key seed");
  const t = a.crypto_box_seed_keypair(e), r = {
    publicKeyB64u: p(t.publicKey),
    privateKeyB64u: p(t.privateKey)
  };
  return t.privateKey.fill(0), r;
}
function Lt(e, t) {
  if (!(t instanceof Uint8Array) || t.length > Ve)
    throw new Error(`Sealed grant payload must not exceed ${Ve} bytes`);
  return Ee([
    "atlaset",
    2,
    "sealed-grant",
    p(e.bytes()),
    p(t)
  ]);
}
function Xr(e, t) {
  let r;
  try {
    r = JSON.parse(bt(t));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const n = y(r[3]);
  if (!Y(n, e.bytes()))
    throw new Error("Sealed grant context does not match");
  const i = y(r[4]);
  if (i.length > Ve)
    throw new Error("Sealed grant payload is too large");
  return i;
}
async function tt(e, t, r) {
  await a.ready;
  const n = y(t, a.crypto_box_PUBLICKEYBYTES), i = a.crypto_box_seal(Lt(r, e), n);
  return { v: 2, alg: et, ciphertext_b64u: p(i) };
}
async function je(e, t, r, n) {
  await a.ready;
  const i = a;
  k(n, i.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const o = y(
    t,
    i.crypto_box_PUBLICKEYBYTES
  ), s = i.crypto_box_seed_keypair(n), l = new Uint8Array(s.publicKey.length + o.length);
  l.set(s.publicKey), l.set(o, s.publicKey.length);
  const f = i.crypto_generichash(i.crypto_box_NONCEBYTES, l), R = i.crypto_box_easy(
    Lt(r, e),
    f,
    o,
    s.privateKey
  ), P = new Uint8Array(s.publicKey.length + R.length);
  return P.set(s.publicKey), P.set(R, s.publicKey.length), s.privateKey.fill(0), f.fill(0), l.fill(0), { v: 2, alg: et, ciphertext_b64u: p(P) };
}
async function Nt(e, t, r, n) {
  if (await a.ready, !e || typeof e != "object" || Array.isArray(e))
    throw new Error("Sealed grant must be an object");
  if (K(
    e,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), e.v !== 2 || e.alg !== et)
    throw new Error("Unsupported sealed grant profile");
  const i = y(t, a.crypto_box_PUBLICKEYBYTES), o = Je(r), s = y(e.ciphertext_b64u);
  try {
    const l = a.crypto_box_seal_open(s, i, o);
    if (!l)
      throw new Error("Sealed grant authentication failed");
    return Xr(n, l);
  } catch (l) {
    throw l instanceof Error && l.message.includes("context") ? l : new Error("Sealed grant authentication failed");
  } finally {
    o.fill(0);
  }
}
async function jn(e, t, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return k(e, 32, "Object encryption key"), tt(e, t, r);
}
async function An(e, t, r, n) {
  if (n.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const i = await Nt(
    e,
    t,
    r,
    n
  );
  return k(i, 32, "Object encryption key"), i;
}
const Yt = "atlaset-account-migration-catalogue-v1", Le = "retained-account-hierarchy-rotation", Ne = /^[a-z][a-z0-9_]{0,63}$/, Ye = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/, fe = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, $e = /^[0-9a-f]{64}$/, j = "";
class $t {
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
function Ft(e) {
  return Array.from(e, (t) => t.toString(16).padStart(2, "0")).join("");
}
function T(e) {
  return `${e.family}${j}${e.objectId}${j}${e.objectVersion}`;
}
function te(e, t, r = 0) {
  if (!Number.isSafeInteger(e) || e < r) throw new Error(`${t} is invalid`);
}
function re(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error(`${t} must be an object`);
}
function Ae(e, t) {
  if (re(e, t), K(e, ["algorithm", "ciphertext", "nonce"], t), e.algorithm !== "xsalsa20-poly1305" || typeof e.ciphertext != "string" || typeof e.nonce != "string")
    throw new Error(`${t} is unsupported or malformed`);
}
function Zr(e) {
  switch (re(e, "Migration adapter"), e.kind) {
    case "legacy-object":
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      K(e, ["kind"], "Migration adapter");
      return;
    case "legacy-attachment":
      K(e, ["kind", "parentFamily", "parentObjectId", "parentObjectVersion"], "Migration adapter");
      return;
    case "key-reference":
      K(e, ["kind", "targetFamily", "targetObjectId", "targetObjectVersion"], "Migration adapter");
      return;
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      K(e, ["kind", "groupId"], "Migration adapter");
      return;
    case "recipient-grant":
      K(e, [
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
function en(e) {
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
function tn(e) {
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
      en(t.adapter)
    ])
  ];
}
async function Gt(e) {
  return Ft(await U(Ee(tn(e))));
}
function rn(e) {
  if (re(e, "Migration catalogue entry"), K(e, [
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
  ], "Migration catalogue entry"), !Ne.test(e.family)) throw new Error("Migration entry family is invalid");
  if (typeof e.objectId != "string" || !Ye.test(e.objectId))
    throw new Error("Migration entry objectId is invalid");
  if (te(e.objectVersion, "Migration entry objectVersion", 1), !["rotate", "recreate", "retire", "preserve"].includes(e.disposition))
    throw new Error("Migration entry disposition is unsupported");
  if (!$e.test(e.sourceDigestHex)) throw new Error("Migration source digest is invalid");
  if (te(e.sourceBytes, "Migration sourceBytes"), typeof e.requiresKey != "boolean" || typeof e.keyPresent != "boolean" || typeof e.isBlob != "boolean")
    throw new Error("Migration entry flags are invalid");
  if (e.blockerCode !== null || e.requiresKey && !e.keyPresent)
    throw new Error("Migration catalogue contains a blocked or missing-key entry");
  const t = e.adapter;
  if (Zr(t), t.kind === "legacy-object" && (e.disposition !== "rotate" || !e.requiresKey || e.isBlob))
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
async function Wt(e) {
  if (re(e, "Account migration catalogue"), K(e, [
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
  ], "Account migration catalogue"), !e || e.schema !== Yt)
    throw new Error("Unsupported account migration catalogue");
  if (mt({
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }), !fe.test(e.operationId))
    throw new Error("Migration operationId is invalid");
  if (te(e.sourceRootEpoch, "sourceRootEpoch"), te(e.targetRootEpoch, "targetRootEpoch", 1), e.targetRootEpoch <= e.sourceRootEpoch) throw new Error("Migration target epoch must advance");
  if (e.purpose !== Le) throw new Error("Migration purpose is unsupported");
  if (!$e.test(e.sourceManifestDigestHex))
    throw new Error("Migration source manifest digest is invalid");
  if (!Array.isArray(e.entries) || e.entries.length < 1 || e.entries.length > 1e5)
    throw new Error("Migration catalogue size is invalid");
  let t = "";
  const r = /* @__PURE__ */ new Set();
  for (const o of e.entries) {
    rn(o);
    const s = T(o);
    if (r.has(s)) throw new Error("Migration catalogue contains a duplicate entry");
    if (t && s <= t) throw new Error("Migration catalogue is not canonically ordered");
    r.add(s), t = s;
  }
  if (!$e.test(e.digestHex) || await Gt(e) !== e.digestHex)
    throw new Error("Migration catalogue digest does not match");
  for (const o of e.entries) {
    const s = o.adapter;
    if ("targetFamily" in s) {
      if (!Ne.test(s.targetFamily) || !Ye.test(s.targetObjectId))
        throw new Error("Migration adapter target is invalid");
      te(s.targetObjectVersion, "Migration adapter targetObjectVersion", 1);
    }
    if (s.kind === "legacy-attachment") {
      if (!Ne.test(s.parentFamily) || !Ye.test(s.parentObjectId))
        throw new Error("Migration attachment parent is invalid");
      te(s.parentObjectVersion, "Migration attachment parentObjectVersion", 1);
    }
    if ((s.kind === "recreate-sharing-public" || s.kind === "rotate-sharing-private") && !fe.test(s.groupId))
      throw new Error("Migration sharing groupId is invalid");
    if (s.kind === "recipient-grant") {
      if (!fe.test(s.recipientId) || !fe.test(s.recipientKeyId))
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
  const n = e.entries.flatMap((o) => o.adapter.kind === "recreate-sharing-public" ? [{ entry: o, groupId: o.adapter.groupId }] : []), i = e.entries.flatMap((o) => o.adapter.kind === "rotate-sharing-private" ? [{ entry: o, groupId: o.adapter.groupId }] : []);
  if (n.length !== i.length || n.some((o) => !i.some((s) => s.groupId === o.groupId)))
    throw new Error("Migration sharing hierarchy is incomplete");
  if (n.length > 1) throw new Error("Multiple migration sharing hierarchies are unsupported");
}
async function Sn(e, t) {
  if (await a.ready, typeof e != "string" || e.length < 1) throw new Error("Migration password is required");
  if (!(t instanceof Uint8Array) || t.length !== a.crypto_pwhash_SALTBYTES)
    throw new Error(`Migration salt must be ${a.crypto_pwhash_SALTBYTES} bytes`);
  const r = a.from_string(e), n = a.crypto_pwhash(
    32,
    r,
    t,
    a.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    a.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    a.crypto_pwhash_ALG_DEFAULT
  );
  try {
    return new $t(n);
  } finally {
    n.fill(0), r.fill(0);
  }
}
function zt(e) {
  if (!(e instanceof $t)) throw new Error("Legacy migration key is not package-owned");
  return e.copy();
}
async function Se(e, t) {
  await a.ready;
  let r;
  try {
    r = a.from_base64(t);
  } catch {
    throw new Error("Legacy envelope is invalid");
  }
  if (r.length <= a.crypto_secretbox_NONCEBYTES + a.crypto_secretbox_MACBYTES)
    throw new Error("Legacy envelope is invalid");
  const n = r.slice(0, a.crypto_secretbox_NONCEBYTES), i = r.slice(a.crypto_secretbox_NONCEBYTES), o = a.crypto_secretbox_open_easy(i, n, e);
  if (!o) throw new Error("Legacy envelope authentication failed");
  return o;
}
function Qt(e) {
  return {
    operationId: e.operationId,
    sourceRootEpoch: e.sourceRootEpoch,
    targetRootEpoch: e.targetRootEpoch,
    manifestDigestHex: e.digestHex,
    purpose: e.purpose
  };
}
async function Fe(e, t) {
  const r = S(e);
  try {
    return await g(r, t.bytes(), He);
  } finally {
    r.fill(0);
  }
}
async function Mn(e, t, r) {
  if (r.kind !== "migration-secret") throw new Error("Migration secret context is required");
  if (Vr(r) !== "sharing-private-key")
    throw new Error("Migration sharing-private-key context is required");
  const n = await Fe(e, r);
  let i;
  try {
    i = await H(n, t, r);
    const o = a.crypto_scalarmult_base(i), s = y(Lr(r), 32);
    try {
      if (!Y(o, s))
        throw new Error("Migrated sharing private key does not match its pinned public key");
    } finally {
      o.fill(0), s.fill(0);
    }
    return new ye(i);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
function Jt(e) {
  const t = {
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  };
  return se(t, {
    ...Qt(e),
    secretKind: "target-root",
    family: "account_root",
    objectId: e.ownerId,
    objectVersion: e.targetRootEpoch
  });
}
async function Cn(e, t, r) {
  await Wt(r);
  const n = zt(e);
  let i;
  try {
    return i = await H(n, t, Jt(r)), new ne(i);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
async function oe(e) {
  return Ft(await U(Ee(e)));
}
function nn(e, t) {
  if (!Array.isArray(t)) throw new Error("Migration sources must be an array");
  const r = /* @__PURE__ */ new Map();
  for (const i of t) {
    re(i, "Migration source");
    const o = ["kind", "family", "objectId", "objectVersion", "sourceDigestHex"];
    if (i.kind === "legacy-object") {
      if (K(i, [...o, "encryptedOek", "payloads"], "Migration source"), typeof i.encryptedOek != "string" || !Array.isArray(i.payloads) || i.payloads.length < 1 || i.payloads.length > 256)
        throw new Error("Migration object source is malformed");
      for (const f of i.payloads)
        re(f, "Migration object payload"), K(f, ["slot", "envelope"], "Migration object payload"), Ae(f.envelope, "Migration object envelope");
    } else if (i.kind === "legacy-attachment")
      K(i, [...o, "encryptedFileKey", "encryptedFileData"], "Migration source"), Ae(i.encryptedFileKey, "Migration attachment key envelope"), Ae(i.encryptedFileData, "Migration attachment data envelope");
    else if (i.kind === "legacy-metadata-key") {
      if (K(i, [...o, "encryptedMetadataLookupKey"], "Migration source"), typeof i.encryptedMetadataLookupKey != "string")
        throw new Error("Migration metadata-key source is malformed");
    } else
      throw new Error("Migration source adapter is unsupported");
    const s = T(i);
    if (r.has(s)) throw new Error("Migration sources contain a duplicate entry");
    const l = e.entries.find((f) => T(f) === s);
    if (!l || l.adapter.kind !== i.kind || l.sourceDigestHex !== i.sourceDigestHex)
      throw new Error("Migration source does not match the immutable catalogue");
    r.set(s, i);
  }
  const n = e.entries.filter((i) => ["legacy-object", "legacy-attachment", "legacy-metadata-key"].includes(i.adapter.kind));
  if (r.size !== n.length || n.some((i) => !r.has(T(i))))
    throw new Error("Migration sources are incomplete or contain extras");
  return r;
}
async function Tn(e, t, r) {
  await a.ready, await Wt(t);
  const n = nn(t, r), i = zt(e), o = await Wr(), s = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, l = Qt(t), f = /* @__PURE__ */ new Map(), R = [], P = [], J = [];
  let ie = null, q = null;
  try {
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-object") continue;
      const I = n.get(T(c)), m = await Se(i, I.encryptedOek), E = a.randombytes_buf(32);
      try {
        if (m.length !== 32) throw new Error("Legacy object key has invalid length");
        const b = /* @__PURE__ */ new Set(), x = [];
        for (const h of I.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(h.slot) || b.has(h.slot))
            throw new Error("Migration payload slot is invalid or duplicated");
          b.add(h.slot);
          const M = await xe(h.envelope, m);
          x.push({
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: h.slot,
            envelope: await Be(M, E)
          });
        }
        if (x.length < 1) throw new Error("Migration object has no ciphertext payload");
        const W = await Jr(
          o,
          E,
          It(s, c.objectId)
        ), B = await oe([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.objectVersion,
          c.sourceDigestHex,
          W,
          x.map((h) => [h.slot, h.envelope])
        ]);
        R.push({
          v: 1,
          family: c.family,
          objectId: c.objectId,
          objectVersion: c.objectVersion,
          sourceDigestHex: c.sourceDigestHex,
          wrappedOek: W,
          ciphertext: x,
          outputDigestHex: B
        }), f.set(T(c), new Uint8Array(E));
      } finally {
        m.fill(0), E.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-attachment") continue;
      const I = n.get(T(c)), m = `${c.adapter.parentFamily}${j}${c.adapter.parentObjectId}${j}${c.adapter.parentObjectVersion}`, E = f.get(m);
      if (!E) throw new Error("Migration attachment parent key is unavailable");
      const b = t.entries.find((h) => T(h) === m), x = n.get(m), W = await Se(i, x.encryptedOek), B = a.randombytes_buf(32);
      try {
        const h = await xe(I.encryptedFileKey, W);
        if (!h || !Array.isArray(h.dek) || h.dek.length !== 32 || h.dek.some((V) => !Number.isInteger(V) || V < 0 || V > 255))
          throw new Error("Legacy attachment key payload is invalid");
        const M = Uint8Array.from(h.dek);
        try {
          const V = await xe(I.encryptedFileData, M), X = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_key",
            envelope: await Be({ dek: Array.from(B) }, E)
          }, Z = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_data",
            envelope: await Be(V, B)
          }, de = await oe([
            1,
            t.digestHex,
            c.family,
            c.objectId,
            c.objectVersion,
            c.sourceDigestHex,
            b.family,
            b.objectId,
            b.objectVersion,
            X,
            Z
          ]);
          P.push({
            v: 1,
            family: c.family,
            objectId: c.objectId,
            objectVersion: c.objectVersion,
            sourceDigestHex: c.sourceDigestHex,
            parentFamily: b.family,
            parentObjectId: b.objectId,
            parentObjectVersion: b.objectVersion,
            encryptedFileKey: X,
            encryptedFileData: Z,
            outputDigestHex: de
          });
        } finally {
          M.fill(0);
        }
      } finally {
        W.fill(0), B.fill(0);
      }
    }
    const v = t.entries.find((c) => c.adapter.kind === "legacy-metadata-key");
    if (v) {
      if (t.entries.filter((x) => x.adapter.kind === "legacy-metadata-key").length !== 1)
        throw new Error("Multiple metadata lookup keys are unsupported");
      const c = n.get(T(v)), I = await Se(i, c.encryptedMetadataLookupKey), m = a.randombytes_buf(32), E = se(s, {
        ...l,
        secretKind: "metadata-lookup-key",
        family: v.family,
        objectId: v.objectId,
        objectVersion: v.objectVersion
      }), b = await Fe(o, E);
      try {
        if (I.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
        ie = await A(b, m, E);
      } finally {
        I.fill(0), m.fill(0), b.fill(0);
      }
    }
    const $ = t.entries.find((c) => c.adapter.kind === "recreate-sharing-public"), F = t.entries.find((c) => c.adapter.kind === "rotate-sharing-private");
    if ($ && F && $.adapter.kind === "recreate-sharing-public" && F.adapter.kind === "rotate-sharing-private") {
      const c = a.crypto_box_keypair(), I = p(c.publicKey), m = se(s, {
        ...l,
        secretKind: "sharing-private-key",
        family: F.family,
        objectId: F.objectId,
        objectVersion: F.objectVersion,
        publicKeyB64u: I
      }), E = await Fe(o, m);
      try {
        const b = await A(E, c.privateKey, m);
        q = {
          v: 1,
          groupId: $.adapter.groupId,
          publicKeyB64u: I,
          privateKeyEnvelope: b,
          outputDigestHex: await oe([
            1,
            t.digestHex,
            $.adapter.groupId,
            I,
            b
          ])
        };
      } finally {
        c.privateKey.fill(0), E.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "recipient-grant") continue;
      const I = `${c.adapter.targetFamily}${j}${c.adapter.targetObjectId}${j}${c.adapter.targetObjectVersion}`, m = f.get(I);
      if (!m) throw new Error("Migration recipient grant target key is unavailable");
      const E = jt(s, {
        ...l,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u
      }), b = await tt(m, c.adapter.recipientPublicKeyB64u, E);
      J.push({
        v: 1,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u,
        grant: b,
        outputDigestHex: await oe([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          E.kind,
          b
        ])
      });
    }
    const le = S(o);
    let G;
    try {
      G = await A(
        i,
        le,
        Jt(t)
      );
    } finally {
      le.fill(0);
    }
    const Ie = await oe([
      1,
      t.digestHex,
      G,
      R.map((c) => c.outputDigestHex),
      P.map((c) => c.outputDigestHex),
      J.map((c) => c.outputDigestHex),
      ie,
      q?.outputDigestHex ?? null
    ]);
    return {
      v: 1,
      targetRoot: o,
      targetRootEnvelope: G,
      sourceManifestDigestHex: t.sourceManifestDigestHex,
      catalogueDigestHex: t.digestHex,
      stagingDigestHex: Ie,
      stagedObjects: R,
      stagedAttachments: P,
      recipientGrants: J,
      metadataLookupKeyEnvelope: ie,
      sharingHierarchy: q
    };
  } catch (v) {
    throw o.dispose(), v;
  } finally {
    i.fill(0);
    for (const v of f.values()) v.fill(0);
  }
}
function Xt(e) {
  if (e.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  _t(e);
}
async function Zt(e, t) {
  const r = S(e);
  try {
    return await g(r, t.bytes(), ft);
  } finally {
    r.fill(0);
  }
}
async function er(e, t) {
  await a.ready, k(e, a.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = a.crypto_scalarmult_base(e), n = y(
    _t(t),
    a.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!Y(r, n))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), n.fill(0);
  }
}
async function Dn(e, t, r) {
  Xt(r);
  const n = Je(t);
  let i;
  try {
    return await er(n, r), i = await Zt(e, r), await A(i, n, r);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
async function Un(e, t, r) {
  Xt(r);
  const n = await Zt(e, r);
  let i;
  try {
    return i = await H(n, t, r), await er(i, r), new ye(i);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
function tr(e) {
  if (e.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  kt(e);
}
async function rr(e, t) {
  const r = S(e);
  try {
    return await g(
      r,
      t.bytes(),
      ht
    );
  } finally {
    r.fill(0);
  }
}
async function nr(e, t) {
  await a.ready, k(e, a.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = a.crypto_scalarmult_base(e), n = y(
    kt(t),
    a.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!Y(r, n))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), n.fill(0);
  }
}
async function Hn(e, t, r) {
  tr(r);
  const n = Je(t);
  let i;
  try {
    return await nr(n, r), i = await rr(e, r), await A(i, n, r);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
async function qn(e, t, r) {
  tr(r);
  const n = await rr(e, r);
  let i;
  try {
    return i = await H(n, t, r), await nr(i, r), new ye(i);
  } finally {
    n.fill(0), i?.fill(0);
  }
}
const rt = 16;
function ir(e) {
  if (e.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function on(e) {
  if (typeof e != "string" || !_r(e, ae))
    throw new Error("Recovery phrase is invalid");
  let t;
  try {
    t = new Uint8Array(vr(e, ae));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (t.length !== rt || Ge(t, ae) !== e)
    throw t.fill(0), new Error("Recovery phrase is invalid");
  return t;
}
async function or(e, t) {
  return g(e, t.bytes(), Ue);
}
async function Vn(e, t) {
  const r = crypto.getRandomValues(new Uint8Array(rt));
  return an(e, t, r);
}
async function an(e, t, r) {
  ir(t), k(r, rt, "Recovery entropy");
  const n = new Uint8Array(r), i = S(e);
  let o;
  try {
    const s = Ge(n, ae);
    return o = await or(n, t), {
      phrase: s,
      envelope: await A(o, i, t)
    };
  } finally {
    n.fill(0), i.fill(0), o?.fill(0);
  }
}
async function Ln(e, t, r) {
  ir(r);
  const n = on(e);
  let i, o;
  try {
    return i = await or(n, r), o = await H(i, t, r), new ne(o);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    n.fill(0), i?.fill(0), o?.fill(0);
  }
}
const ar = "ed25519-sha256-context-v2";
async function cr(e, t) {
  await a.ready;
  const r = S(e);
  let n;
  try {
    return n = await g(
      r,
      Rt(t).bytes(),
      Rr
    ), a.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function cn(e, t) {
  const r = await cr(e, t);
  try {
    return p(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function sn(e, t, r) {
  await a.ready;
  const n = Qe(t, r), i = await U(n.bytes()), o = await cr(e, t);
  try {
    return {
      v: 2,
      alg: ar,
      challenge_digest_b64u: p(i),
      signature_b64u: p(a.crypto_sign_detached(i, o.privateKey))
    };
  } finally {
    i.fill(0), o.privateKey.fill(0);
  }
}
async function Nn(e, t, r, n, i) {
  if (await a.ready, !Number.isSafeInteger(i) || i < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!n || typeof n != "object" || Array.isArray(n))
    throw new Error("Recovery proof must be an object");
  if (K(
    n,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), n.v !== 2 || n.alg !== ar)
    throw new Error("Unsupported recovery proof profile");
  const o = y(e, a.crypto_sign_PUBLICKEYBYTES), s = y(n.signature_b64u, a.crypto_sign_BYTES), l = y(n.challenge_digest_b64u, 32), f = await U(Qe(t, r).bytes());
  return r.expiresAt < i || !Y(l, f) ? !1 : a.crypto_sign_verify_detached(s, f, o);
}
const sr = "ed25519-sha256-inheritance-context-v2";
async function pn(e, t) {
  await a.ready;
  const r = S(e);
  let n;
  try {
    return n = await g(
      r,
      Pt(t).bytes(),
      Pr
    ), a.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function yn(e, t, r) {
  await a.ready;
  const n = await U(ze(t, r).bytes()), i = await pn(e, t);
  try {
    return {
      publicKeyB64u: p(i.publicKey),
      proof: {
        v: 2,
        alg: sr,
        context_digest_b64u: p(n),
        signature_b64u: p(a.crypto_sign_detached(n, i.privateKey))
      }
    };
  } finally {
    n.fill(0), i.privateKey.fill(0);
  }
}
async function Yn(e, t, r, n) {
  if (await a.ready, !n || typeof n != "object" || Array.isArray(n))
    throw new Error("Inheritance manifest proof must be an object");
  if (K(
    n,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), n.v !== 2 || n.alg !== sr)
    throw new Error("Unsupported inheritance manifest proof profile");
  const i = y(e, a.crypto_sign_PUBLICKEYBYTES), o = y(n.signature_b64u, a.crypto_sign_BYTES), s = y(n.context_digest_b64u, 32), l = await U(ze(t, r).bytes());
  return Y(s, l) ? a.crypto_sign_verify_detached(o, l, i) : !1;
}
const nt = 16, we = 26, ln = 4, dn = N("atlaset-transfer-code-v2"), un = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function fn(e, t) {
  const r = new Uint8Array(e.length + t.length);
  return r.set(e), r.set(t, e.length), r;
}
function hn(e) {
  return e.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function pr(e) {
  const t = fn(dn, e), r = await U(t);
  t.fill(0);
  const n = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), n.map((i) => un[i]).join("");
}
function wn(e) {
  return e.match(/.{1,6}/g)?.join("-") ?? e;
}
async function $n() {
  const e = crypto.getRandomValues(new Uint8Array(nt));
  return yr(e);
}
async function yr(e) {
  k(e, nt, "Transfer secret");
  const t = new Uint8Array(e), r = Ce.encode(t);
  if (r.length !== we)
    throw t.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const n = await pr(t), i = new At(t);
  return t.fill(0), { code: wn(`${r}${n}`), secret: i };
}
async function Fn(e) {
  if (typeof e != "string" || !/^[0-9A-Za-z -]+$/.test(e))
    throw new Error("Transfer code is invalid");
  const t = hn(e.replace(/[ -]/g, ""));
  if (t.length !== we + ln)
    throw new Error("Transfer code is invalid");
  const r = t.slice(0, we);
  let n;
  try {
    n = Ce.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (n.length !== nt || Ce.encode(n) !== r || t.slice(we) !== await pr(n))
    throw n.fill(0), new Error("Transfer code is invalid");
  return new At(n);
}
function lr(e) {
  if (e.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function dr(e, t) {
  const r = $r(e);
  try {
    return await g(r, t.bytes(), gt);
  } finally {
    r.fill(0);
  }
}
async function Gn(e, t, r) {
  lr(r);
  const n = await dr(t, r);
  try {
    return await A(n, e, r);
  } finally {
    n.fill(0);
  }
}
async function Wn(e, t, r) {
  lr(r);
  const n = await dr(t, r);
  try {
    return await H(n, e, r);
  } finally {
    n.fill(0);
  }
}
function it(e) {
  if (e.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function gn(e) {
  return N(
    JSON.stringify({
      v: e.v,
      alg: e.alg,
      nonce_b64u: e.nonce_b64u,
      ciphertext_b64u: e.ciphertext_b64u
    })
  );
}
function bn(e) {
  let t;
  try {
    t = JSON.parse(bt(e));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protected contact packet is malformed");
  const r = t;
  if (K(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function zn(e, t, r) {
  it(r), await a.ready;
  const n = a.randombytes_buf(32), i = S(e);
  let o;
  try {
    o = await g(n, r.bytes(), wt);
    const s = await A(o, i, r), l = await tt(
      gn(s),
      t,
      r
    );
    return {
      v: 2,
      service_complement_b64u: p(n),
      sealed_packet: l
    };
  } finally {
    n.fill(0), i.fill(0), o?.fill(0);
  }
}
async function Qn(e, t, r, n) {
  it(n);
  const i = await Nt(
    e,
    t,
    r,
    n
  );
  return bn(i);
}
async function Jn(e, t, r) {
  it(r);
  const n = y(t, 32);
  let i, o;
  try {
    return i = await g(n, r.bytes(), wt), o = await H(i, e, r), new ne(o);
  } finally {
    n.fill(0), i?.fill(0), o?.fill(0);
  }
}
function w(e, t = 0) {
  return Uint8Array.from({ length: e }, (r, n) => n + t & 255);
}
function ee(e) {
  return p(new Uint8Array(32).fill(e));
}
async function Xn() {
  const e = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, t = w(32, 64), r = ut(t), n = w(64), i = Mr(e, 7), o = Sr(e, 7), s = await g(
    n,
    i.bytes(),
    Te
  ), l = await C(
    s,
    t,
    i,
    w(24, 31)
  ), f = "a23e4567-e89b-42d3-a456-426614174000", R = w(32, 101), P = It(e, f), J = await g(
    t,
    P.bytes(),
    De
  ), ie = await C(
    J,
    R,
    P,
    w(24, 103)
  ), q = w(16, 11), v = Dr(e, 3), $ = await g(
    q,
    v.bytes(),
    Ue
  ), F = await C(
    $,
    t,
    v,
    w(24, 55)
  ), le = Ge(q, ae), G = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: ee(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: ee(2),
    newPasswordEnvelopeDigestB64u: ee(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: ee(4)
  }, Ie = await sn(r, e, G), c = await cn(r, e), I = w(16, 91), m = await yr(I), E = Hr(e, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: ee(8),
    expiresAt: 2e9
  }), b = await g(
    I,
    E.bytes(),
    gt
  ), x = N("synthetic protected contact packet"), W = await C(
    b,
    x,
    E,
    w(24, 79)
  ), B = qr(e, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: f,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), h = await Oe(w(32, 17)), M = {
    deploymentId: e.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, V = w(32, 181), X = Cr(M, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: e.ownerId,
    helperId: M.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: h.publicKeyB64u,
    relationshipEpoch: 2
  }), Z = await g(
    V,
    X.bytes(),
    ft
  ), de = y(h.privateKeyB64u, 32), ur = await C(
    Z,
    de,
    X,
    w(24, 127)
  ), fr = p(Z), z = {
    deploymentId: e.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, Ke = w(32, 211), hr = ut(Ke), O = await Oe(w(32, 37)), _e = Tr(
    z,
    {
      ownerId: e.ownerId,
      recipientId: z.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: O.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), ot = await g(
    Ke,
    _e.bytes(),
    ht
  ), at = y(
    O.privateKeyB64u,
    32
  ), wr = await C(
    ot,
    at,
    _e,
    w(24, 139)
  ), gr = await je(
    R,
    O.publicKeyB64u,
    B,
    w(32, 73)
  ), ve = {
    manifestDigestB64u: ee(10),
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
  }, ct = await yn(
    r,
    e,
    ve
  ), br = await je(
    R,
    h.publicKeyB64u,
    B,
    w(32, 49)
  ), Q = {
    schema: Yt,
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    operationId: "b23e4567-e89b-42d3-a456-426614174000",
    sourceRootEpoch: 3,
    targetRootEpoch: e.rootEpoch,
    purpose: Le,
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
  const ue = {
    operationId: Q.operationId,
    sourceRootEpoch: Q.sourceRootEpoch,
    targetRootEpoch: Q.targetRootEpoch,
    manifestDigestHex: Q.digestHex,
    purpose: Le
  }, ke = se(e, {
    ...ue,
    secretKind: "metadata-lookup-key",
    family: "profile_key",
    objectId: e.ownerId,
    objectVersion: 1
  }), st = await g(
    t,
    ke.bytes(),
    He
  ), Er = await C(
    st,
    w(32, 151),
    ke,
    w(24, 173)
  ), Re = await Oe(w(32, 57)), Pe = se(e, {
    ...ue,
    secretKind: "sharing-private-key",
    family: "sharing_private_key",
    objectId: e.ownerId,
    objectVersion: 1,
    publicKeyB64u: Re.publicKeyB64u
  }), pt = await g(
    t,
    Pe.bytes(),
    He
  ), yt = y(Re.privateKeyB64u, 32), mr = await C(
    pt,
    yt,
    Pe,
    w(24, 197)
  ), lt = jt(e, {
    ...ue,
    family: "content_item",
    objectId: f,
    objectVersion: 4,
    recipientId: z.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: O.publicKeyB64u
  }), Ir = await je(
    R,
    O.publicKeyB64u,
    lt,
    w(32, 93)
  ), Kr = {
    opaqueCredentialB64u: p(o.bytes()),
    passwordRootB64u: p(i.bytes()),
    objectKeyB64u: p(P.bytes()),
    wordRootB64u: p(v.bytes()),
    recoveryProofKeyB64u: p(Rt(e).bytes()),
    recoveryProofB64u: p(Qe(e, G).bytes()),
    contactTransferB64u: p(E.bytes()),
    contactRecipientKeyB64u: p(X.bytes()),
    inheritanceRecipientKeyB64u: p(_e.bytes()),
    inheritanceGrantB64u: p(B.bytes()),
    inheritanceManifestKeyB64u: p(Pt(e).bytes()),
    inheritanceManifestB64u: p(
      ze(e, ve).bytes()
    ),
    migrationMetadataKeyB64u: p(ke.bytes()),
    migrationSharingPrivateKeyB64u: p(Pe.bytes()),
    migrationRecipientGrantB64u: p(lt.bytes())
  };
  return r.dispose(), m.secret.dispose(), s.fill(0), $.fill(0), b.fill(0), J.fill(0), Z.fill(0), de.fill(0), hr.dispose(), ot.fill(0), at.fill(0), st.fill(0), pt.fill(0), yt.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: be,
    account: e,
    inputs: {
      rootB64u: p(t),
      opaqueExportKeyB64u: p(n),
      recoveryEntropyB64u: p(q),
      transferSecretB64u: p(I),
      transferPayloadB64u: p(x),
      objectOekB64u: p(R),
      helperRootB64u: p(V),
      recipientPrivateKeyB64u: h.privateKeyB64u,
      recipientPublicKeyB64u: h.publicKeyB64u,
      inheritanceRecipientRootB64u: p(Ke),
      inheritanceRecipientPrivateKeyB64u: O.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: O.publicKeyB64u
    },
    contexts: Kr,
    opaque: {
      identifiers: Ze(o),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: p(
        await g(n, i.bytes(), Te)
      ),
      envelope: l
    },
    objectKey: {
      objectId: f,
      wrappingKeyB64u: p(
        await g(t, P.bytes(), De)
      ),
      envelope: ie
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: le,
      wrappingKeyB64u: p(
        await g(q, v.bytes(), Ue)
      ),
      envelope: F
    },
    recoveryProof: { challenge: G, publicKeyB64u: c, proof: Ie },
    contactTransfer: { code: m.code, envelope: W },
    contactRecipientKey: {
      helperAccount: M,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: e.ownerId,
      helperId: M.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: h.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: fr,
      envelope: ur
    },
    inheritanceRecipientKey: {
      recipientAccount: z,
      ownerId: e.ownerId,
      recipientId: z.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: O.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: wr,
      grant: gr
    },
    inheritanceManifestProof: {
      challenge: ve,
      publicKeyB64u: ct.publicKeyB64u,
      proof: ct.proof
    },
    migration: {
      catalogue: Q,
      binding: ue,
      metadataLookupKeyEnvelope: Er,
      sharingHierarchy: {
        publicKeyB64u: Re.publicKeyB64u,
        privateKeyEnvelope: mr
      },
      recipientGrant: {
        recipientId: z.ownerId,
        recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
        recipientPublicKeyB64u: O.publicKeyB64u,
        objectId: f,
        objectVersion: 4,
        sealed: Ir
      }
    },
    inheritanceGrant: { context: B.kind, sealed: br },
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
  Le as ACCOUNT_MIGRATION_PURPOSE,
  ne as AccountRootHandle,
  sr as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  qe as MAX_PROTOCOL_PLAINTEXT_BYTES,
  be as OPAQUE_CANDIDATE_PROFILE,
  We as OPAQUE_CANDIDATE_PROFILE_ID,
  Nr as OpaqueExportKeyHandle,
  Gr as OpaqueLoginHandle,
  Fr as OpaqueRegistrationHandle,
  Tt as PROTOCOL_ENVELOPE_ALGORITHM,
  Ar as ProtocolContext,
  ar as RECOVERY_PROOF_ALGORITHM,
  kr as RECOVERY_PROTOCOL_VERSION,
  ye as RecipientPrivateKeyHandle,
  et as SEALED_GRANT_ALGORITHM,
  At as TransferSecretHandle,
  Wr as createAccountRoot,
  zn as createContactPacket,
  Cr as createContactRecipientKeyContext,
  Ur as createContactRootContext,
  Hr as createContactTransferContext,
  jn as createInheritanceGrant,
  qr as createInheritanceGrantContext,
  ze as createInheritanceManifestContext,
  Pt as createInheritanceManifestKeyContext,
  yn as createInheritanceManifestProof,
  Tr as createInheritanceRecipientKeyContext,
  jt as createMigrationRecipientGrantContext,
  se as createMigrationSecretContext,
  It as createObjectKeyContext,
  Sr as createOpaqueCredentialContext,
  zr as createPasswordEnvelope,
  Mr as createPasswordRootContext,
  Vn as createRecoveryKit,
  sn as createRecoveryProof,
  Qe as createRecoveryProofContext,
  Rt as createRecoveryProofKeyContext,
  $n as createTransferCode,
  Dr as createWordRootContext,
  Sn as deriveLegacyMigrationKey,
  cn as deriveRecoveryProofPublicKey,
  Gt as digestMigrationCatalogue,
  Rn as digestProtocolEnvelope,
  Gn as encryptContactTransfer,
  Bn as generateRecipientKeypair,
  Xn as generateRecoveryV2CandidateVectors,
  Ct as importOpaqueExportKey,
  On as importRecipientPrivateKey,
  Vr as migrationSecretKind,
  Lr as migrationSecretPublicKey,
  Ze as opaqueProtocolIdentifiers,
  Qn as openContactContribution,
  Jn as openContactPacket,
  Un as openContactRecipientPrivateKeyEnvelope,
  Wn as openContactTransfer,
  Nt as openContextBoundGrant,
  An as openInheritanceGrant,
  qn as openInheritanceRecipientPrivateKeyEnvelope,
  Cn as openMigratedAccountRootEnvelope,
  Mn as openMigratedSharingPrivateKeyEnvelope,
  xn as openObjectKeyEnvelope,
  Qr as openPasswordEnvelope,
  H as openProtocolEnvelope,
  Ln as openRecoveryKit,
  Fn as parseTransferCode,
  Pn as rewrapAccountRoot,
  Tn as rotateAccountKeyHierarchy,
  tt as sealContextBoundGrant,
  A as sealProtocolEnvelope,
  kn as startOpaqueLogin,
  vn as startOpaqueRegistration,
  Yn as verifyInheritanceManifestProof,
  Nn as verifyRecoveryProof,
  Dn as wrapContactRecipientPrivateKey,
  Hn as wrapInheritanceRecipientPrivateKey,
  Jr as wrapObjectKey
};
//# sourceMappingURL=index.js.map
