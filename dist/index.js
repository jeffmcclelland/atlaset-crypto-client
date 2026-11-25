import { base64urlnopad as Ve, base32crockford as Ue } from "@scure/base";
import * as J from "@serenity-kit/opaque";
import s from "libsodium-wrappers-sumo";
import { d as se, e as Me } from "./dataEncryption-9noXaor7.js";
import { entropyToMnemonic as ze, validateMnemonic as xr, mnemonicToEntropy as _r } from "@scure/bip39";
import { wordlist as ye } from "@scure/bip39/wordlists/english.js";
const Rr = 2, Qe = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", ke = Object.freeze({
  id: Qe,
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
}), qe = "atlaset/password-root-wrap/v2", Le = "atlaset/object-key-wrap/v2", mt = "atlaset/contact-recipient-key-wrap/v2", It = "atlaset/inheritance-recipient-key-wrap/v2", Fe = "atlaset/word-root-wrap/v2", jr = "atlaset/recovery-proof/v2", Br = "atlaset/inheritance-manifest-proof/v2", Ne = "atlaset/migration-secret-wrap/v1", Kt = "atlaset/server-root-wrap/v1", vt = "atlaset/contact-transfer/v1", Pr = new TextEncoder(), Sr = new TextDecoder("utf-8", { fatal: !0 });
function X(t) {
  return Pr.encode(t);
}
function kt(t) {
  return Sr.decode(t);
}
function y(t) {
  return Ve.encode(t);
}
function d(t, e) {
  if (typeof t != "string" || t.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = Ve.decode(t);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (Ve.encode(r) !== t)
    throw new Error("Invalid canonical base64url data");
  if (e !== void 0 && r.length !== e)
    throw new Error(`Expected ${e} decoded bytes`);
  return r;
}
function Z(t, e) {
  let r = t.length ^ e.length;
  const i = Math.max(t.length, e.length);
  for (let n = 0; n < i; n += 1)
    r |= (t[n] ?? 0) ^ (e[n] ?? 0);
  return r === 0;
}
function me(t) {
  return new Uint8Array(t);
}
function A(t, e, r) {
  if (!(t instanceof Uint8Array) || t.length !== e)
    throw new Error(`${r} must be ${e} bytes`);
}
function m(t, e, r) {
  const i = Object.keys(t).sort(), n = [...e].sort();
  if (i.length !== n.length || i.some((a, p) => a !== n[p]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function xe(t) {
  return X(JSON.stringify(t));
}
function we(t) {
  return Uint8Array.from(t).buffer;
}
async function z(t) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", we(t)));
}
async function x(t, e, r) {
  const i = await z(e), n = await crypto.subtle.importKey(
    "raw",
    we(t),
    "HKDF",
    !1,
    ["deriveBits"]
  ), a = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: we(i),
      info: we(X(r))
    },
    n,
    256
  );
  return new Uint8Array(a);
}
const Or = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Ar = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, xt = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Mr {
  kind;
  #e;
  constructor(e, r, i) {
    if (e !== xt)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = me(i), Object.freeze(this);
  }
  bytes() {
    return me(this.#e);
  }
  equals(e) {
    return Z(this.#e, e.#e);
  }
}
function O(t, e, r) {
  return _t(e), new Mr(
    xt,
    t,
    xe([
      "atlaset",
      Rr,
      e.deploymentId,
      t,
      e.ownerId,
      e.rootEpoch,
      ...r
    ])
  );
}
function E(t, e) {
  if (typeof t != "string" || !Or.test(t))
    throw new Error(`${e} must be a canonical lowercase UUID`);
}
function I(t, e) {
  if (!Number.isSafeInteger(t) || t < 0)
    throw new Error(`${e} must be a safe non-negative integer`);
}
function de(t, e) {
  try {
    d(t, 32);
  } catch {
    throw new Error(`${e} must be a canonical 32-byte base64url digest`);
  }
}
function _t(t) {
  if (typeof t.deploymentId != "string" || !Ar.test(t.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  E(t.ownerId, "ownerId"), I(t.rootEpoch, "rootEpoch");
}
function Dr(t, e) {
  return I(e, "credentialGeneration"), O("opaque-credential", t, [
    Qe,
    e
  ]);
}
function Cr(t, e) {
  return I(e, "credentialGeneration"), O("password-root", t, [
    Qe,
    e
  ]);
}
function Je(t, e) {
  return E(e, "objectId"), O("object-key", t, [e]);
}
const Rt = /* @__PURE__ */ new WeakMap();
function Hr(t, e) {
  if (E(e.relationshipId, "relationshipId"), E(e.ownerId, "ownerId"), E(e.helperId, "helperId"), E(e.helperKeyId, "helperKeyId"), d(e.helperPublicKeyB64u, 32), I(e.relationshipEpoch, "relationshipEpoch"), t.ownerId !== e.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = O("contact-recipient-key", t, [
    e.ownerId,
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.helperPublicKeyB64u,
    e.relationshipEpoch,
    "recovery"
  ]);
  return Rt.set(r, e.helperPublicKeyB64u), r;
}
function jt(t) {
  const e = Rt.get(t);
  if (!e)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return e;
}
const Bt = /* @__PURE__ */ new WeakMap();
function Tr(t, e) {
  if (E(e.ownerId, "ownerId"), E(e.recipientId, "recipientId"), E(e.relationshipId, "relationshipId"), E(e.recipientKeyId, "recipientKeyId"), d(e.recipientPublicKeyB64u, 32), I(e.relationshipEpoch, "relationshipEpoch"), e.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (t.ownerId !== e.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = O("inheritance-recipient-key", t, [
    e.ownerId,
    e.recipientId,
    e.relationshipId,
    e.recipientKeyId,
    e.recipientPublicKeyB64u,
    e.relationshipEpoch,
    e.purpose
  ]);
  return Bt.set(r, e.recipientPublicKeyB64u), r;
}
function Pt(t) {
  const e = Bt.get(t);
  if (!e)
    throw new Error("Inheritance recipient-key context must come from its fixed-schema builder");
  return e;
}
function Vr(t, e) {
  return I(e, "kitEpoch"), O("word-root", t, [e]);
}
function St(t) {
  return O("recovery-proof-key", t, []);
}
function Ot(t) {
  return O("inheritance-manifest-key", t, ["inheritance"]);
}
function Xe(t, e) {
  if (de(e.manifestDigestB64u, "manifestDigestB64u"), E(e.objectId, "objectId"), I(e.objectVersion, "objectVersion"), E(e.recipientId, "recipientId"), E(e.recipientKeyId, "recipientKeyId"), d(e.recipientPublicKeyB64u, 32), E(e.relationshipId, "relationshipId"), I(e.relationshipEpoch, "relationshipEpoch"), I(e.scopeEpoch, "scopeEpoch"), I(e.grantEpoch, "grantEpoch"), e.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return O("inheritance-manifest", t, [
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
function Ze(t, e) {
  if (E(e.operationId, "operationId"), d(e.nonceB64u, 32), I(e.expiresAt, "expiresAt"), I(e.expectedSecurityEpoch, "expectedSecurityEpoch"), I(e.expectedRelationshipEpoch, "expectedRelationshipEpoch"), I(e.newCredentialGeneration, "newCredentialGeneration"), de(e.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), de(e.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(e.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return de(e.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), O("recovery-proof", t, [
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
function Ur(t, e) {
  return E(e.relationshipId, "relationshipId"), E(e.helperId, "helperId"), E(e.helperKeyId, "helperKeyId"), I(e.relationshipEpoch, "relationshipEpoch"), O("contact-root", t, [
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.relationshipEpoch
  ]);
}
function qr(t, e) {
  return Ur(t, e), E(e.requestId, "requestId"), I(e.requestEpoch, "requestEpoch"), de(e.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), I(e.expiresAt, "expiresAt"), O("contact-transfer", t, [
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
function Lr(t, e) {
  return E(e.recipientId, "recipientId"), E(e.recipientKeyId, "recipientKeyId"), E(e.objectId, "objectId"), I(e.objectVersion, "objectVersion"), I(e.scopeEpoch, "scopeEpoch"), I(e.grantEpoch, "grantEpoch"), O("inheritance-grant", t, [
    e.recipientId,
    e.recipientKeyId,
    e.objectId,
    e.objectVersion,
    e.scopeEpoch,
    e.grantEpoch
  ]);
}
function At(t, e) {
  if (E(e.operationId, "operationId"), I(e.sourceRootEpoch, "sourceRootEpoch"), I(e.targetRootEpoch, "targetRootEpoch"), e.targetRootEpoch <= e.sourceRootEpoch || t.rootEpoch !== e.targetRootEpoch)
    throw new Error("Migration target root epoch must advance and match the account context");
  if (!/^[0-9a-f]{64}$/.test(e.manifestDigestHex))
    throw new Error("manifestDigestHex must be a lowercase SHA-256 digest");
  if (e.purpose !== "retained-account-hierarchy-rotation")
    throw new Error("Migration purpose is unsupported");
}
const Mt = /* @__PURE__ */ new WeakMap(), Dt = /* @__PURE__ */ new WeakMap();
function ie(t, e) {
  if (At(t, e), !/^[a-z][a-z0-9_]{0,63}$/.test(e.family)) throw new Error("Migration family is invalid");
  if (typeof e.objectId != "string" || e.objectId.length < 1 || e.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  I(e.objectVersion, "objectVersion"), e.secretKind === "sharing-private-key" && d(e.publicKeyB64u, 32);
  const r = O("migration-secret", t, [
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
  return Mt.set(r, e.secretKind), e.secretKind === "sharing-private-key" && Dt.set(r, e.publicKeyB64u), r;
}
function Fr(t) {
  const e = Mt.get(t);
  if (!e) throw new Error("Migration secret context must come from its fixed-schema builder");
  return e;
}
function Nr(t) {
  const e = Dt.get(t);
  if (!e) throw new Error("Migration sharing-key context has no pinned public key");
  return e;
}
function et(t, e) {
  if (At(t, e), !/^[a-z][a-z0-9_]{0,63}$/.test(e.family)) throw new Error("Migration family is invalid");
  if (typeof e.objectId != "string" || e.objectId.length < 1 || e.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  return I(e.objectVersion, "objectVersion"), E(e.recipientId, "recipientId"), E(e.recipientKeyId, "recipientKeyId"), d(e.recipientPublicKeyB64u, 32), O("migration-recipient-grant", t, [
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
const le = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class _e {
  #e;
  constructor(e, r, i) {
    A(e, r, i), this.#e = me(e);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [le](e) {
    if (!this.#e)
      throw new Error(`${e} has been disposed`);
    return me(this.#e);
  }
}
class pe extends _e {
  constructor(e) {
    super(e, 32, "Account root");
  }
}
class $r extends _e {
  constructor(e) {
    super(e, 64, "OPAQUE export key");
  }
}
class Ct extends _e {
  constructor(e) {
    super(e, 16, "Transfer secret");
  }
}
class ue extends _e {
  constructor(e) {
    super(e, 32, "Recipient private key");
  }
}
function F(t) {
  return t[le]("Account root");
}
function Yr(t) {
  return t[le]("OPAQUE export key");
}
function Gr(t) {
  return t[le]("Transfer secret");
}
function tt(t) {
  return t[le]("Recipient private key");
}
const wt = 1024;
function Ht(t) {
  if (typeof t != "string" || X(t).length === 0)
    throw new Error("Password must not be empty");
  if (X(t).length > wt)
    throw new Error(`Password must not exceed ${wt} UTF-8 bytes`);
}
function rt(t) {
  if (t.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function W(t, e, r) {
  try {
    d(t, e);
  } catch {
    throw new Error(`${r} is not a canonical ${e}-byte OPAQUE message`);
  }
}
function Tt(t, e) {
  if (W(t, 32, "OPAQUE server static public key"), e !== void 0) {
    const r = d(t, 32), i = d(e, 32);
    if (!Z(r, i))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function it(t) {
  rt(t);
  const e = y(t.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", e]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", e])
  };
}
function Vt(t) {
  return new $r(
    d(t, ke.exportKey.bytes)
  );
}
class Wr {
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
    W(e, 64, "OPAQUE registration response"), await J.ready;
    try {
      const a = J.client.finishRegistration({
        password: i,
        clientRegistrationState: n,
        registrationResponse: e,
        identifiers: it(this.#r),
        keyStretching: ke.keyStretching
      });
      return W(a.registrationRecord, 192, "OPAQUE registration record"), Tt(a.serverStaticPublicKey, r), {
        registrationRecord: a.registrationRecord,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: Vt(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Bi(t, e) {
  Ht(t), rt(e), await J.ready;
  const r = J.client.startRegistration({ password: t });
  return W(r.registrationRequest, 32, "OPAQUE registration request"), W(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new Wr(t, r.clientRegistrationState, e)
  };
}
class zr {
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
    W(e, 320, "OPAQUE login response"), await J.ready;
    try {
      const a = J.client.finishLogin({
        password: i,
        clientLoginState: n,
        loginResponse: e,
        identifiers: it(this.#r),
        keyStretching: ke.keyStretching
      });
      if (!a)
        throw new Error("OPAQUE authentication failed");
      return W(a.finishLoginRequest, 64, "OPAQUE login finalization"), Tt(a.serverStaticPublicKey, r), {
        finishLoginRequest: a.finishLoginRequest,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: Vt(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Pi(t, e) {
  Ht(t), rt(e), await J.ready;
  const r = J.client.startLogin({ password: t });
  return W(r.startLoginRequest, 96, "OPAQUE login request"), W(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new zr(t, r.clientLoginState, e)
  };
}
const Ut = "xchacha20poly1305-ietf", $e = 1048576;
function qt(t, e) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protocol envelope must be an object");
  if (m(
    t,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), t.v !== 2 || t.alg !== Ut)
    throw new Error("Unsupported protocol envelope profile");
  const r = d(
    t.nonce_b64u,
    e.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), i = d(t.ciphertext_b64u);
  if (i.length < e.crypto_aead_xchacha20poly1305_ietf_ABYTES || i.length > $e + e.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: i };
}
async function L(t, e, r) {
  await s.ready;
  const i = s.randombytes_buf(s.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return G(t, e, r, i);
}
async function G(t, e, r, i) {
  await s.ready;
  const n = s;
  if (A(t, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), A(i, n.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(e instanceof Uint8Array) || e.length > $e)
    throw new Error(`Protocol plaintext must not exceed ${$e} bytes`);
  const a = n.crypto_aead_xchacha20poly1305_ietf_encrypt(
    e,
    r.bytes(),
    null,
    i,
    t
  );
  return {
    v: 2,
    alg: Ut,
    nonce_b64u: y(i),
    ciphertext_b64u: y(a)
  };
}
async function N(t, e, r) {
  await s.ready;
  const i = s;
  A(t, i.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: n, ciphertext: a } = qt(e, i);
  try {
    return i.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      a,
      r.bytes(),
      n,
      t
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function Si(t) {
  await s.ready, qt(t, s);
  const e = JSON.stringify({
    v: t.v,
    alg: t.alg,
    nonce_b64u: t.nonce_b64u,
    ciphertext_b64u: t.ciphertext_b64u
  });
  return y(await z(X(e)));
}
function Lt(t) {
  if (t.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function Ft(t, e) {
  const r = Yr(t);
  try {
    return await x(r, e.bytes(), qe);
  } finally {
    r.fill(0);
  }
}
async function Qr() {
  return await s.ready, new pe(s.randombytes_buf(32));
}
function bt(t) {
  return new pe(t);
}
async function Jr(t, e, r) {
  Lt(r);
  const i = await Ft(e, r), n = F(t);
  try {
    return await L(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function Xr(t, e, r) {
  Lt(r);
  const i = await Ft(e, r);
  let n;
  try {
    return n = await N(i, t, r), new pe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Oi(t, e, r, i, n) {
  const a = await Xr(t, e, r);
  try {
    return await Jr(a, i, n);
  } finally {
    a.dispose();
  }
}
function Nt(t) {
  if (t.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function $t(t, e) {
  const r = F(t);
  try {
    return await x(r, e.bytes(), Le);
  } finally {
    r.fill(0);
  }
}
async function Zr(t, e, r) {
  Nt(r), A(e, 32, "Object encryption key");
  const i = await $t(t, r);
  try {
    return await L(i, e, r);
  } finally {
    i.fill(0);
  }
}
async function ei(t, e, r) {
  Nt(r);
  const i = await $t(t, r);
  let n;
  try {
    return n = await N(i, e, r), A(n, 32, "Object encryption key"), n;
  } catch (a) {
    throw n?.fill(0), a;
  } finally {
    i.fill(0);
  }
}
const Re = "x25519-xsalsa20poly1305-sealedbox", Ye = 65536;
async function Ai() {
  await s.ready;
  const t = s.crypto_box_keypair(), e = {
    publicKeyB64u: y(t.publicKey),
    privateKey: new ue(t.privateKey)
  };
  return t.privateKey.fill(0), e;
}
function Mi(t) {
  return new ue(d(t, 32));
}
async function De(t) {
  await s.ready, A(t, s.crypto_box_SEEDBYTES, "Recipient key seed");
  const e = s.crypto_box_seed_keypair(t), r = {
    publicKeyB64u: y(e.publicKey),
    privateKeyB64u: y(e.privateKey)
  };
  return e.privateKey.fill(0), r;
}
function Yt(t, e) {
  if (!(e instanceof Uint8Array) || e.length > Ye)
    throw new Error(`Sealed grant payload must not exceed ${Ye} bytes`);
  return xe([
    "atlaset",
    2,
    "sealed-grant",
    y(t.bytes()),
    y(e)
  ]);
}
function ti(t, e) {
  let r;
  try {
    r = JSON.parse(kt(e));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const i = d(r[3]);
  if (!Z(i, t.bytes()))
    throw new Error("Sealed grant context does not match");
  const n = d(r[4]);
  if (n.length > Ye)
    throw new Error("Sealed grant payload is too large");
  return n;
}
async function nt(t, e, r) {
  await s.ready;
  const i = d(e, s.crypto_box_PUBLICKEYBYTES), n = s.crypto_box_seal(Yt(r, t), i);
  return { v: 2, alg: Re, ciphertext_b64u: y(n) };
}
async function Ce(t, e, r, i) {
  await s.ready;
  const n = s;
  A(i, n.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const a = d(
    e,
    n.crypto_box_PUBLICKEYBYTES
  ), p = n.crypto_box_seed_keypair(i), l = new Uint8Array(p.publicKey.length + a.length);
  l.set(p.publicKey), l.set(a, p.publicKey.length);
  const b = n.crypto_generichash(n.crypto_box_NONCEBYTES, l), j = n.crypto_box_easy(
    Yt(r, t),
    b,
    a,
    p.privateKey
  ), P = new Uint8Array(p.publicKey.length + j.length);
  return P.set(p.publicKey), P.set(j, p.publicKey.length), p.privateKey.fill(0), b.fill(0), l.fill(0), { v: 2, alg: Re, ciphertext_b64u: y(P) };
}
async function Gt(t, e, r, i) {
  if (await s.ready, !t || typeof t != "object" || Array.isArray(t))
    throw new Error("Sealed grant must be an object");
  if (m(
    t,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), t.v !== 2 || t.alg !== Re)
    throw new Error("Unsupported sealed grant profile");
  const n = d(e, s.crypto_box_PUBLICKEYBYTES), a = tt(r), p = d(t.ciphertext_b64u);
  try {
    const l = s.crypto_box_seal_open(p, n, a);
    if (!l)
      throw new Error("Sealed grant authentication failed");
    return ti(i, l);
  } catch (l) {
    throw l instanceof Error && l.message.includes("context") ? l : new Error("Sealed grant authentication failed");
  } finally {
    a.fill(0);
  }
}
async function Di(t, e, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return A(t, 32, "Object encryption key"), nt(t, e, r);
}
async function Ci(t, e, r, i) {
  if (i.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const n = await Gt(
    t,
    e,
    r,
    i
  );
  return A(n, 32, "Object encryption key"), n;
}
const Wt = "atlaset-account-migration-catalogue-v1", Ge = "retained-account-hierarchy-rotation", Ie = /^[a-z][a-z0-9_]{0,63}$/, We = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/, ge = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Ke = /^[0-9a-f]{64}$/, D = "", ri = 48;
class zt {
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
function Qt(t) {
  return Array.from(t, (e) => e.toString(16).padStart(2, "0")).join("");
}
function S(t) {
  return `${t.family}${D}${t.objectId}${D}${t.objectVersion}`;
}
function ce(t, e, r = 0) {
  if (!Number.isSafeInteger(t) || t < r) throw new Error(`${e} is invalid`);
}
function M(t, e) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error(`${e} must be an object`);
}
function be(t, e) {
  if (M(t, e), m(t, ["algorithm", "ciphertext", "nonce"], e), t.algorithm !== "xsalsa20-poly1305" || typeof t.ciphertext != "string" || typeof t.nonce != "string")
    throw new Error(`${e} is unsupported or malformed`);
}
function ii(t) {
  switch (M(t, "Migration adapter"), t.kind) {
    case "legacy-object":
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      m(t, ["kind"], "Migration adapter");
      return;
    case "legacy-attachment":
      m(t, ["kind", "parentFamily", "parentObjectId", "parentObjectVersion"], "Migration adapter");
      return;
    case "key-reference":
      m(t, ["kind", "targetFamily", "targetObjectId", "targetObjectVersion"], "Migration adapter");
      return;
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      m(t, ["kind", "groupId"], "Migration adapter");
      return;
    case "recipient-grant":
      m(t, [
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
function ni(t) {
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
function oi(t) {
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
      ni(e.adapter)
    ])
  ];
}
async function Jt(t) {
  return Qt(await z(xe(oi(t))));
}
function ai(t) {
  if (M(t, "Migration catalogue entry"), m(t, [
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
  ], "Migration catalogue entry"), !Ie.test(t.family)) throw new Error("Migration entry family is invalid");
  if (typeof t.objectId != "string" || !We.test(t.objectId))
    throw new Error("Migration entry objectId is invalid");
  if (ce(t.objectVersion, "Migration entry objectVersion", 1), !["rotate", "recreate", "retire", "preserve"].includes(t.disposition))
    throw new Error("Migration entry disposition is unsupported");
  if (!Ke.test(t.sourceDigestHex)) throw new Error("Migration source digest is invalid");
  if (ce(t.sourceBytes, "Migration sourceBytes"), typeof t.requiresKey != "boolean" || typeof t.keyPresent != "boolean" || typeof t.isBlob != "boolean")
    throw new Error("Migration entry flags are invalid");
  if (t.blockerCode !== null || t.requiresKey && !t.keyPresent)
    throw new Error("Migration catalogue contains a blocked or missing-key entry");
  const e = t.adapter;
  if (ii(e), e.kind === "legacy-object" && (t.disposition !== "rotate" || !t.requiresKey || t.isBlob))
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
async function ot(t) {
  if (M(t, "Account migration catalogue"), m(t, [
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
  ], "Account migration catalogue"), !t || t.schema !== Wt)
    throw new Error("Unsupported account migration catalogue");
  if (_t({
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }), !ge.test(t.operationId))
    throw new Error("Migration operationId is invalid");
  if (ce(t.sourceRootEpoch, "sourceRootEpoch"), ce(t.targetRootEpoch, "targetRootEpoch", 1), t.targetRootEpoch <= t.sourceRootEpoch) throw new Error("Migration target epoch must advance");
  if (t.purpose !== Ge) throw new Error("Migration purpose is unsupported");
  if (!Ke.test(t.sourceManifestDigestHex))
    throw new Error("Migration source manifest digest is invalid");
  if (!Array.isArray(t.entries) || t.entries.length < 1 || t.entries.length > 1e5)
    throw new Error("Migration catalogue size is invalid");
  let e = "";
  const r = /* @__PURE__ */ new Set();
  for (const a of t.entries) {
    ai(a);
    const p = S(a);
    if (r.has(p)) throw new Error("Migration catalogue contains a duplicate entry");
    if (e && p <= e) throw new Error("Migration catalogue is not canonically ordered");
    r.add(p), e = p;
  }
  if (!Ke.test(t.digestHex) || await Jt(t) !== t.digestHex)
    throw new Error("Migration catalogue digest does not match");
  for (const a of t.entries) {
    const p = a.adapter;
    if ("targetFamily" in p) {
      if (!Ie.test(p.targetFamily) || !We.test(p.targetObjectId))
        throw new Error("Migration adapter target is invalid");
      ce(p.targetObjectVersion, "Migration adapter targetObjectVersion", 1);
    }
    if (p.kind === "legacy-attachment") {
      if (!Ie.test(p.parentFamily) || !We.test(p.parentObjectId))
        throw new Error("Migration attachment parent is invalid");
      ce(p.parentObjectVersion, "Migration attachment parentObjectVersion", 1);
    }
    if ((p.kind === "recreate-sharing-public" || p.kind === "rotate-sharing-private") && !ge.test(p.groupId))
      throw new Error("Migration sharing groupId is invalid");
    if (p.kind === "recipient-grant") {
      if (!ge.test(p.recipientId) || !ge.test(p.recipientKeyId))
        throw new Error("Migration recipient grant identity is invalid");
      d(p.recipientPublicKeyB64u, 32);
    }
    if ("targetFamily" in p) {
      const l = `${p.targetFamily}${D}${p.targetObjectId}${D}${p.targetObjectVersion}`;
      if (!r.has(l)) throw new Error("Migration adapter references an absent object");
    }
    if (p.kind === "legacy-attachment") {
      const l = `${p.parentFamily}${D}${p.parentObjectId}${D}${p.parentObjectVersion}`;
      if (!r.has(l)) throw new Error("Migration attachment references an absent parent");
    }
  }
  const i = t.entries.flatMap((a) => a.adapter.kind === "recreate-sharing-public" ? [{ entry: a, groupId: a.adapter.groupId }] : []), n = t.entries.flatMap((a) => a.adapter.kind === "rotate-sharing-private" ? [{ entry: a, groupId: a.adapter.groupId }] : []);
  if (i.length !== n.length || i.some((a) => !n.some((p) => p.groupId === a.groupId)))
    throw new Error("Migration sharing hierarchy is incomplete");
  if (i.length > 1) throw new Error("Multiple migration sharing hierarchies are unsupported");
}
async function Hi(t, e) {
  if (await s.ready, typeof t != "string" || t.length < 1) throw new Error("Migration password is required");
  if (!(e instanceof Uint8Array) || e.length !== s.crypto_pwhash_SALTBYTES)
    throw new Error(`Migration salt must be ${s.crypto_pwhash_SALTBYTES} bytes`);
  const r = s.from_string(t), i = s.crypto_pwhash(
    32,
    r,
    e,
    s.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    s.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    s.crypto_pwhash_ALG_DEFAULT
  );
  try {
    return new zt(i);
  } finally {
    i.fill(0), r.fill(0);
  }
}
function Xt(t) {
  if (!(t instanceof zt)) throw new Error("Legacy migration key is not package-owned");
  return t.copy();
}
async function He(t, e) {
  await s.ready;
  let r;
  try {
    r = s.from_base64(e);
  } catch {
    throw new Error("Legacy envelope is invalid");
  }
  if (r.length <= s.crypto_secretbox_NONCEBYTES + s.crypto_secretbox_MACBYTES)
    throw new Error("Legacy envelope is invalid");
  const i = r.slice(0, s.crypto_secretbox_NONCEBYTES), n = r.slice(s.crypto_secretbox_NONCEBYTES), a = s.crypto_secretbox_open_easy(n, i, t);
  if (!a) throw new Error("Legacy envelope authentication failed");
  return a;
}
function at(t) {
  return {
    operationId: t.operationId,
    sourceRootEpoch: t.sourceRootEpoch,
    targetRootEpoch: t.targetRootEpoch,
    manifestDigestHex: t.digestHex,
    purpose: t.purpose
  };
}
async function ve(t, e) {
  const r = F(t);
  try {
    return await x(r, e.bytes(), Ne);
  } finally {
    r.fill(0);
  }
}
async function ci(t, e, r) {
  if (r.kind !== "migration-secret") throw new Error("Migration secret context is required");
  if (Fr(r) !== "sharing-private-key")
    throw new Error("Migration sharing-private-key context is required");
  const i = await ve(t, r);
  let n;
  try {
    n = await N(i, e, r);
    const a = s.crypto_scalarmult_base(n), p = d(Nr(r), 32);
    try {
      if (!Z(a, p))
        throw new Error("Migrated sharing private key does not match its pinned public key");
    } finally {
      a.fill(0), p.fill(0);
    }
    return new ue(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function Zt(t) {
  const e = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  };
  return ie(e, {
    ...at(t),
    secretKind: "target-root",
    family: "account_root",
    objectId: t.ownerId,
    objectVersion: t.targetRootEpoch
  });
}
async function si(t, e, r) {
  await ot(r);
  const i = Xt(t);
  let n;
  try {
    return n = await N(i, e, Zt(r)), new pe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function q(t) {
  return Qt(await z(xe(t)));
}
function Te(t, e) {
  if (M(t, e), m(t, ["v", "algorithm", "slot", "envelope"], e), t.v !== 1 || t.algorithm !== "xsalsa20-poly1305" || typeof t.slot != "string" || !Ie.test(t.slot))
    throw new Error(`${e} is unsupported or malformed`);
  be(t.envelope, `${e} envelope`);
}
function Et(t, e, r) {
  const i = S(e);
  if (t && i <= t) throw new Error(`${r} is duplicated or not canonically ordered`);
  return i;
}
async function Ti(t, e, r) {
  if (await s.ready, await ot(e), M(r, "Staged account hierarchy"), m(r, [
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
  ], "Staged account hierarchy"), r.v !== 1 || r.sourceManifestDigestHex !== e.sourceManifestDigestHex || r.catalogueDigestHex !== e.digestHex || !Ke.test(r.stagingDigestHex) || !Array.isArray(r.stagedObjects) || !Array.isArray(r.stagedAttachments) || !Array.isArray(r.recipientGrants))
    throw new Error("Staged account hierarchy does not match its catalogue");
  const i = e.entries.filter((f) => f.adapter.kind === "legacy-object"), n = e.entries.filter((f) => f.adapter.kind === "legacy-attachment"), a = e.entries.filter((f) => f.adapter.kind === "recipient-grant"), p = e.entries.filter((f) => f.adapter.kind === "legacy-metadata-key"), l = e.entries.filter((f) => f.adapter.kind === "recreate-sharing-public"), b = e.entries.filter((f) => f.adapter.kind === "rotate-sharing-private");
  if (r.stagedObjects.length !== i.length || r.stagedAttachments.length !== n.length || r.recipientGrants.length !== a.length || r.metadataLookupKeyEnvelope !== null != (p.length === 1) || r.sharingHierarchy !== null != (l.length === 1))
    throw new Error("Staged account hierarchy is incomplete or contains extras");
  const j = await si(
    t,
    r.targetRootEnvelope,
    e
  ), P = {
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }, H = at(e), $ = /* @__PURE__ */ new Map();
  try {
    let f = "";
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
      f = Et(f, o, "Staged migration objects");
      const K = i.find((h) => S(h) === S(o));
      if (!K || o.sourceDigestHex !== K.sourceDigestHex)
        throw new Error("Staged migration object does not match its catalogue");
      const g = await ei(
        j,
        o.wrappedOek,
        Je(P, o.objectId)
      );
      try {
        const h = /* @__PURE__ */ new Set();
        for (const u of o.ciphertext) {
          if (Te(u, "Staged migration ciphertext"), h.has(u.slot)) throw new Error("Staged migration ciphertext slot is duplicated");
          h.add(u.slot), await se(u.envelope, g);
        }
        const c = await q([
          1,
          e.digestHex,
          o.family,
          o.objectId,
          o.objectVersion,
          o.sourceDigestHex,
          o.wrappedOek,
          o.ciphertext.map((u) => [u.slot, u.envelope])
        ]);
        if (o.outputDigestHex !== c) throw new Error("Staged migration object digest does not match");
        $.set(S(o), new Uint8Array(g));
      } finally {
        g.fill(0);
      }
    }
    f = "";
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
      f = Et(f, o, "Staged migration attachments");
      const K = n.find((w) => S(w) === S(o));
      if (!K || K.adapter.kind !== "legacy-attachment" || o.sourceDigestHex !== K.sourceDigestHex || o.parentFamily !== K.adapter.parentFamily || o.parentObjectId !== K.adapter.parentObjectId || o.parentObjectVersion !== K.adapter.parentObjectVersion)
        throw new Error("Staged migration attachment does not match its catalogue");
      if (Te(o.encryptedFileKey, "Staged migration file-key ciphertext"), Te(o.encryptedFileData, "Staged migration file-data ciphertext"), o.encryptedFileKey.slot !== "encrypted_file_key" || o.encryptedFileData.slot !== "encrypted_file_data")
        throw new Error("Staged migration attachment slots are invalid");
      const g = `${o.parentFamily}${D}${o.parentObjectId}${D}${o.parentObjectVersion}`, h = $.get(g);
      if (!h) throw new Error("Staged migration attachment parent key is unavailable");
      const c = await se(o.encryptedFileKey.envelope, h);
      if (!c || typeof c != "object" || Array.isArray(c) || Object.keys(c).length !== 1 || !Array.isArray(c.dek) || c.dek.length !== 32 || c.dek.some((w) => !Number.isInteger(w) || w < 0 || w > 255))
        throw new Error("Staged migration attachment key payload is invalid");
      const u = Uint8Array.from(c.dek);
      try {
        await se(o.encryptedFileData.envelope, u);
      } finally {
        u.fill(0);
      }
      const _ = await q([
        1,
        e.digestHex,
        o.family,
        o.objectId,
        o.objectVersion,
        o.sourceDigestHex,
        o.parentFamily,
        o.parentObjectId,
        o.parentObjectVersion,
        o.encryptedFileKey,
        o.encryptedFileData
      ]);
      if (o.outputDigestHex !== _) throw new Error("Staged migration attachment digest does not match");
    }
    if (r.metadataLookupKeyEnvelope) {
      const o = p[0], K = ie(P, {
        ...H,
        secretKind: "metadata-lookup-key",
        family: o.family,
        objectId: o.objectId,
        objectVersion: o.objectVersion
      }), g = await ve(j, K);
      let h;
      try {
        if (h = await N(g, r.metadataLookupKeyEnvelope, K), h.length !== 32) throw new Error("Staged metadata lookup key has invalid length");
      } finally {
        g.fill(0), h?.fill(0);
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
      const K = l[0], g = b[0];
      if (o.v !== 1 || K.adapter.kind !== "recreate-sharing-public" || g.adapter.kind !== "rotate-sharing-private" || o.groupId !== K.adapter.groupId || o.groupId !== g.adapter.groupId || typeof o.publicKeyB64u != "string" || typeof o.outputDigestHex != "string")
        throw new Error("Staged sharing hierarchy does not match its catalogue");
      d(o.publicKeyB64u, 32);
      const h = await q([
        1,
        e.digestHex,
        o.groupId,
        o.publicKeyB64u,
        o.privateKeyEnvelope
      ]);
      if (o.outputDigestHex !== h) throw new Error("Staged sharing hierarchy digest does not match");
      const c = ie(P, {
        ...H,
        secretKind: "sharing-private-key",
        family: g.family,
        objectId: g.objectId,
        objectVersion: g.objectVersion,
        publicKeyB64u: o.publicKeyB64u
      });
      (await ci(
        j,
        o.privateKeyEnvelope,
        c
      )).dispose();
    }
    const B = new Set(a);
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
      if (M(o.grant, "Staged migration sealed grant"), m(o.grant, ["v", "alg", "ciphertext_b64u"], "Staged migration sealed grant"), o.grant.v !== 2 || o.grant.alg !== Re || typeof o.grant.ciphertext_b64u != "string")
        throw new Error("Staged migration sealed grant is unsupported");
      d(o.recipientPublicKeyB64u, 32);
      const K = d(o.grant.ciphertext_b64u);
      if (K.length <= ri || K.length > 65536)
        throw new Error("Staged migration sealed grant has invalid length");
      const g = [];
      for (const h of B) {
        if (h.adapter.kind !== "recipient-grant" || h.adapter.targetFamily !== o.family || h.adapter.targetObjectId !== o.objectId || h.adapter.targetObjectVersion !== o.objectVersion || h.adapter.recipientId !== o.recipientId || h.adapter.recipientKeyId !== o.recipientKeyId || h.adapter.recipientPublicKeyB64u !== o.recipientPublicKeyB64u) continue;
        const c = et(P, {
          ...H,
          family: o.family,
          objectId: o.objectId,
          objectVersion: o.objectVersion,
          recipientId: o.recipientId,
          recipientKeyId: o.recipientKeyId,
          recipientPublicKeyB64u: o.recipientPublicKeyB64u
        });
        await q([
          1,
          e.digestHex,
          h.family,
          h.objectId,
          h.sourceDigestHex,
          c.kind,
          o.grant
        ]) === o.outputDigestHex && g.push(h);
      }
      if (g.length !== 1) throw new Error("Staged migration recipient grant does not match its catalogue");
      B.delete(g[0]);
    }
    if (B.size !== 0) throw new Error("Staged migration recipient grants are incomplete");
    const T = await q([
      1,
      e.digestHex,
      r.targetRootEnvelope,
      r.stagedObjects.map((o) => o.outputDigestHex),
      r.stagedAttachments.map((o) => o.outputDigestHex),
      r.recipientGrants.map((o) => o.outputDigestHex),
      r.metadataLookupKeyEnvelope,
      r.sharingHierarchy?.outputDigestHex ?? null
    ]);
    if (T !== r.stagingDigestHex)
      throw new Error("Staged account hierarchy digest does not match");
    return {
      v: 1,
      targetRoot: j,
      sourceManifestDigestHex: r.sourceManifestDigestHex,
      catalogueDigestHex: r.catalogueDigestHex,
      stagingDigestHex: T,
      targetRootEpoch: e.targetRootEpoch,
      stagedObjectCount: r.stagedObjects.length,
      stagedAttachmentCount: r.stagedAttachments.length,
      recipientGrantCount: r.recipientGrants.length,
      metadataLookupKeyPresent: r.metadataLookupKeyEnvelope !== null,
      sharingHierarchyPresent: r.sharingHierarchy !== null
    };
  } catch (f) {
    throw j.dispose(), f;
  } finally {
    for (const f of $.values()) f.fill(0);
  }
}
function pi(t, e) {
  if (!Array.isArray(e)) throw new Error("Migration sources must be an array");
  const r = /* @__PURE__ */ new Map();
  for (const n of e) {
    M(n, "Migration source");
    const a = ["kind", "family", "objectId", "objectVersion", "sourceDigestHex"];
    if (n.kind === "legacy-object") {
      if (m(n, [...a, "encryptedOek", "payloads"], "Migration source"), typeof n.encryptedOek != "string" || !Array.isArray(n.payloads) || n.payloads.length < 1 || n.payloads.length > 256)
        throw new Error("Migration object source is malformed");
      for (const b of n.payloads)
        M(b, "Migration object payload"), m(b, ["slot", "envelope"], "Migration object payload"), be(b.envelope, "Migration object envelope");
    } else if (n.kind === "legacy-attachment")
      m(n, [...a, "encryptedFileKey", "encryptedFileData"], "Migration source"), be(n.encryptedFileKey, "Migration attachment key envelope"), be(n.encryptedFileData, "Migration attachment data envelope");
    else if (n.kind === "legacy-metadata-key") {
      if (m(n, [...a, "encryptedMetadataLookupKey"], "Migration source"), typeof n.encryptedMetadataLookupKey != "string")
        throw new Error("Migration metadata-key source is malformed");
    } else
      throw new Error("Migration source adapter is unsupported");
    const p = S(n);
    if (r.has(p)) throw new Error("Migration sources contain a duplicate entry");
    const l = t.entries.find((b) => S(b) === p);
    if (!l || l.adapter.kind !== n.kind || l.sourceDigestHex !== n.sourceDigestHex)
      throw new Error("Migration source does not match the immutable catalogue");
    r.set(p, n);
  }
  const i = t.entries.filter((n) => ["legacy-object", "legacy-attachment", "legacy-metadata-key"].includes(n.adapter.kind));
  if (r.size !== i.length || i.some((n) => !r.has(S(n))))
    throw new Error("Migration sources are incomplete or contain extras");
  return r;
}
async function Vi(t, e, r) {
  await s.ready, await ot(e);
  const i = pi(e, r), n = Xt(t), a = await Qr(), p = {
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }, l = at(e), b = /* @__PURE__ */ new Map(), j = [], P = [], H = [];
  let $ = null, f = null;
  try {
    for (const c of e.entries) {
      if (c.adapter.kind !== "legacy-object") continue;
      const u = i.get(S(c)), _ = await He(n, u.encryptedOek), w = s.randombytes_buf(32);
      try {
        if (_.length !== 32) throw new Error("Legacy object key has invalid length");
        const R = /* @__PURE__ */ new Set(), C = [];
        for (const v of u.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(v.slot) || R.has(v.slot))
            throw new Error("Migration payload slot is invalid or duplicated");
          R.add(v.slot);
          const Y = await se(v.envelope, _);
          C.push({
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: v.slot,
            envelope: await Me(Y, w)
          });
        }
        if (C.length < 1) throw new Error("Migration object has no ciphertext payload");
        const ee = await Zr(
          a,
          w,
          Je(p, c.objectId)
        ), V = await q([
          1,
          e.digestHex,
          c.family,
          c.objectId,
          c.objectVersion,
          c.sourceDigestHex,
          ee,
          C.map((v) => [v.slot, v.envelope])
        ]);
        j.push({
          v: 1,
          family: c.family,
          objectId: c.objectId,
          objectVersion: c.objectVersion,
          sourceDigestHex: c.sourceDigestHex,
          wrappedOek: ee,
          ciphertext: C,
          outputDigestHex: V
        }), b.set(S(c), new Uint8Array(w));
      } finally {
        _.fill(0), w.fill(0);
      }
    }
    for (const c of e.entries) {
      if (c.adapter.kind !== "legacy-attachment") continue;
      const u = i.get(S(c)), _ = `${c.adapter.parentFamily}${D}${c.adapter.parentObjectId}${D}${c.adapter.parentObjectVersion}`, w = b.get(_);
      if (!w) throw new Error("Migration attachment parent key is unavailable");
      const R = e.entries.find((v) => S(v) === _), C = i.get(_), ee = await He(n, C.encryptedOek), V = s.randombytes_buf(32);
      try {
        const v = await se(u.encryptedFileKey, ee);
        if (!v || !Array.isArray(v.dek) || v.dek.length !== 32 || v.dek.some((Q) => !Number.isInteger(Q) || Q < 0 || Q > 255))
          throw new Error("Legacy attachment key payload is invalid");
        const Y = Uint8Array.from(v.dek);
        try {
          const Q = await se(u.encryptedFileData, Y), ne = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_key",
            envelope: await Me({ dek: Array.from(V) }, w)
          }, oe = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_data",
            envelope: await Me(Q, V)
          }, fe = await q([
            1,
            e.digestHex,
            c.family,
            c.objectId,
            c.objectVersion,
            c.sourceDigestHex,
            R.family,
            R.objectId,
            R.objectVersion,
            ne,
            oe
          ]);
          P.push({
            v: 1,
            family: c.family,
            objectId: c.objectId,
            objectVersion: c.objectVersion,
            sourceDigestHex: c.sourceDigestHex,
            parentFamily: R.family,
            parentObjectId: R.objectId,
            parentObjectVersion: R.objectVersion,
            encryptedFileKey: ne,
            encryptedFileData: oe,
            outputDigestHex: fe
          });
        } finally {
          Y.fill(0);
        }
      } finally {
        ee.fill(0), V.fill(0);
      }
    }
    const B = e.entries.find((c) => c.adapter.kind === "legacy-metadata-key");
    if (B) {
      if (e.entries.filter((C) => C.adapter.kind === "legacy-metadata-key").length !== 1)
        throw new Error("Multiple metadata lookup keys are unsupported");
      const c = i.get(S(B)), u = await He(n, c.encryptedMetadataLookupKey), _ = s.randombytes_buf(32), w = ie(p, {
        ...l,
        secretKind: "metadata-lookup-key",
        family: B.family,
        objectId: B.objectId,
        objectVersion: B.objectVersion
      }), R = await ve(a, w);
      try {
        if (u.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
        $ = await L(R, _, w);
      } finally {
        u.fill(0), _.fill(0), R.fill(0);
      }
    }
    const T = e.entries.find((c) => c.adapter.kind === "recreate-sharing-public"), o = e.entries.find((c) => c.adapter.kind === "rotate-sharing-private");
    if (T && o && T.adapter.kind === "recreate-sharing-public" && o.adapter.kind === "rotate-sharing-private") {
      const c = s.crypto_box_keypair(), u = y(c.publicKey), _ = ie(p, {
        ...l,
        secretKind: "sharing-private-key",
        family: o.family,
        objectId: o.objectId,
        objectVersion: o.objectVersion,
        publicKeyB64u: u
      }), w = await ve(a, _);
      try {
        const R = await L(w, c.privateKey, _);
        f = {
          v: 1,
          groupId: T.adapter.groupId,
          publicKeyB64u: u,
          privateKeyEnvelope: R,
          outputDigestHex: await q([
            1,
            e.digestHex,
            T.adapter.groupId,
            u,
            R
          ])
        };
      } finally {
        c.privateKey.fill(0), w.fill(0);
      }
    }
    for (const c of e.entries) {
      if (c.adapter.kind !== "recipient-grant") continue;
      const u = `${c.adapter.targetFamily}${D}${c.adapter.targetObjectId}${D}${c.adapter.targetObjectVersion}`, _ = b.get(u);
      if (!_) throw new Error("Migration recipient grant target key is unavailable");
      const w = et(p, {
        ...l,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u
      }), R = await nt(_, c.adapter.recipientPublicKeyB64u, w);
      H.push({
        v: 1,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u,
        grant: R,
        outputDigestHex: await q([
          1,
          e.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          w.kind,
          R
        ])
      });
    }
    const K = F(a);
    let g;
    try {
      g = await L(
        n,
        K,
        Zt(e)
      );
    } finally {
      K.fill(0);
    }
    const h = await q([
      1,
      e.digestHex,
      g,
      j.map((c) => c.outputDigestHex),
      P.map((c) => c.outputDigestHex),
      H.map((c) => c.outputDigestHex),
      $,
      f?.outputDigestHex ?? null
    ]);
    return {
      v: 1,
      targetRoot: a,
      targetRootEnvelope: g,
      sourceManifestDigestHex: e.sourceManifestDigestHex,
      catalogueDigestHex: e.digestHex,
      stagingDigestHex: h,
      stagedObjects: j,
      stagedAttachments: P,
      recipientGrants: H,
      metadataLookupKeyEnvelope: $,
      sharingHierarchy: f
    };
  } catch (B) {
    throw a.dispose(), B;
  } finally {
    n.fill(0);
    for (const B of b.values()) B.fill(0);
  }
}
function er(t) {
  if (t.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  jt(t);
}
async function tr(t, e) {
  const r = F(t);
  try {
    return await x(r, e.bytes(), mt);
  } finally {
    r.fill(0);
  }
}
async function rr(t, e) {
  await s.ready, A(t, s.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = s.crypto_scalarmult_base(t), i = d(
    jt(e),
    s.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!Z(r, i))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function Ui(t, e, r) {
  er(r);
  const i = tt(e);
  let n;
  try {
    return await rr(i, r), n = await tr(t, r), await L(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function qi(t, e, r) {
  er(r);
  const i = await tr(t, r);
  let n;
  try {
    return n = await N(i, e, r), await rr(n, r), new ue(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function ir(t) {
  if (t.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  Pt(t);
}
async function nr(t, e) {
  const r = F(t);
  try {
    return await x(
      r,
      e.bytes(),
      It
    );
  } finally {
    r.fill(0);
  }
}
async function or(t, e) {
  await s.ready, A(t, s.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = s.crypto_scalarmult_base(t), i = d(
    Pt(e),
    s.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!Z(r, i))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function Li(t, e, r) {
  ir(r);
  const i = tt(e);
  let n;
  try {
    return await or(i, r), n = await nr(t, r), await L(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Fi(t, e, r) {
  ir(r);
  const i = await nr(t, r);
  let n;
  try {
    return n = await N(i, e, r), await or(n, r), new ue(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
const ct = 16;
function ar(t) {
  if (t.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function yi(t) {
  if (typeof t != "string" || !xr(t, ye))
    throw new Error("Recovery phrase is invalid");
  let e;
  try {
    e = new Uint8Array(_r(t, ye));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (e.length !== ct || ze(e, ye) !== t)
    throw e.fill(0), new Error("Recovery phrase is invalid");
  return e;
}
async function cr(t, e) {
  return x(t, e.bytes(), Fe);
}
async function Ni(t, e) {
  const r = crypto.getRandomValues(new Uint8Array(ct));
  return di(t, e, r);
}
async function di(t, e, r) {
  ar(e), A(r, ct, "Recovery entropy");
  const i = new Uint8Array(r), n = F(t);
  let a;
  try {
    const p = ze(i, ye);
    return a = await cr(i, e), {
      phrase: p,
      envelope: await L(a, n, e)
    };
  } finally {
    i.fill(0), n.fill(0), a?.fill(0);
  }
}
async function $i(t, e, r) {
  ar(r);
  const i = yi(t);
  let n, a;
  try {
    return n = await cr(i, r), a = await N(n, e, r), new pe(a);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    i.fill(0), n?.fill(0), a?.fill(0);
  }
}
const sr = "ed25519-sha256-context-v2";
async function pr(t, e) {
  await s.ready;
  const r = F(t);
  let i;
  try {
    return i = await x(
      r,
      St(e).bytes(),
      jr
    ), s.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function li(t, e) {
  const r = await pr(t, e);
  try {
    return y(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function ui(t, e, r) {
  await s.ready;
  const i = Ze(e, r), n = await z(i.bytes()), a = await pr(t, e);
  try {
    return {
      v: 2,
      alg: sr,
      challenge_digest_b64u: y(n),
      signature_b64u: y(s.crypto_sign_detached(n, a.privateKey))
    };
  } finally {
    n.fill(0), a.privateKey.fill(0);
  }
}
async function Yi(t, e, r, i, n) {
  if (await s.ready, !Number.isSafeInteger(n) || n < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!i || typeof i != "object" || Array.isArray(i))
    throw new Error("Recovery proof must be an object");
  if (m(
    i,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), i.v !== 2 || i.alg !== sr)
    throw new Error("Unsupported recovery proof profile");
  const a = d(t, s.crypto_sign_PUBLICKEYBYTES), p = d(i.signature_b64u, s.crypto_sign_BYTES), l = d(i.challenge_digest_b64u, 32), b = await z(Ze(e, r).bytes());
  return r.expiresAt < n || !Z(l, b) ? !1 : s.crypto_sign_verify_detached(p, b, a);
}
const yr = "ed25519-sha256-inheritance-context-v2";
async function fi(t, e) {
  await s.ready;
  const r = F(t);
  let i;
  try {
    return i = await x(
      r,
      Ot(e).bytes(),
      Br
    ), s.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function hi(t, e, r) {
  await s.ready;
  const i = await z(Xe(e, r).bytes()), n = await fi(t, e);
  try {
    return {
      publicKeyB64u: y(n.publicKey),
      proof: {
        v: 2,
        alg: yr,
        context_digest_b64u: y(i),
        signature_b64u: y(s.crypto_sign_detached(i, n.privateKey))
      }
    };
  } finally {
    i.fill(0), n.privateKey.fill(0);
  }
}
async function Gi(t, e, r, i) {
  if (await s.ready, !i || typeof i != "object" || Array.isArray(i))
    throw new Error("Inheritance manifest proof must be an object");
  if (m(
    i,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), i.v !== 2 || i.alg !== yr)
    throw new Error("Unsupported inheritance manifest proof profile");
  const n = d(t, s.crypto_sign_PUBLICKEYBYTES), a = d(i.signature_b64u, s.crypto_sign_BYTES), p = d(i.context_digest_b64u, 32), l = await z(Xe(e, r).bytes());
  return Z(p, l) ? s.crypto_sign_verify_detached(a, l, n) : !1;
}
const st = 16, Ee = 26, gi = 4, wi = X("atlaset-transfer-code-v2"), bi = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function Ei(t, e) {
  const r = new Uint8Array(t.length + e.length);
  return r.set(t), r.set(e, t.length), r;
}
function mi(t) {
  return t.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function dr(t) {
  const e = Ei(wi, t), r = await z(e);
  e.fill(0);
  const i = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), i.map((n) => bi[n]).join("");
}
function Ii(t) {
  return t.match(/.{1,6}/g)?.join("-") ?? t;
}
async function Wi() {
  const t = crypto.getRandomValues(new Uint8Array(st));
  return lr(t);
}
async function lr(t) {
  A(t, st, "Transfer secret");
  const e = new Uint8Array(t), r = Ue.encode(e);
  if (r.length !== Ee)
    throw e.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const i = await dr(e), n = new Ct(e);
  return e.fill(0), { code: Ii(`${r}${i}`), secret: n };
}
async function zi(t) {
  if (typeof t != "string" || !/^[0-9A-Za-z -]+$/.test(t))
    throw new Error("Transfer code is invalid");
  const e = mi(t.replace(/[ -]/g, ""));
  if (e.length !== Ee + gi)
    throw new Error("Transfer code is invalid");
  const r = e.slice(0, Ee);
  let i;
  try {
    i = Ue.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (i.length !== st || Ue.encode(i) !== r || e.slice(Ee) !== await dr(i))
    throw i.fill(0), new Error("Transfer code is invalid");
  return new Ct(i);
}
function ur(t) {
  if (t.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function fr(t, e) {
  const r = Gr(t);
  try {
    return await x(r, e.bytes(), vt);
  } finally {
    r.fill(0);
  }
}
async function Qi(t, e, r) {
  ur(r);
  const i = await fr(e, r);
  try {
    return await L(i, t, r);
  } finally {
    i.fill(0);
  }
}
async function Ji(t, e, r) {
  ur(r);
  const i = await fr(e, r);
  try {
    return await N(i, t, r);
  } finally {
    i.fill(0);
  }
}
function pt(t) {
  if (t.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function Ki(t) {
  return X(
    JSON.stringify({
      v: t.v,
      alg: t.alg,
      nonce_b64u: t.nonce_b64u,
      ciphertext_b64u: t.ciphertext_b64u
    })
  );
}
function vi(t) {
  let e;
  try {
    e = JSON.parse(kt(t));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protected contact packet is malformed");
  const r = e;
  if (m(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function Xi(t, e, r) {
  pt(r), await s.ready;
  const i = s.randombytes_buf(32), n = F(t);
  let a;
  try {
    a = await x(i, r.bytes(), Kt);
    const p = await L(a, n, r), l = await nt(
      Ki(p),
      e,
      r
    );
    return {
      v: 2,
      service_complement_b64u: y(i),
      sealed_packet: l
    };
  } finally {
    i.fill(0), n.fill(0), a?.fill(0);
  }
}
async function Zi(t, e, r, i) {
  pt(i);
  const n = await Gt(
    t,
    e,
    r,
    i
  );
  return vi(n);
}
async function en(t, e, r) {
  pt(r);
  const i = d(e, 32);
  let n, a;
  try {
    return n = await x(i, r.bytes(), Kt), a = await N(n, t, r), new pe(a);
  } finally {
    i.fill(0), n?.fill(0), a?.fill(0);
  }
}
function k(t, e = 0) {
  return Uint8Array.from({ length: t }, (r, i) => i + e & 255);
}
function ae(t) {
  return y(new Uint8Array(32).fill(t));
}
async function tn() {
  const t = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, e = k(32, 64), r = bt(e), i = k(64), n = Cr(t, 7), a = Dr(t, 7), p = await x(
    i,
    n.bytes(),
    qe
  ), l = await G(
    p,
    e,
    n,
    k(24, 31)
  ), b = "a23e4567-e89b-42d3-a456-426614174000", j = k(32, 101), P = Je(t, b), H = await x(
    e,
    P.bytes(),
    Le
  ), $ = await G(
    H,
    j,
    P,
    k(24, 103)
  ), f = k(16, 11), B = Vr(t, 3), T = await x(
    f,
    B.bytes(),
    Fe
  ), o = await G(
    T,
    e,
    B,
    k(24, 55)
  ), K = ze(f, ye), g = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: ae(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: ae(2),
    newPasswordEnvelopeDigestB64u: ae(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: ae(4)
  }, h = await ui(r, t, g), c = await li(r, t), u = k(16, 91), _ = await lr(u), w = qr(t, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: ae(8),
    expiresAt: 2e9
  }), R = await x(
    u,
    w.bytes(),
    vt
  ), C = X("synthetic protected contact packet"), ee = await G(
    R,
    C,
    w,
    k(24, 79)
  ), V = Lr(t, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: b,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), v = await De(k(32, 17)), Y = {
    deploymentId: t.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, Q = k(32, 181), ne = Hr(Y, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: t.ownerId,
    helperId: Y.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: v.publicKeyB64u,
    relationshipEpoch: 2
  }), oe = await x(
    Q,
    ne.bytes(),
    mt
  ), fe = d(v.privateKeyB64u, 32), hr = await G(
    oe,
    fe,
    ne,
    k(24, 127)
  ), gr = y(oe), te = {
    deploymentId: t.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, je = k(32, 211), wr = bt(je), U = await De(k(32, 37)), Be = Tr(
    te,
    {
      ownerId: t.ownerId,
      recipientId: te.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: U.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), yt = await x(
    je,
    Be.bytes(),
    It
  ), dt = d(
    U.privateKeyB64u,
    32
  ), br = await G(
    yt,
    dt,
    Be,
    k(24, 139)
  ), Er = await Ce(
    j,
    U.publicKeyB64u,
    V,
    k(32, 73)
  ), Pe = {
    manifestDigestB64u: ae(10),
    objectId: b,
    objectVersion: 4,
    recipientId: te.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: U.publicKeyB64u,
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: "inheritance"
  }, lt = await hi(
    r,
    t,
    Pe
  ), mr = await Ce(
    j,
    v.publicKeyB64u,
    V,
    k(32, 49)
  ), re = {
    schema: Wt,
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    operationId: "b23e4567-e89b-42d3-a456-426614174000",
    sourceRootEpoch: 3,
    targetRootEpoch: t.rootEpoch,
    purpose: Ge,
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
  re.digestHex = await Jt(re);
  const he = {
    operationId: re.operationId,
    sourceRootEpoch: re.sourceRootEpoch,
    targetRootEpoch: re.targetRootEpoch,
    manifestDigestHex: re.digestHex,
    purpose: Ge
  }, Se = ie(t, {
    ...he,
    secretKind: "metadata-lookup-key",
    family: "profile_key",
    objectId: t.ownerId,
    objectVersion: 1
  }), ut = await x(
    e,
    Se.bytes(),
    Ne
  ), Ir = await G(
    ut,
    k(32, 151),
    Se,
    k(24, 173)
  ), Oe = await De(k(32, 57)), Ae = ie(t, {
    ...he,
    secretKind: "sharing-private-key",
    family: "sharing_private_key",
    objectId: t.ownerId,
    objectVersion: 1,
    publicKeyB64u: Oe.publicKeyB64u
  }), ft = await x(
    e,
    Ae.bytes(),
    Ne
  ), ht = d(Oe.privateKeyB64u, 32), Kr = await G(
    ft,
    ht,
    Ae,
    k(24, 197)
  ), gt = et(t, {
    ...he,
    family: "content_item",
    objectId: b,
    objectVersion: 4,
    recipientId: te.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: U.publicKeyB64u
  }), vr = await Ce(
    j,
    U.publicKeyB64u,
    gt,
    k(32, 93)
  ), kr = {
    opaqueCredentialB64u: y(a.bytes()),
    passwordRootB64u: y(n.bytes()),
    objectKeyB64u: y(P.bytes()),
    wordRootB64u: y(B.bytes()),
    recoveryProofKeyB64u: y(St(t).bytes()),
    recoveryProofB64u: y(Ze(t, g).bytes()),
    contactTransferB64u: y(w.bytes()),
    contactRecipientKeyB64u: y(ne.bytes()),
    inheritanceRecipientKeyB64u: y(Be.bytes()),
    inheritanceGrantB64u: y(V.bytes()),
    inheritanceManifestKeyB64u: y(Ot(t).bytes()),
    inheritanceManifestB64u: y(
      Xe(t, Pe).bytes()
    ),
    migrationMetadataKeyB64u: y(Se.bytes()),
    migrationSharingPrivateKeyB64u: y(Ae.bytes()),
    migrationRecipientGrantB64u: y(gt.bytes())
  };
  return r.dispose(), _.secret.dispose(), p.fill(0), T.fill(0), R.fill(0), H.fill(0), oe.fill(0), fe.fill(0), wr.dispose(), yt.fill(0), dt.fill(0), ut.fill(0), ft.fill(0), ht.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: ke,
    account: t,
    inputs: {
      rootB64u: y(e),
      opaqueExportKeyB64u: y(i),
      recoveryEntropyB64u: y(f),
      transferSecretB64u: y(u),
      transferPayloadB64u: y(C),
      objectOekB64u: y(j),
      helperRootB64u: y(Q),
      recipientPrivateKeyB64u: v.privateKeyB64u,
      recipientPublicKeyB64u: v.publicKeyB64u,
      inheritanceRecipientRootB64u: y(je),
      inheritanceRecipientPrivateKeyB64u: U.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: U.publicKeyB64u
    },
    contexts: kr,
    opaque: {
      identifiers: it(a),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: y(
        await x(i, n.bytes(), qe)
      ),
      envelope: l
    },
    objectKey: {
      objectId: b,
      wrappingKeyB64u: y(
        await x(e, P.bytes(), Le)
      ),
      envelope: $
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: K,
      wrappingKeyB64u: y(
        await x(f, B.bytes(), Fe)
      ),
      envelope: o
    },
    recoveryProof: { challenge: g, publicKeyB64u: c, proof: h },
    contactTransfer: { code: _.code, envelope: ee },
    contactRecipientKey: {
      helperAccount: Y,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: t.ownerId,
      helperId: Y.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: v.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: gr,
      envelope: hr
    },
    inheritanceRecipientKey: {
      recipientAccount: te,
      ownerId: t.ownerId,
      recipientId: te.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: U.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: br,
      grant: Er
    },
    inheritanceManifestProof: {
      challenge: Pe,
      publicKeyB64u: lt.publicKeyB64u,
      proof: lt.proof
    },
    migration: {
      catalogue: re,
      binding: he,
      metadataLookupKeyEnvelope: Ir,
      sharingHierarchy: {
        publicKeyB64u: Oe.publicKeyB64u,
        privateKeyEnvelope: Kr
      },
      recipientGrant: {
        recipientId: te.ownerId,
        recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
        recipientPublicKeyB64u: U.publicKeyB64u,
        objectId: b,
        objectVersion: 4,
        sealed: vr
      }
    },
    inheritanceGrant: { context: V.kind, sealed: mr },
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
  Wt as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  Ge as ACCOUNT_MIGRATION_PURPOSE,
  pe as AccountRootHandle,
  yr as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  $e as MAX_PROTOCOL_PLAINTEXT_BYTES,
  ke as OPAQUE_CANDIDATE_PROFILE,
  Qe as OPAQUE_CANDIDATE_PROFILE_ID,
  $r as OpaqueExportKeyHandle,
  zr as OpaqueLoginHandle,
  Wr as OpaqueRegistrationHandle,
  Ut as PROTOCOL_ENVELOPE_ALGORITHM,
  Mr as ProtocolContext,
  sr as RECOVERY_PROOF_ALGORITHM,
  Rr as RECOVERY_PROTOCOL_VERSION,
  ue as RecipientPrivateKeyHandle,
  Re as SEALED_GRANT_ALGORITHM,
  Ct as TransferSecretHandle,
  Qr as createAccountRoot,
  Xi as createContactPacket,
  Hr as createContactRecipientKeyContext,
  Ur as createContactRootContext,
  qr as createContactTransferContext,
  Di as createInheritanceGrant,
  Lr as createInheritanceGrantContext,
  Xe as createInheritanceManifestContext,
  Ot as createInheritanceManifestKeyContext,
  hi as createInheritanceManifestProof,
  Tr as createInheritanceRecipientKeyContext,
  et as createMigrationRecipientGrantContext,
  ie as createMigrationSecretContext,
  Je as createObjectKeyContext,
  Dr as createOpaqueCredentialContext,
  Jr as createPasswordEnvelope,
  Cr as createPasswordRootContext,
  Ni as createRecoveryKit,
  ui as createRecoveryProof,
  Ze as createRecoveryProofContext,
  St as createRecoveryProofKeyContext,
  Wi as createTransferCode,
  Vr as createWordRootContext,
  Hi as deriveLegacyMigrationKey,
  li as deriveRecoveryProofPublicKey,
  Jt as digestMigrationCatalogue,
  Si as digestProtocolEnvelope,
  Qi as encryptContactTransfer,
  Ai as generateRecipientKeypair,
  tn as generateRecoveryV2CandidateVectors,
  Vt as importOpaqueExportKey,
  Mi as importRecipientPrivateKey,
  Fr as migrationSecretKind,
  Nr as migrationSecretPublicKey,
  it as opaqueProtocolIdentifiers,
  Zi as openContactContribution,
  en as openContactPacket,
  qi as openContactRecipientPrivateKeyEnvelope,
  Ji as openContactTransfer,
  Gt as openContextBoundGrant,
  Ci as openInheritanceGrant,
  Fi as openInheritanceRecipientPrivateKeyEnvelope,
  si as openMigratedAccountRootEnvelope,
  ci as openMigratedSharingPrivateKeyEnvelope,
  ei as openObjectKeyEnvelope,
  Xr as openPasswordEnvelope,
  N as openProtocolEnvelope,
  $i as openRecoveryKit,
  zi as parseTransferCode,
  Ti as reconcileStagedAccountKeyHierarchy,
  Oi as rewrapAccountRoot,
  Vi as rotateAccountKeyHierarchy,
  nt as sealContextBoundGrant,
  L as sealProtocolEnvelope,
  Pi as startOpaqueLogin,
  Bi as startOpaqueRegistration,
  Gi as verifyInheritanceManifestProof,
  Yi as verifyRecoveryProof,
  Ui as wrapContactRecipientPrivateKey,
  Li as wrapInheritanceRecipientPrivateKey,
  Zr as wrapObjectKey
};
//# sourceMappingURL=index.js.map
