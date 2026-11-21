import { base64urlnopad as re, base32crockford as ne } from "@scure/base";
import * as _ from "@serenity-kit/opaque";
import a from "libsodium-wrappers-sumo";
import { entropyToMnemonic as pe, validateMnemonic as Tt, mnemonicToEntropy as Ut } from "@scure/bip39";
import { wordlist as k } from "@scure/bip39/wordlists/english.js";
const qt = 2, ye = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", W = Object.freeze({
  id: ye,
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
}), oe = "atlaset/password-root-wrap/v2", ie = "atlaset/object-key-wrap/v2", Te = "atlaset/contact-recipient-key-wrap/v2", Ue = "atlaset/inheritance-recipient-key-wrap/v2", ae = "atlaset/word-root-wrap/v2", Dt = "atlaset/recovery-proof/v2", jt = "atlaset/inheritance-manifest-proof/v2", qe = "atlaset/server-root-wrap/v1", De = "atlaset/contact-transfer/v1", Yt = new TextEncoder(), Nt = new TextDecoder("utf-8", { fatal: !0 });
function K(t) {
  return Yt.encode(t);
}
function je(t) {
  return Nt.decode(t);
}
function c(t) {
  return re.encode(t);
}
function s(t, e) {
  if (typeof t != "string" || t.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = re.decode(t);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (re.encode(r) !== t)
    throw new Error("Invalid canonical base64url data");
  if (e !== void 0 && r.length !== e)
    throw new Error(`Expected ${e} decoded bytes`);
  return r;
}
function B(t, e) {
  let r = t.length ^ e.length;
  const n = Math.max(t.length, e.length);
  for (let o = 0; o < n; o += 1)
    r |= (t[o] ?? 0) ^ (e[o] ?? 0);
  return r === 0;
}
function V(t) {
  return new Uint8Array(t);
}
function h(t, e, r) {
  if (!(t instanceof Uint8Array) || t.length !== e)
    throw new Error(`${r} must be ${e} bytes`);
}
function U(t, e, r) {
  const n = Object.keys(t).sort(), o = [...e].sort();
  if (n.length !== o.length || n.some((i, p) => i !== o[p]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function Ye(t) {
  return K(JSON.stringify(t));
}
function L(t) {
  return Uint8Array.from(t).buffer;
}
async function m(t) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", L(t)));
}
async function d(t, e, r) {
  const n = await m(e), o = await crypto.subtle.importKey(
    "raw",
    L(t),
    "HKDF",
    !1,
    ["deriveBits"]
  ), i = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: L(n),
      info: L(K(r))
    },
    o,
    256
  );
  return new Uint8Array(i);
}
const Mt = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Lt = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, Ne = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Ft {
  kind;
  #e;
  constructor(e, r, n) {
    if (e !== Ne)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = V(n), Object.freeze(this);
  }
  bytes() {
    return V(this.#e);
  }
  equals(e) {
    return B(this.#e, e.#e);
  }
}
function w(t, e, r) {
  return Vt(e), new Ft(
    Ne,
    t,
    Ye([
      "atlaset",
      qt,
      e.deploymentId,
      t,
      e.ownerId,
      e.rootEpoch,
      ...r
    ])
  );
}
function y(t, e) {
  if (typeof t != "string" || !Mt.test(t))
    throw new Error(`${e} must be a canonical lowercase UUID`);
}
function u(t, e) {
  if (!Number.isSafeInteger(t) || t < 0)
    throw new Error(`${e} must be a safe non-negative integer`);
}
function T(t, e) {
  try {
    s(t, 32);
  } catch {
    throw new Error(`${e} must be a canonical 32-byte base64url digest`);
  }
}
function Vt(t) {
  if (typeof t.deploymentId != "string" || !Lt.test(t.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  y(t.ownerId, "ownerId"), u(t.rootEpoch, "rootEpoch");
}
function Wt(t, e) {
  return u(e, "credentialGeneration"), w("opaque-credential", t, [
    ye,
    e
  ]);
}
function Gt(t, e) {
  return u(e, "credentialGeneration"), w("password-root", t, [
    ye,
    e
  ]);
}
function Ht(t, e) {
  return y(e, "objectId"), w("object-key", t, [e]);
}
const Me = /* @__PURE__ */ new WeakMap();
function Qt(t, e) {
  if (y(e.relationshipId, "relationshipId"), y(e.ownerId, "ownerId"), y(e.helperId, "helperId"), y(e.helperKeyId, "helperKeyId"), s(e.helperPublicKeyB64u, 32), u(e.relationshipEpoch, "relationshipEpoch"), t.ownerId !== e.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = w("contact-recipient-key", t, [
    e.ownerId,
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.helperPublicKeyB64u,
    e.relationshipEpoch,
    "recovery"
  ]);
  return Me.set(r, e.helperPublicKeyB64u), r;
}
function Le(t) {
  const e = Me.get(t);
  if (!e)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return e;
}
const Fe = /* @__PURE__ */ new WeakMap();
function $t(t, e) {
  if (y(e.ownerId, "ownerId"), y(e.recipientId, "recipientId"), y(e.relationshipId, "relationshipId"), y(e.recipientKeyId, "recipientKeyId"), s(e.recipientPublicKeyB64u, 32), u(e.relationshipEpoch, "relationshipEpoch"), e.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (t.ownerId !== e.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = w("inheritance-recipient-key", t, [
    e.ownerId,
    e.recipientId,
    e.relationshipId,
    e.recipientKeyId,
    e.recipientPublicKeyB64u,
    e.relationshipEpoch,
    e.purpose
  ]);
  return Fe.set(r, e.recipientPublicKeyB64u), r;
}
function Ve(t) {
  const e = Fe.get(t);
  if (!e)
    throw new Error("Inheritance recipient-key context must come from its fixed-schema builder");
  return e;
}
function zt(t, e) {
  return u(e, "kitEpoch"), w("word-root", t, [e]);
}
function We(t) {
  return w("recovery-proof-key", t, []);
}
function Ge(t) {
  return w("inheritance-manifest-key", t, ["inheritance"]);
}
function le(t, e) {
  if (T(e.manifestDigestB64u, "manifestDigestB64u"), y(e.objectId, "objectId"), u(e.objectVersion, "objectVersion"), y(e.recipientId, "recipientId"), y(e.recipientKeyId, "recipientKeyId"), s(e.recipientPublicKeyB64u, 32), y(e.relationshipId, "relationshipId"), u(e.relationshipEpoch, "relationshipEpoch"), u(e.scopeEpoch, "scopeEpoch"), u(e.grantEpoch, "grantEpoch"), e.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return w("inheritance-manifest", t, [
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
function ue(t, e) {
  if (y(e.operationId, "operationId"), s(e.nonceB64u, 32), u(e.expiresAt, "expiresAt"), u(e.expectedSecurityEpoch, "expectedSecurityEpoch"), u(e.expectedRelationshipEpoch, "expectedRelationshipEpoch"), u(e.newCredentialGeneration, "newCredentialGeneration"), T(e.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), T(e.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(e.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return T(e.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), w("recovery-proof", t, [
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
function Jt(t, e) {
  return y(e.relationshipId, "relationshipId"), y(e.helperId, "helperId"), y(e.helperKeyId, "helperKeyId"), u(e.relationshipEpoch, "relationshipEpoch"), w("contact-root", t, [
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.relationshipEpoch
  ]);
}
function Xt(t, e) {
  return Jt(t, e), y(e.requestId, "requestId"), u(e.requestEpoch, "requestEpoch"), T(e.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), u(e.expiresAt, "expiresAt"), w("contact-transfer", t, [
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
function Zt(t, e) {
  return y(e.recipientId, "recipientId"), y(e.recipientKeyId, "recipientKeyId"), y(e.objectId, "objectId"), u(e.objectVersion, "objectVersion"), u(e.scopeEpoch, "scopeEpoch"), u(e.grantEpoch, "grantEpoch"), w("inheritance-grant", t, [
    e.recipientId,
    e.recipientKeyId,
    e.objectId,
    e.objectVersion,
    e.scopeEpoch,
    e.grantEpoch
  ]);
}
const q = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class G {
  #e;
  constructor(e, r, n) {
    h(e, r, n), this.#e = V(e);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [q](e) {
    if (!this.#e)
      throw new Error(`${e} has been disposed`);
    return V(this.#e);
  }
}
class D extends G {
  constructor(e) {
    super(e, 32, "Account root");
  }
}
class er extends G {
  constructor(e) {
    super(e, 64, "OPAQUE export key");
  }
}
class He extends G {
  constructor(e) {
    super(e, 16, "Transfer secret");
  }
}
class H extends G {
  constructor(e) {
    super(e, 32, "Recipient private key");
  }
}
function R(t) {
  return t[q]("Account root");
}
function tr(t) {
  return t[q]("OPAQUE export key");
}
function rr(t) {
  return t[q]("Transfer secret");
}
function de(t) {
  return t[q]("Recipient private key");
}
const Oe = 1024;
function Qe(t) {
  if (typeof t != "string" || K(t).length === 0)
    throw new Error("Password must not be empty");
  if (K(t).length > Oe)
    throw new Error(`Password must not exceed ${Oe} UTF-8 bytes`);
}
function fe(t) {
  if (t.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function E(t, e, r) {
  try {
    s(t, e);
  } catch {
    throw new Error(`${r} is not a canonical ${e}-byte OPAQUE message`);
  }
}
function $e(t, e) {
  if (E(t, 32, "OPAQUE server static public key"), e !== void 0) {
    const r = s(t, 32), n = s(e, 32);
    if (!B(r, n))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function he(t) {
  fe(t);
  const e = c(t.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", e]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", e])
  };
}
function ze(t) {
  return new er(
    s(t, W.exportKey.bytes)
  );
}
class nr {
  #e;
  #t;
  #r;
  constructor(e, r, n) {
    this.#e = e, this.#t = r, this.#r = n;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(e, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE registration handle has been consumed or disposed");
    const n = this.#e, o = this.#t;
    E(e, 64, "OPAQUE registration response"), await _.ready;
    try {
      const i = _.client.finishRegistration({
        password: n,
        clientRegistrationState: o,
        registrationResponse: e,
        identifiers: he(this.#r),
        keyStretching: W.keyStretching
      });
      return E(i.registrationRecord, 192, "OPAQUE registration record"), $e(i.serverStaticPublicKey, r), {
        registrationRecord: i.registrationRecord,
        serverStaticPublicKeyB64u: i.serverStaticPublicKey,
        exportKey: ze(i.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Br(t, e) {
  Qe(t), fe(e), await _.ready;
  const r = _.client.startRegistration({ password: t });
  return E(r.registrationRequest, 32, "OPAQUE registration request"), E(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new nr(t, r.clientRegistrationState, e)
  };
}
class or {
  #e;
  #t;
  #r;
  constructor(e, r, n) {
    this.#e = e, this.#t = r, this.#r = n;
  }
  dispose() {
    this.#e = null, this.#t = null;
  }
  async finish(e, r) {
    if (this.#e === null || this.#t === null)
      throw new Error("OPAQUE login handle has been consumed or disposed");
    const n = this.#e, o = this.#t;
    E(e, 320, "OPAQUE login response"), await _.ready;
    try {
      const i = _.client.finishLogin({
        password: n,
        clientLoginState: o,
        loginResponse: e,
        identifiers: he(this.#r),
        keyStretching: W.keyStretching
      });
      if (!i)
        throw new Error("OPAQUE authentication failed");
      return E(i.finishLoginRequest, 64, "OPAQUE login finalization"), $e(i.serverStaticPublicKey, r), {
        finishLoginRequest: i.finishLoginRequest,
        serverStaticPublicKeyB64u: i.serverStaticPublicKey,
        exportKey: ze(i.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function mr(t, e) {
  Qe(t), fe(e), await _.ready;
  const r = _.client.startLogin({ password: t });
  return E(r.startLoginRequest, 96, "OPAQUE login request"), E(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new or(t, r.clientLoginState, e)
  };
}
const Je = "xchacha20poly1305-ietf", ce = 1048576;
function Xe(t, e) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protocol envelope must be an object");
  if (U(
    t,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), t.v !== 2 || t.alg !== Je)
    throw new Error("Unsupported protocol envelope profile");
  const r = s(
    t.nonce_b64u,
    e.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), n = s(t.ciphertext_b64u);
  if (n.length < e.crypto_aead_xchacha20poly1305_ietf_ABYTES || n.length > ce + e.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: n };
}
async function x(t, e, r) {
  await a.ready;
  const n = a.randombytes_buf(a.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return v(t, e, r, n);
}
async function v(t, e, r, n) {
  await a.ready;
  const o = a;
  if (h(t, o.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), h(n, o.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(e instanceof Uint8Array) || e.length > ce)
    throw new Error(`Protocol plaintext must not exceed ${ce} bytes`);
  const i = o.crypto_aead_xchacha20poly1305_ietf_encrypt(
    e,
    r.bytes(),
    null,
    n,
    t
  );
  return {
    v: 2,
    alg: Je,
    nonce_b64u: c(n),
    ciphertext_b64u: c(i)
  };
}
async function S(t, e, r) {
  await a.ready;
  const n = a;
  h(t, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: o, ciphertext: i } = Xe(e, n);
  try {
    return n.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      i,
      r.bytes(),
      o,
      t
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function xr(t) {
  await a.ready, Xe(t, a);
  const e = JSON.stringify({
    v: t.v,
    alg: t.alg,
    nonce_b64u: t.nonce_b64u,
    ciphertext_b64u: t.ciphertext_b64u
  });
  return c(await m(K(e)));
}
function Ze(t) {
  if (t.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function et(t, e) {
  const r = tr(t);
  try {
    return await d(r, e.bytes(), oe);
  } finally {
    r.fill(0);
  }
}
async function Sr() {
  return await a.ready, new D(a.randombytes_buf(32));
}
function Ae(t) {
  return new D(t);
}
async function ir(t, e, r) {
  Ze(r);
  const n = await et(e, r), o = R(t);
  try {
    return await x(n, o, r);
  } finally {
    n.fill(0), o.fill(0);
  }
}
async function ar(t, e, r) {
  Ze(r);
  const n = await et(e, r);
  let o;
  try {
    return o = await S(n, t, r), new D(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function Or(t, e, r, n, o) {
  const i = await ar(t, e, r);
  try {
    return await ir(i, n, o);
  } finally {
    i.dispose();
  }
}
function tt(t) {
  if (t.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function rt(t, e) {
  const r = R(t);
  try {
    return await d(r, e.bytes(), ie);
  } finally {
    r.fill(0);
  }
}
async function Ar(t, e, r) {
  tt(r), h(e, 32, "Object encryption key");
  const n = await rt(t, r);
  try {
    return await x(n, e, r);
  } finally {
    n.fill(0);
  }
}
async function Cr(t, e, r) {
  tt(r);
  const n = await rt(t, r);
  let o;
  try {
    return o = await S(n, e, r), h(o, 32, "Object encryption key"), o;
  } catch (i) {
    throw o?.fill(0), i;
  } finally {
    n.fill(0);
  }
}
function nt(t) {
  if (t.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  Le(t);
}
async function ot(t, e) {
  const r = R(t);
  try {
    return await d(r, e.bytes(), Te);
  } finally {
    r.fill(0);
  }
}
async function it(t, e) {
  await a.ready, h(t, a.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = a.crypto_scalarmult_base(t), n = s(
    Le(e),
    a.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!B(r, n))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), n.fill(0);
  }
}
async function kr(t, e, r) {
  nt(r);
  const n = de(e);
  let o;
  try {
    return await it(n, r), o = await ot(t, r), await x(o, n, r);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function Tr(t, e, r) {
  nt(r);
  const n = await ot(t, r);
  let o;
  try {
    return o = await S(n, e, r), await it(o, r), new H(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
function at(t) {
  if (t.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  Ve(t);
}
async function ct(t, e) {
  const r = R(t);
  try {
    return await d(
      r,
      e.bytes(),
      Ue
    );
  } finally {
    r.fill(0);
  }
}
async function st(t, e) {
  await a.ready, h(t, a.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = a.crypto_scalarmult_base(t), n = s(
    Ve(e),
    a.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!B(r, n))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), n.fill(0);
  }
}
async function Ur(t, e, r) {
  at(r);
  const n = de(e);
  let o;
  try {
    return await st(n, r), o = await ct(t, r), await x(o, n, r);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function qr(t, e, r) {
  at(r);
  const n = await ct(t, r);
  let o;
  try {
    return o = await S(n, e, r), await st(o, r), new H(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
const we = 16;
function pt(t) {
  if (t.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function cr(t) {
  if (typeof t != "string" || !Tt(t, k))
    throw new Error("Recovery phrase is invalid");
  let e;
  try {
    e = new Uint8Array(Ut(t, k));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (e.length !== we || pe(e, k) !== t)
    throw e.fill(0), new Error("Recovery phrase is invalid");
  return e;
}
async function yt(t, e) {
  return d(t, e.bytes(), ae);
}
async function Dr(t, e) {
  const r = crypto.getRandomValues(new Uint8Array(we));
  return sr(t, e, r);
}
async function sr(t, e, r) {
  pt(e), h(r, we, "Recovery entropy");
  const n = new Uint8Array(r), o = R(t);
  let i;
  try {
    const p = pe(n, k);
    return i = await yt(n, e), {
      phrase: p,
      envelope: await x(i, o, e)
    };
  } finally {
    n.fill(0), o.fill(0), i?.fill(0);
  }
}
async function jr(t, e, r) {
  pt(r);
  const n = cr(t);
  let o, i;
  try {
    return o = await yt(n, r), i = await S(o, e, r), new D(i);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    n.fill(0), o?.fill(0), i?.fill(0);
  }
}
const lt = "ed25519-sha256-context-v2";
async function ut(t, e) {
  await a.ready;
  const r = R(t);
  let n;
  try {
    return n = await d(
      r,
      We(e).bytes(),
      Dt
    ), a.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function pr(t, e) {
  const r = await ut(t, e);
  try {
    return c(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function yr(t, e, r) {
  await a.ready;
  const n = ue(e, r), o = await m(n.bytes()), i = await ut(t, e);
  try {
    return {
      v: 2,
      alg: lt,
      challenge_digest_b64u: c(o),
      signature_b64u: c(a.crypto_sign_detached(o, i.privateKey))
    };
  } finally {
    o.fill(0), i.privateKey.fill(0);
  }
}
async function Yr(t, e, r, n, o) {
  if (await a.ready, !Number.isSafeInteger(o) || o < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!n || typeof n != "object" || Array.isArray(n))
    throw new Error("Recovery proof must be an object");
  if (U(
    n,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), n.v !== 2 || n.alg !== lt)
    throw new Error("Unsupported recovery proof profile");
  const i = s(t, a.crypto_sign_PUBLICKEYBYTES), p = s(n.signature_b64u, a.crypto_sign_BYTES), l = s(n.challenge_digest_b64u, 32), b = await m(ue(e, r).bytes());
  return r.expiresAt < o || !B(l, b) ? !1 : a.crypto_sign_verify_detached(p, b, i);
}
const dt = "ed25519-sha256-inheritance-context-v2";
async function lr(t, e) {
  await a.ready;
  const r = R(t);
  let n;
  try {
    return n = await d(
      r,
      Ge(e).bytes(),
      jt
    ), a.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function ur(t, e, r) {
  await a.ready;
  const n = await m(le(e, r).bytes()), o = await lr(t, e);
  try {
    return {
      publicKeyB64u: c(o.publicKey),
      proof: {
        v: 2,
        alg: dt,
        context_digest_b64u: c(n),
        signature_b64u: c(a.crypto_sign_detached(n, o.privateKey))
      }
    };
  } finally {
    n.fill(0), o.privateKey.fill(0);
  }
}
async function Nr(t, e, r, n) {
  if (await a.ready, !n || typeof n != "object" || Array.isArray(n))
    throw new Error("Inheritance manifest proof must be an object");
  if (U(
    n,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), n.v !== 2 || n.alg !== dt)
    throw new Error("Unsupported inheritance manifest proof profile");
  const o = s(t, a.crypto_sign_PUBLICKEYBYTES), i = s(n.signature_b64u, a.crypto_sign_BYTES), p = s(n.context_digest_b64u, 32), l = await m(le(e, r).bytes());
  return B(p, l) ? a.crypto_sign_verify_detached(i, l, o) : !1;
}
const be = 16, F = 26, dr = 4, fr = K("atlaset-transfer-code-v2"), hr = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function wr(t, e) {
  const r = new Uint8Array(t.length + e.length);
  return r.set(t), r.set(e, t.length), r;
}
function br(t) {
  return t.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function ft(t) {
  const e = wr(fr, t), r = await m(e);
  e.fill(0);
  const n = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), n.map((o) => hr[o]).join("");
}
function Er(t) {
  return t.match(/.{1,6}/g)?.join("-") ?? t;
}
async function Mr() {
  const t = crypto.getRandomValues(new Uint8Array(be));
  return ht(t);
}
async function ht(t) {
  h(t, be, "Transfer secret");
  const e = new Uint8Array(t), r = ne.encode(e);
  if (r.length !== F)
    throw e.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const n = await ft(e), o = new He(e);
  return e.fill(0), { code: Er(`${r}${n}`), secret: o };
}
async function Lr(t) {
  if (typeof t != "string" || !/^[0-9A-Za-z -]+$/.test(t))
    throw new Error("Transfer code is invalid");
  const e = br(t.replace(/[ -]/g, ""));
  if (e.length !== F + dr)
    throw new Error("Transfer code is invalid");
  const r = e.slice(0, F);
  let n;
  try {
    n = ne.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (n.length !== be || ne.encode(n) !== r || e.slice(F) !== await ft(n))
    throw n.fill(0), new Error("Transfer code is invalid");
  return new He(n);
}
function wt(t) {
  if (t.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function bt(t, e) {
  const r = rr(t);
  try {
    return await d(r, e.bytes(), De);
  } finally {
    r.fill(0);
  }
}
async function Fr(t, e, r) {
  wt(r);
  const n = await bt(e, r);
  try {
    return await x(n, t, r);
  } finally {
    n.fill(0);
  }
}
async function Vr(t, e, r) {
  wt(r);
  const n = await bt(e, r);
  try {
    return await S(n, t, r);
  } finally {
    n.fill(0);
  }
}
const Ee = "x25519-xsalsa20poly1305-sealedbox", se = 65536;
async function Wr() {
  await a.ready;
  const t = a.crypto_box_keypair(), e = {
    publicKeyB64u: c(t.publicKey),
    privateKey: new H(t.privateKey)
  };
  return t.privateKey.fill(0), e;
}
function Gr(t) {
  return new H(s(t, 32));
}
async function Ce(t) {
  await a.ready, h(t, a.crypto_box_SEEDBYTES, "Recipient key seed");
  const e = a.crypto_box_seed_keypair(t), r = {
    publicKeyB64u: c(e.publicKey),
    privateKeyB64u: c(e.privateKey)
  };
  return e.privateKey.fill(0), r;
}
function Et(t, e) {
  if (!(e instanceof Uint8Array) || e.length > se)
    throw new Error(`Sealed grant payload must not exceed ${se} bytes`);
  return Ye([
    "atlaset",
    2,
    "sealed-grant",
    c(t.bytes()),
    c(e)
  ]);
}
function gr(t, e) {
  let r;
  try {
    r = JSON.parse(je(e));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const n = s(r[3]);
  if (!B(n, t.bytes()))
    throw new Error("Sealed grant context does not match");
  const o = s(r[4]);
  if (o.length > se)
    throw new Error("Sealed grant payload is too large");
  return o;
}
async function gt(t, e, r) {
  await a.ready;
  const n = s(e, a.crypto_box_PUBLICKEYBYTES), o = a.crypto_box_seal(Et(r, t), n);
  return { v: 2, alg: Ee, ciphertext_b64u: c(o) };
}
async function ke(t, e, r, n) {
  await a.ready;
  const o = a;
  h(n, o.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const i = s(
    e,
    o.crypto_box_PUBLICKEYBYTES
  ), p = o.crypto_box_seed_keypair(n), l = new Uint8Array(p.publicKey.length + i.length);
  l.set(p.publicKey), l.set(i, p.publicKey.length);
  const b = o.crypto_generichash(o.crypto_box_NONCEBYTES, l), P = o.crypto_box_easy(
    Et(r, t),
    b,
    i,
    p.privateKey
  ), g = new Uint8Array(p.publicKey.length + P.length);
  return g.set(p.publicKey), g.set(P, p.publicKey.length), p.privateKey.fill(0), b.fill(0), l.fill(0), { v: 2, alg: Ee, ciphertext_b64u: c(g) };
}
async function _t(t, e, r, n) {
  if (await a.ready, !t || typeof t != "object" || Array.isArray(t))
    throw new Error("Sealed grant must be an object");
  if (U(
    t,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), t.v !== 2 || t.alg !== Ee)
    throw new Error("Unsupported sealed grant profile");
  const o = s(e, a.crypto_box_PUBLICKEYBYTES), i = de(r), p = s(t.ciphertext_b64u);
  try {
    const l = a.crypto_box_seal_open(p, o, i);
    if (!l)
      throw new Error("Sealed grant authentication failed");
    return gr(n, l);
  } catch (l) {
    throw l instanceof Error && l.message.includes("context") ? l : new Error("Sealed grant authentication failed");
  } finally {
    i.fill(0);
  }
}
async function Hr(t, e, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return h(t, 32, "Object encryption key"), gt(t, e, r);
}
async function Qr(t, e, r, n) {
  if (n.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const o = await _t(
    t,
    e,
    r,
    n
  );
  return h(o, 32, "Object encryption key"), o;
}
function ge(t) {
  if (t.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function _r(t) {
  return K(
    JSON.stringify({
      v: t.v,
      alg: t.alg,
      nonce_b64u: t.nonce_b64u,
      ciphertext_b64u: t.ciphertext_b64u
    })
  );
}
function Kr(t) {
  let e;
  try {
    e = JSON.parse(je(t));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protected contact packet is malformed");
  const r = e;
  if (U(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function $r(t, e, r) {
  ge(r), await a.ready;
  const n = a.randombytes_buf(32), o = R(t);
  let i;
  try {
    i = await d(n, r.bytes(), qe);
    const p = await x(i, o, r), l = await gt(
      _r(p),
      e,
      r
    );
    return {
      v: 2,
      service_complement_b64u: c(n),
      sealed_packet: l
    };
  } finally {
    n.fill(0), o.fill(0), i?.fill(0);
  }
}
async function zr(t, e, r, n) {
  ge(n);
  const o = await _t(
    t,
    e,
    r,
    n
  );
  return Kr(o);
}
async function Jr(t, e, r) {
  ge(r);
  const n = s(e, 32);
  let o, i;
  try {
    return o = await d(n, r.bytes(), qe), i = await S(o, t, r), new D(i);
  } finally {
    n.fill(0), o?.fill(0), i?.fill(0);
  }
}
function f(t, e = 0) {
  return Uint8Array.from({ length: t }, (r, n) => n + e & 255);
}
function A(t) {
  return c(new Uint8Array(32).fill(t));
}
async function Xr() {
  const t = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, e = f(32, 64), r = Ae(e), n = f(64), o = Gt(t, 7), i = Wt(t, 7), p = await d(
    n,
    o.bytes(),
    oe
  ), l = await v(
    p,
    e,
    o,
    f(24, 31)
  ), b = "a23e4567-e89b-42d3-a456-426614174000", P = f(32, 101), g = Ht(t, b), _e = await d(
    e,
    g.bytes(),
    ie
  ), Kt = await v(
    _e,
    P,
    g,
    f(24, 103)
  ), j = f(16, 11), Y = zt(t, 3), Ke = await d(
    j,
    Y.bytes(),
    ae
  ), Rt = await v(
    Ke,
    e,
    Y,
    f(24, 55)
  ), Pt = pe(j, k), Q = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: A(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: A(2),
    newPasswordEnvelopeDigestB64u: A(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: A(4)
  }, It = await yr(r, t, Q), vt = await pr(r, t), $ = f(16, 91), Re = await ht($), z = Xt(t, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: A(8),
    expiresAt: 2e9
  }), Pe = await d(
    $,
    z.bytes(),
    De
  ), Ie = K("synthetic protected contact packet"), Bt = await v(
    Pe,
    Ie,
    z,
    f(24, 79)
  ), N = Zt(t, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: b,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), O = await Ce(f(32, 17)), M = {
    deploymentId: t.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, ve = f(32, 181), J = Qt(M, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: t.ownerId,
    helperId: M.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: O.publicKeyB64u,
    relationshipEpoch: 2
  }), X = await d(
    ve,
    J.bytes(),
    Te
  ), Be = s(O.privateKeyB64u, 32), mt = await v(
    X,
    Be,
    J,
    f(24, 127)
  ), xt = c(X), C = {
    deploymentId: t.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, Z = f(32, 211), St = Ae(Z), I = await Ce(f(32, 37)), ee = $t(
    C,
    {
      ownerId: t.ownerId,
      recipientId: C.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: I.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), me = await d(
    Z,
    ee.bytes(),
    Ue
  ), xe = s(
    I.privateKeyB64u,
    32
  ), Ot = await v(
    me,
    xe,
    ee,
    f(24, 139)
  ), At = await ke(
    P,
    I.publicKeyB64u,
    N,
    f(32, 73)
  ), te = {
    manifestDigestB64u: A(10),
    objectId: b,
    objectVersion: 4,
    recipientId: C.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: I.publicKeyB64u,
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: "inheritance"
  }, Se = await ur(
    r,
    t,
    te
  ), Ct = await ke(
    P,
    O.publicKeyB64u,
    N,
    f(32, 49)
  ), kt = {
    opaqueCredentialB64u: c(i.bytes()),
    passwordRootB64u: c(o.bytes()),
    objectKeyB64u: c(g.bytes()),
    wordRootB64u: c(Y.bytes()),
    recoveryProofKeyB64u: c(We(t).bytes()),
    recoveryProofB64u: c(ue(t, Q).bytes()),
    contactTransferB64u: c(z.bytes()),
    contactRecipientKeyB64u: c(J.bytes()),
    inheritanceRecipientKeyB64u: c(ee.bytes()),
    inheritanceGrantB64u: c(N.bytes()),
    inheritanceManifestKeyB64u: c(Ge(t).bytes()),
    inheritanceManifestB64u: c(
      le(t, te).bytes()
    )
  };
  return r.dispose(), Re.secret.dispose(), p.fill(0), Ke.fill(0), Pe.fill(0), _e.fill(0), X.fill(0), Be.fill(0), St.dispose(), me.fill(0), xe.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: W,
    account: t,
    inputs: {
      rootB64u: c(e),
      opaqueExportKeyB64u: c(n),
      recoveryEntropyB64u: c(j),
      transferSecretB64u: c($),
      transferPayloadB64u: c(Ie),
      objectOekB64u: c(P),
      helperRootB64u: c(ve),
      recipientPrivateKeyB64u: O.privateKeyB64u,
      recipientPublicKeyB64u: O.publicKeyB64u,
      inheritanceRecipientRootB64u: c(Z),
      inheritanceRecipientPrivateKeyB64u: I.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: I.publicKeyB64u
    },
    contexts: kt,
    opaque: {
      identifiers: he(i),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: c(
        await d(n, o.bytes(), oe)
      ),
      envelope: l
    },
    objectKey: {
      objectId: b,
      wrappingKeyB64u: c(
        await d(e, g.bytes(), ie)
      ),
      envelope: Kt
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: Pt,
      wrappingKeyB64u: c(
        await d(j, Y.bytes(), ae)
      ),
      envelope: Rt
    },
    recoveryProof: { challenge: Q, publicKeyB64u: vt, proof: It },
    contactTransfer: { code: Re.code, envelope: Bt },
    contactRecipientKey: {
      helperAccount: M,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: t.ownerId,
      helperId: M.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: O.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: xt,
      envelope: mt
    },
    inheritanceRecipientKey: {
      recipientAccount: C,
      ownerId: t.ownerId,
      recipientId: C.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: I.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: Ot,
      grant: At
    },
    inheritanceManifestProof: {
      challenge: te,
      publicKeyB64u: Se.publicKeyB64u,
      proof: Se.proof
    },
    inheritanceGrant: { context: N.kind, sealed: Ct },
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
      "inheritance-manifest-object-recipient-key-scope-grant-relationship-or-root-epoch-substitution"
    ]
  };
}
export {
  D as AccountRootHandle,
  dt as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  ce as MAX_PROTOCOL_PLAINTEXT_BYTES,
  W as OPAQUE_CANDIDATE_PROFILE,
  ye as OPAQUE_CANDIDATE_PROFILE_ID,
  er as OpaqueExportKeyHandle,
  or as OpaqueLoginHandle,
  nr as OpaqueRegistrationHandle,
  Je as PROTOCOL_ENVELOPE_ALGORITHM,
  Ft as ProtocolContext,
  lt as RECOVERY_PROOF_ALGORITHM,
  qt as RECOVERY_PROTOCOL_VERSION,
  H as RecipientPrivateKeyHandle,
  Ee as SEALED_GRANT_ALGORITHM,
  He as TransferSecretHandle,
  Sr as createAccountRoot,
  $r as createContactPacket,
  Qt as createContactRecipientKeyContext,
  Jt as createContactRootContext,
  Xt as createContactTransferContext,
  Hr as createInheritanceGrant,
  Zt as createInheritanceGrantContext,
  le as createInheritanceManifestContext,
  Ge as createInheritanceManifestKeyContext,
  ur as createInheritanceManifestProof,
  $t as createInheritanceRecipientKeyContext,
  Ht as createObjectKeyContext,
  Wt as createOpaqueCredentialContext,
  ir as createPasswordEnvelope,
  Gt as createPasswordRootContext,
  Dr as createRecoveryKit,
  yr as createRecoveryProof,
  ue as createRecoveryProofContext,
  We as createRecoveryProofKeyContext,
  Mr as createTransferCode,
  zt as createWordRootContext,
  pr as deriveRecoveryProofPublicKey,
  xr as digestProtocolEnvelope,
  Fr as encryptContactTransfer,
  Wr as generateRecipientKeypair,
  Xr as generateRecoveryV2CandidateVectors,
  ze as importOpaqueExportKey,
  Gr as importRecipientPrivateKey,
  he as opaqueProtocolIdentifiers,
  zr as openContactContribution,
  Jr as openContactPacket,
  Tr as openContactRecipientPrivateKeyEnvelope,
  Vr as openContactTransfer,
  _t as openContextBoundGrant,
  Qr as openInheritanceGrant,
  qr as openInheritanceRecipientPrivateKeyEnvelope,
  Cr as openObjectKeyEnvelope,
  ar as openPasswordEnvelope,
  S as openProtocolEnvelope,
  jr as openRecoveryKit,
  Lr as parseTransferCode,
  Or as rewrapAccountRoot,
  gt as sealContextBoundGrant,
  x as sealProtocolEnvelope,
  mr as startOpaqueLogin,
  Br as startOpaqueRegistration,
  Nr as verifyInheritanceManifestProof,
  Yr as verifyRecoveryProof,
  kr as wrapContactRecipientPrivateKey,
  Ur as wrapInheritanceRecipientPrivateKey,
  Ar as wrapObjectKey
};
//# sourceMappingURL=index.js.map
