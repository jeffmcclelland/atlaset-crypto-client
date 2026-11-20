import { base64urlnopad as H, base32crockford as W } from "@scure/base";
import * as _ from "@serenity-kit/opaque";
import i from "libsodium-wrappers-sumo";
import { entropyToMnemonic as ee, validateMnemonic as Je, mnemonicToEntropy as Xe } from "@scure/bip39";
import { wordlist as x } from "@scure/bip39/wordlists/english.js";
const Ze = 2, te = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", j = Object.freeze({
  id: te,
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
}), $ = "atlaset/password-root-wrap/v2", z = "atlaset/object-key-wrap/v2", J = "atlaset/word-root-wrap/v2", et = "atlaset/recovery-proof/v2", he = "atlaset/server-root-wrap/v1", we = "atlaset/contact-transfer/v1", tt = new TextEncoder(), rt = new TextDecoder("utf-8", { fatal: !0 });
function v(e) {
  return tt.encode(e);
}
function Ee(e) {
  return rt.decode(e);
}
function c(e) {
  return H.encode(e);
}
function l(e, t) {
  if (typeof e != "string" || e.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = H.decode(e);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (H.encode(r) !== e)
    throw new Error("Invalid canonical base64url data");
  if (t !== void 0 && r.length !== t)
    throw new Error(`Expected ${t} decoded bytes`);
  return r;
}
function Y(e, t) {
  let r = e.length ^ t.length;
  const n = Math.max(e.length, t.length);
  for (let o = 0; o < n; o += 1)
    r |= (e[o] ?? 0) ^ (t[o] ?? 0);
  return r === 0;
}
function D(e) {
  return new Uint8Array(e);
}
function d(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== t)
    throw new Error(`${r} must be ${t} bytes`);
}
function N(e, t, r) {
  const n = Object.keys(e).sort(), o = [...t].sort();
  if (n.length !== o.length || n.some((a, s) => a !== o[s]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function be(e) {
  return v(JSON.stringify(e));
}
function I(e) {
  return Uint8Array.from(e).buffer;
}
async function K(e) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", I(e)));
}
async function p(e, t, r) {
  const n = await K(t), o = await crypto.subtle.importKey(
    "raw",
    I(e),
    "HKDF",
    !1,
    ["deriveBits"]
  ), a = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: I(n),
      info: I(v(r))
    },
    o,
    256
  );
  return new Uint8Array(a);
}
const nt = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, ot = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, ge = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class at {
  kind;
  #e;
  constructor(t, r, n) {
    if (t !== ge)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = D(n), Object.freeze(this);
  }
  bytes() {
    return D(this.#e);
  }
  equals(t) {
    return Y(this.#e, t.#e);
  }
}
function b(e, t, r) {
  return it(t), new at(
    ge,
    e,
    be([
      "atlaset",
      Ze,
      t.deploymentId,
      e,
      t.ownerId,
      t.rootEpoch,
      ...r
    ])
  );
}
function h(e, t) {
  if (typeof e != "string" || !nt.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function u(e, t) {
  if (!Number.isSafeInteger(e) || e < 0)
    throw new Error(`${t} must be a safe non-negative integer`);
}
function U(e, t) {
  try {
    l(e, 32);
  } catch {
    throw new Error(`${t} must be a canonical 32-byte base64url digest`);
  }
}
function it(e) {
  if (typeof e.deploymentId != "string" || !ot.test(e.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  h(e.ownerId, "ownerId"), u(e.rootEpoch, "rootEpoch");
}
function ct(e, t) {
  return u(t, "credentialGeneration"), b("opaque-credential", e, [
    te,
    t
  ]);
}
function st(e, t) {
  return u(t, "credentialGeneration"), b("password-root", e, [
    te,
    t
  ]);
}
function lt(e, t) {
  return h(t, "objectId"), b("object-key", e, [t]);
}
function yt(e, t) {
  return u(t, "kitEpoch"), b("word-root", e, [t]);
}
function _e(e) {
  return b("recovery-proof-key", e, []);
}
function re(e, t) {
  if (h(t.operationId, "operationId"), l(t.nonceB64u, 32), u(t.expiresAt, "expiresAt"), u(t.expectedSecurityEpoch, "expectedSecurityEpoch"), u(t.expectedRelationshipEpoch, "expectedRelationshipEpoch"), u(t.newCredentialGeneration, "newCredentialGeneration"), U(t.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), U(t.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(t.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return U(t.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), b("recovery-proof", e, [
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
function pt(e, t) {
  return h(t.relationshipId, "relationshipId"), h(t.helperId, "helperId"), h(t.helperKeyId, "helperKeyId"), u(t.relationshipEpoch, "relationshipEpoch"), b("contact-root", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch
  ]);
}
function ut(e, t) {
  return pt(e, t), h(t.requestId, "requestId"), u(t.requestEpoch, "requestEpoch"), U(t.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), u(t.expiresAt, "expiresAt"), b("contact-transfer", e, [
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
function dt(e, t) {
  return h(t.recipientId, "recipientId"), h(t.recipientKeyId, "recipientKeyId"), h(t.objectId, "objectId"), u(t.objectVersion, "objectVersion"), u(t.scopeEpoch, "scopeEpoch"), u(t.grantEpoch, "grantEpoch"), b("inheritance-grant", e, [
    t.recipientId,
    t.recipientKeyId,
    t.objectId,
    t.objectVersion,
    t.scopeEpoch,
    t.grantEpoch
  ]);
}
const S = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class L {
  #e;
  constructor(t, r, n) {
    d(t, r, n), this.#e = D(t);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [S](t) {
    if (!this.#e)
      throw new Error(`${t} has been disposed`);
    return D(this.#e);
  }
}
class O extends L {
  constructor(t) {
    super(t, 32, "Account root");
  }
}
class ft extends L {
  constructor(t) {
    super(t, 64, "OPAQUE export key");
  }
}
class ve extends L {
  constructor(t) {
    super(t, 16, "Transfer secret");
  }
}
class Pe extends L {
  constructor(t) {
    super(t, 32, "Recipient private key");
  }
}
function A(e) {
  return e[S]("Account root");
}
function ht(e) {
  return e[S]("OPAQUE export key");
}
function wt(e) {
  return e[S]("Transfer secret");
}
function Et(e) {
  return e[S]("Recipient private key");
}
const fe = 1024;
function Re(e) {
  if (typeof e != "string" || v(e).length === 0)
    throw new Error("Password must not be empty");
  if (v(e).length > fe)
    throw new Error(`Password must not exceed ${fe} UTF-8 bytes`);
}
function ne(e) {
  if (e.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function E(e, t, r) {
  try {
    l(e, t);
  } catch {
    throw new Error(`${r} is not a canonical ${t}-byte OPAQUE message`);
  }
}
function me(e, t) {
  if (E(e, 32, "OPAQUE server static public key"), t !== void 0) {
    const r = l(e, 32), n = l(t, 32);
    if (!Y(r, n))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function oe(e) {
  ne(e);
  const t = c(e.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", t]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", t])
  };
}
function xe(e) {
  return new ft(
    l(e, j.exportKey.bytes)
  );
}
class bt {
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
    const n = this.#e, o = this.#t;
    E(t, 64, "OPAQUE registration response"), await _.ready;
    try {
      const a = _.client.finishRegistration({
        password: n,
        clientRegistrationState: o,
        registrationResponse: t,
        identifiers: oe(this.#r),
        keyStretching: j.keyStretching
      });
      return E(a.registrationRecord, 192, "OPAQUE registration record"), me(a.serverStaticPublicKey, r), {
        registrationRecord: a.registrationRecord,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: xe(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Mt(e, t) {
  Re(e), ne(t), await _.ready;
  const r = _.client.startRegistration({ password: e });
  return E(r.registrationRequest, 32, "OPAQUE registration request"), E(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new bt(e, r.clientRegistrationState, t)
  };
}
class gt {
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
    const n = this.#e, o = this.#t;
    E(t, 320, "OPAQUE login response"), await _.ready;
    try {
      const a = _.client.finishLogin({
        password: n,
        clientLoginState: o,
        loginResponse: t,
        identifiers: oe(this.#r),
        keyStretching: j.keyStretching
      });
      if (!a)
        throw new Error("OPAQUE authentication failed");
      return E(a.finishLoginRequest, 64, "OPAQUE login finalization"), me(a.serverStaticPublicKey, r), {
        finishLoginRequest: a.finishLoginRequest,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: xe(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Ft(e, t) {
  Re(e), ne(t), await _.ready;
  const r = _.client.startLogin({ password: e });
  return E(r.startLoginRequest, 96, "OPAQUE login request"), E(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new gt(e, r.clientLoginState, t)
  };
}
const Ke = "xchacha20poly1305-ietf", X = 1048576;
function Se(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protocol envelope must be an object");
  if (N(
    e,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), e.v !== 2 || e.alg !== Ke)
    throw new Error("Unsupported protocol envelope profile");
  const r = l(
    e.nonce_b64u,
    t.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), n = l(e.ciphertext_b64u);
  if (n.length < t.crypto_aead_xchacha20poly1305_ietf_ABYTES || n.length > X + t.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: n };
}
async function B(e, t, r) {
  await i.ready;
  const n = i.randombytes_buf(i.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return m(e, t, r, n);
}
async function m(e, t, r, n) {
  await i.ready;
  const o = i;
  if (d(e, o.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), d(n, o.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(t instanceof Uint8Array) || t.length > X)
    throw new Error(`Protocol plaintext must not exceed ${X} bytes`);
  const a = o.crypto_aead_xchacha20poly1305_ietf_encrypt(
    t,
    r.bytes(),
    null,
    n,
    e
  );
  return {
    v: 2,
    alg: Ke,
    nonce_b64u: c(n),
    ciphertext_b64u: c(a)
  };
}
async function C(e, t, r) {
  await i.ready;
  const n = i;
  d(e, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: o, ciphertext: a } = Se(t, n);
  try {
    return n.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      a,
      r.bytes(),
      o,
      e
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function Gt(e) {
  await i.ready, Se(e, i);
  const t = JSON.stringify({
    v: e.v,
    alg: e.alg,
    nonce_b64u: e.nonce_b64u,
    ciphertext_b64u: e.ciphertext_b64u
  });
  return c(await K(v(t)));
}
function Oe(e) {
  if (e.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function Ae(e, t) {
  const r = ht(e);
  try {
    return await p(r, t.bytes(), $);
  } finally {
    r.fill(0);
  }
}
async function Qt() {
  return await i.ready, new O(i.randombytes_buf(32));
}
function _t(e) {
  return new O(e);
}
async function vt(e, t, r) {
  Oe(r);
  const n = await Ae(t, r), o = A(e);
  try {
    return await B(n, o, r);
  } finally {
    n.fill(0), o.fill(0);
  }
}
async function Pt(e, t, r) {
  Oe(r);
  const n = await Ae(t, r);
  let o;
  try {
    return o = await C(n, e, r), new O(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function Vt(e, t, r, n, o) {
  const a = await Pt(e, t, r);
  try {
    return await vt(a, n, o);
  } finally {
    a.dispose();
  }
}
function Be(e) {
  if (e.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Ce(e, t) {
  const r = A(e);
  try {
    return await p(r, t.bytes(), z);
  } finally {
    r.fill(0);
  }
}
async function Ht(e, t, r) {
  Be(r), d(t, 32, "Object encryption key");
  const n = await Ce(e, r);
  try {
    return await B(n, t, r);
  } finally {
    n.fill(0);
  }
}
async function Wt(e, t, r) {
  Be(r);
  const n = await Ce(e, r);
  let o;
  try {
    return o = await C(n, t, r), d(o, 32, "Object encryption key"), o;
  } catch (a) {
    throw o?.fill(0), a;
  } finally {
    n.fill(0);
  }
}
const ae = 16;
function ke(e) {
  if (e.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function Rt(e) {
  if (typeof e != "string" || !Je(e, x))
    throw new Error("Recovery phrase is invalid");
  let t;
  try {
    t = new Uint8Array(Xe(e, x));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (t.length !== ae || ee(t, x) !== e)
    throw t.fill(0), new Error("Recovery phrase is invalid");
  return t;
}
async function Te(e, t) {
  return p(e, t.bytes(), J);
}
async function $t(e, t) {
  const r = crypto.getRandomValues(new Uint8Array(ae));
  return mt(e, t, r);
}
async function mt(e, t, r) {
  ke(t), d(r, ae, "Recovery entropy");
  const n = new Uint8Array(r), o = A(e);
  let a;
  try {
    const s = ee(n, x);
    return a = await Te(n, t), {
      phrase: s,
      envelope: await B(a, o, t)
    };
  } finally {
    n.fill(0), o.fill(0), a?.fill(0);
  }
}
async function zt(e, t, r) {
  ke(r);
  const n = Rt(e);
  let o, a;
  try {
    return o = await Te(n, r), a = await C(o, t, r), new O(a);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    n.fill(0), o?.fill(0), a?.fill(0);
  }
}
const Ie = "ed25519-sha256-context-v2";
async function Ue(e, t) {
  await i.ready;
  const r = A(e);
  let n;
  try {
    return n = await p(
      r,
      _e(t).bytes(),
      et
    ), i.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function xt(e, t) {
  const r = await Ue(e, t);
  try {
    return c(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function Kt(e, t, r) {
  await i.ready;
  const n = re(t, r), o = await K(n.bytes()), a = await Ue(e, t);
  try {
    return {
      v: 2,
      alg: Ie,
      challenge_digest_b64u: c(o),
      signature_b64u: c(i.crypto_sign_detached(o, a.privateKey))
    };
  } finally {
    o.fill(0), a.privateKey.fill(0);
  }
}
async function Jt(e, t, r, n, o) {
  if (await i.ready, !Number.isSafeInteger(o) || o < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!n || typeof n != "object" || Array.isArray(n))
    throw new Error("Recovery proof must be an object");
  if (N(
    n,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), n.v !== 2 || n.alg !== Ie)
    throw new Error("Unsupported recovery proof profile");
  const a = l(e, i.crypto_sign_PUBLICKEYBYTES), s = l(n.signature_b64u, i.crypto_sign_BYTES), y = l(n.challenge_digest_b64u, 32), w = await K(re(t, r).bytes());
  return r.expiresAt < o || !Y(y, w) ? !1 : i.crypto_sign_verify_detached(s, w, a);
}
const ie = 16, q = 26, St = 4, Ot = v("atlaset-transfer-code-v2"), At = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function Bt(e, t) {
  const r = new Uint8Array(e.length + t.length);
  return r.set(e), r.set(t, e.length), r;
}
function Ct(e) {
  return e.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function qe(e) {
  const t = Bt(Ot, e), r = await K(t);
  t.fill(0);
  const n = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), n.map((o) => At[o]).join("");
}
function kt(e) {
  return e.match(/.{1,6}/g)?.join("-") ?? e;
}
async function Xt() {
  const e = crypto.getRandomValues(new Uint8Array(ie));
  return De(e);
}
async function De(e) {
  d(e, ie, "Transfer secret");
  const t = new Uint8Array(e), r = W.encode(t);
  if (r.length !== q)
    throw t.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const n = await qe(t), o = new ve(t);
  return t.fill(0), { code: kt(`${r}${n}`), secret: o };
}
async function Zt(e) {
  if (typeof e != "string" || !/^[0-9A-Za-z -]+$/.test(e))
    throw new Error("Transfer code is invalid");
  const t = Ct(e.replace(/[ -]/g, ""));
  if (t.length !== q + St)
    throw new Error("Transfer code is invalid");
  const r = t.slice(0, q);
  let n;
  try {
    n = W.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (n.length !== ie || W.encode(n) !== r || t.slice(q) !== await qe(n))
    throw n.fill(0), new Error("Transfer code is invalid");
  return new ve(n);
}
function je(e) {
  if (e.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function Ye(e, t) {
  const r = wt(e);
  try {
    return await p(r, t.bytes(), we);
  } finally {
    r.fill(0);
  }
}
async function er(e, t, r) {
  je(r);
  const n = await Ye(t, r);
  try {
    return await B(n, e, r);
  } finally {
    n.fill(0);
  }
}
async function tr(e, t, r) {
  je(r);
  const n = await Ye(t, r);
  try {
    return await C(n, e, r);
  } finally {
    n.fill(0);
  }
}
const ce = "x25519-xsalsa20poly1305-sealedbox", Z = 65536;
async function rr() {
  await i.ready;
  const e = i.crypto_box_keypair(), t = {
    publicKeyB64u: c(e.publicKey),
    privateKey: new Pe(e.privateKey)
  };
  return e.privateKey.fill(0), t;
}
function nr(e) {
  return new Pe(l(e, 32));
}
async function Tt(e) {
  await i.ready, d(e, i.crypto_box_SEEDBYTES, "Recipient key seed");
  const t = i.crypto_box_seed_keypair(e), r = {
    publicKeyB64u: c(t.publicKey),
    privateKeyB64u: c(t.privateKey)
  };
  return t.privateKey.fill(0), r;
}
function Ne(e, t) {
  if (!(t instanceof Uint8Array) || t.length > Z)
    throw new Error(`Sealed grant payload must not exceed ${Z} bytes`);
  return be([
    "atlaset",
    2,
    "sealed-grant",
    c(e.bytes()),
    c(t)
  ]);
}
function It(e, t) {
  let r;
  try {
    r = JSON.parse(Ee(t));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const n = l(r[3]);
  if (!Y(n, e.bytes()))
    throw new Error("Sealed grant context does not match");
  const o = l(r[4]);
  if (o.length > Z)
    throw new Error("Sealed grant payload is too large");
  return o;
}
async function Le(e, t, r) {
  await i.ready;
  const n = l(t, i.crypto_box_PUBLICKEYBYTES), o = i.crypto_box_seal(Ne(r, e), n);
  return { v: 2, alg: ce, ciphertext_b64u: c(o) };
}
async function Ut(e, t, r, n) {
  await i.ready;
  const o = i;
  d(n, o.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const a = l(
    t,
    o.crypto_box_PUBLICKEYBYTES
  ), s = o.crypto_box_seed_keypair(n), y = new Uint8Array(s.publicKey.length + a.length);
  y.set(s.publicKey), y.set(a, s.publicKey.length);
  const w = o.crypto_generichash(o.crypto_box_NONCEBYTES, y), P = o.crypto_box_easy(
    Ne(r, e),
    w,
    a,
    s.privateKey
  ), g = new Uint8Array(s.publicKey.length + P.length);
  return g.set(s.publicKey), g.set(P, s.publicKey.length), s.privateKey.fill(0), w.fill(0), y.fill(0), { v: 2, alg: ce, ciphertext_b64u: c(g) };
}
async function Me(e, t, r, n) {
  if (await i.ready, !e || typeof e != "object" || Array.isArray(e))
    throw new Error("Sealed grant must be an object");
  if (N(
    e,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), e.v !== 2 || e.alg !== ce)
    throw new Error("Unsupported sealed grant profile");
  const o = l(t, i.crypto_box_PUBLICKEYBYTES), a = Et(r), s = l(e.ciphertext_b64u);
  try {
    const y = i.crypto_box_seal_open(s, o, a);
    if (!y)
      throw new Error("Sealed grant authentication failed");
    return It(n, y);
  } catch (y) {
    throw y instanceof Error && y.message.includes("context") ? y : new Error("Sealed grant authentication failed");
  } finally {
    a.fill(0);
  }
}
async function or(e, t, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return d(e, 32, "Object encryption key"), Le(e, t, r);
}
async function ar(e, t, r, n) {
  if (n.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const o = await Me(
    e,
    t,
    r,
    n
  );
  return d(o, 32, "Object encryption key"), o;
}
function se(e) {
  if (e.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function qt(e) {
  return v(
    JSON.stringify({
      v: e.v,
      alg: e.alg,
      nonce_b64u: e.nonce_b64u,
      ciphertext_b64u: e.ciphertext_b64u
    })
  );
}
function Dt(e) {
  let t;
  try {
    t = JSON.parse(Ee(e));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protected contact packet is malformed");
  const r = t;
  if (N(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function ir(e, t, r) {
  se(r), await i.ready;
  const n = i.randombytes_buf(32), o = A(e);
  let a;
  try {
    a = await p(n, r.bytes(), he);
    const s = await B(a, o, r), y = await Le(
      qt(s),
      t,
      r
    );
    return {
      v: 2,
      service_complement_b64u: c(n),
      sealed_packet: y
    };
  } finally {
    n.fill(0), o.fill(0), a?.fill(0);
  }
}
async function cr(e, t, r, n) {
  se(n);
  const o = await Me(
    e,
    t,
    r,
    n
  );
  return Dt(o);
}
async function sr(e, t, r) {
  se(r);
  const n = l(t, 32);
  let o, a;
  try {
    return o = await p(n, r.bytes(), he), a = await C(o, e, r), new O(a);
  } finally {
    n.fill(0), o?.fill(0), a?.fill(0);
  }
}
function f(e, t = 0) {
  return Uint8Array.from({ length: e }, (r, n) => n + t & 255);
}
function R(e) {
  return c(new Uint8Array(32).fill(e));
}
async function lr() {
  const e = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, t = f(32, 64), r = _t(t), n = f(64), o = st(e, 7), a = ct(e, 7), s = await p(
    n,
    o.bytes(),
    $
  ), y = await m(
    s,
    t,
    o,
    f(24, 31)
  ), w = "a23e4567-e89b-42d3-a456-426614174000", P = f(32, 101), g = lt(e, w), le = await p(
    t,
    g.bytes(),
    z
  ), Fe = await m(
    le,
    P,
    g,
    f(24, 103)
  ), k = f(16, 11), T = yt(e, 3), ye = await p(
    k,
    T.bytes(),
    J
  ), Ge = await m(
    ye,
    t,
    T,
    f(24, 55)
  ), Qe = ee(k, x), M = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: R(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: R(2),
    newPasswordEnvelopeDigestB64u: R(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: R(4)
  }, Ve = await Kt(r, e, M), He = await xt(r, e), F = f(16, 91), pe = await De(F), G = ut(e, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: R(8),
    expiresAt: 2e9
  }), ue = await p(
    F,
    G.bytes(),
    we
  ), de = v("synthetic protected contact packet"), We = await m(
    ue,
    de,
    G,
    f(24, 79)
  ), Q = dt(e, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: w,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), V = await Tt(f(32, 17)), $e = await Ut(
    P,
    V.publicKeyB64u,
    Q,
    f(32, 49)
  ), ze = {
    opaqueCredentialB64u: c(a.bytes()),
    passwordRootB64u: c(o.bytes()),
    objectKeyB64u: c(g.bytes()),
    wordRootB64u: c(T.bytes()),
    recoveryProofKeyB64u: c(_e(e).bytes()),
    recoveryProofB64u: c(re(e, M).bytes()),
    contactTransferB64u: c(G.bytes()),
    inheritanceGrantB64u: c(Q.bytes())
  };
  return r.dispose(), pe.secret.dispose(), s.fill(0), ye.fill(0), ue.fill(0), le.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: j,
    account: e,
    inputs: {
      rootB64u: c(t),
      opaqueExportKeyB64u: c(n),
      recoveryEntropyB64u: c(k),
      transferSecretB64u: c(F),
      transferPayloadB64u: c(de),
      objectOekB64u: c(P),
      recipientPrivateKeyB64u: V.privateKeyB64u,
      recipientPublicKeyB64u: V.publicKeyB64u
    },
    contexts: ze,
    opaque: {
      identifiers: oe(a),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: c(
        await p(n, o.bytes(), $)
      ),
      envelope: y
    },
    objectKey: {
      objectId: w,
      wrappingKeyB64u: c(
        await p(t, g.bytes(), z)
      ),
      envelope: Fe
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: Qe,
      wrappingKeyB64u: c(
        await p(k, T.bytes(), J)
      ),
      envelope: Ge
    },
    recoveryProof: { challenge: M, publicKeyB64u: He, proof: Ve },
    contactTransfer: { code: pe.code, envelope: We },
    inheritanceGrant: { context: Q.kind, sealed: $e },
    requiredNegativeCases: [
      "unknown-profile",
      "credential-generation-downgrade",
      "wrong-purpose-context",
      "noncanonical-base64url",
      "malformed-or-extra-envelope-fields",
      "invalid-bip39-checksum",
      "invalid-transfer-checksum-or-padding",
      "recovery-mutation-substitution",
      "recipient-or-grant-context-substitution"
    ]
  };
}
export {
  O as AccountRootHandle,
  X as MAX_PROTOCOL_PLAINTEXT_BYTES,
  j as OPAQUE_CANDIDATE_PROFILE,
  te as OPAQUE_CANDIDATE_PROFILE_ID,
  ft as OpaqueExportKeyHandle,
  gt as OpaqueLoginHandle,
  bt as OpaqueRegistrationHandle,
  Ke as PROTOCOL_ENVELOPE_ALGORITHM,
  at as ProtocolContext,
  Ie as RECOVERY_PROOF_ALGORITHM,
  Ze as RECOVERY_PROTOCOL_VERSION,
  Pe as RecipientPrivateKeyHandle,
  ce as SEALED_GRANT_ALGORITHM,
  ve as TransferSecretHandle,
  Qt as createAccountRoot,
  ir as createContactPacket,
  pt as createContactRootContext,
  ut as createContactTransferContext,
  or as createInheritanceGrant,
  dt as createInheritanceGrantContext,
  lt as createObjectKeyContext,
  ct as createOpaqueCredentialContext,
  vt as createPasswordEnvelope,
  st as createPasswordRootContext,
  $t as createRecoveryKit,
  Kt as createRecoveryProof,
  re as createRecoveryProofContext,
  _e as createRecoveryProofKeyContext,
  Xt as createTransferCode,
  yt as createWordRootContext,
  xt as deriveRecoveryProofPublicKey,
  Gt as digestProtocolEnvelope,
  er as encryptContactTransfer,
  rr as generateRecipientKeypair,
  lr as generateRecoveryV2CandidateVectors,
  xe as importOpaqueExportKey,
  nr as importRecipientPrivateKey,
  oe as opaqueProtocolIdentifiers,
  cr as openContactContribution,
  sr as openContactPacket,
  tr as openContactTransfer,
  Me as openContextBoundGrant,
  ar as openInheritanceGrant,
  Wt as openObjectKeyEnvelope,
  Pt as openPasswordEnvelope,
  C as openProtocolEnvelope,
  zt as openRecoveryKit,
  Zt as parseTransferCode,
  Vt as rewrapAccountRoot,
  Le as sealContextBoundGrant,
  B as sealProtocolEnvelope,
  Ft as startOpaqueLogin,
  Mt as startOpaqueRegistration,
  Jt as verifyRecoveryProof,
  Ht as wrapObjectKey
};
//# sourceMappingURL=index.js.map
