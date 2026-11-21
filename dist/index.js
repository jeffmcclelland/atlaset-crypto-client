import { base64urlnopad as z, base32crockford as J } from "@scure/base";
import * as _ from "@serenity-kit/opaque";
import i from "libsodium-wrappers-sumo";
import { entropyToMnemonic as ne, validateMnemonic as pt, mnemonicToEntropy as ut } from "@scure/bip39";
import { wordlist as O } from "@scure/bip39/wordlists/english.js";
const dt = 2, oe = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", L = Object.freeze({
  id: oe,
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
}), X = "atlaset/password-root-wrap/v2", Z = "atlaset/object-key-wrap/v2", Ke = "atlaset/contact-recipient-key-wrap/v2", ee = "atlaset/word-root-wrap/v2", ft = "atlaset/recovery-proof/v2", ve = "atlaset/server-root-wrap/v1", Pe = "atlaset/contact-transfer/v1", ht = new TextEncoder(), wt = new TextDecoder("utf-8", { fatal: !0 });
function K(t) {
  return ht.encode(t);
}
function Re(t) {
  return wt.decode(t);
}
function c(t) {
  return z.encode(t);
}
function s(t, e) {
  if (typeof t != "string" || t.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = z.decode(t);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (z.encode(r) !== t)
    throw new Error("Invalid canonical base64url data");
  if (e !== void 0 && r.length !== e)
    throw new Error(`Expected ${e} decoded bytes`);
  return r;
}
function A(t, e) {
  let r = t.length ^ e.length;
  const n = Math.max(t.length, e.length);
  for (let o = 0; o < n; o += 1)
    r |= (t[o] ?? 0) ^ (e[o] ?? 0);
  return r === 0;
}
function N(t) {
  return new Uint8Array(t);
}
function h(t, e, r) {
  if (!(t instanceof Uint8Array) || t.length !== e)
    throw new Error(`${r} must be ${e} bytes`);
}
function M(t, e, r) {
  const n = Object.keys(t).sort(), o = [...e].sort();
  if (n.length !== o.length || n.some((a, l) => a !== o[l]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function me(t) {
  return K(JSON.stringify(t));
}
function D(t) {
  return Uint8Array.from(t).buffer;
}
async function I(t) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", D(t)));
}
async function p(t, e, r) {
  const n = await I(e), o = await crypto.subtle.importKey(
    "raw",
    D(t),
    "HKDF",
    !1,
    ["deriveBits"]
  ), a = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: D(n),
      info: D(K(r))
    },
    o,
    256
  );
  return new Uint8Array(a);
}
const Et = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, bt = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, xe = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class gt {
  kind;
  #e;
  constructor(e, r, n) {
    if (e !== xe)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = N(n), Object.freeze(this);
  }
  bytes() {
    return N(this.#e);
  }
  equals(e) {
    return A(this.#e, e.#e);
  }
}
function w(t, e, r) {
  return _t(e), new gt(
    xe,
    t,
    me([
      "atlaset",
      dt,
      e.deploymentId,
      t,
      e.ownerId,
      e.rootEpoch,
      ...r
    ])
  );
}
function d(t, e) {
  if (typeof t != "string" || !Et.test(t))
    throw new Error(`${e} must be a canonical lowercase UUID`);
}
function u(t, e) {
  if (!Number.isSafeInteger(t) || t < 0)
    throw new Error(`${e} must be a safe non-negative integer`);
}
function j(t, e) {
  try {
    s(t, 32);
  } catch {
    throw new Error(`${e} must be a canonical 32-byte base64url digest`);
  }
}
function _t(t) {
  if (typeof t.deploymentId != "string" || !bt.test(t.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  d(t.ownerId, "ownerId"), u(t.rootEpoch, "rootEpoch");
}
function Kt(t, e) {
  return u(e, "credentialGeneration"), w("opaque-credential", t, [
    oe,
    e
  ]);
}
function vt(t, e) {
  return u(e, "credentialGeneration"), w("password-root", t, [
    oe,
    e
  ]);
}
function Pt(t, e) {
  return d(e, "objectId"), w("object-key", t, [e]);
}
const Be = /* @__PURE__ */ new WeakMap();
function Rt(t, e) {
  if (d(e.relationshipId, "relationshipId"), d(e.ownerId, "ownerId"), d(e.helperId, "helperId"), d(e.helperKeyId, "helperKeyId"), s(e.helperPublicKeyB64u, 32), u(e.relationshipEpoch, "relationshipEpoch"), t.ownerId !== e.helperId)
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
  return Be.set(r, e.helperPublicKeyB64u), r;
}
function Se(t) {
  const e = Be.get(t);
  if (!e)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return e;
}
function mt(t, e) {
  return u(e, "kitEpoch"), w("word-root", t, [e]);
}
function Oe(t) {
  return w("recovery-proof-key", t, []);
}
function ae(t, e) {
  if (d(e.operationId, "operationId"), s(e.nonceB64u, 32), u(e.expiresAt, "expiresAt"), u(e.expectedSecurityEpoch, "expectedSecurityEpoch"), u(e.expectedRelationshipEpoch, "expectedRelationshipEpoch"), u(e.newCredentialGeneration, "newCredentialGeneration"), j(e.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), j(e.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(e.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return j(e.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), w("recovery-proof", t, [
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
function xt(t, e) {
  return d(e.relationshipId, "relationshipId"), d(e.helperId, "helperId"), d(e.helperKeyId, "helperKeyId"), u(e.relationshipEpoch, "relationshipEpoch"), w("contact-root", t, [
    e.relationshipId,
    e.helperId,
    e.helperKeyId,
    e.relationshipEpoch
  ]);
}
function Bt(t, e) {
  return xt(t, e), d(e.requestId, "requestId"), u(e.requestEpoch, "requestEpoch"), j(e.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), u(e.expiresAt, "expiresAt"), w("contact-transfer", t, [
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
function St(t, e) {
  return d(e.recipientId, "recipientId"), d(e.recipientKeyId, "recipientKeyId"), d(e.objectId, "objectId"), u(e.objectVersion, "objectVersion"), u(e.scopeEpoch, "scopeEpoch"), u(e.grantEpoch, "grantEpoch"), w("inheritance-grant", t, [
    e.recipientId,
    e.recipientKeyId,
    e.objectId,
    e.objectVersion,
    e.scopeEpoch,
    e.grantEpoch
  ]);
}
const C = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class F {
  #e;
  constructor(e, r, n) {
    h(e, r, n), this.#e = N(e);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [C](e) {
    if (!this.#e)
      throw new Error(`${e} has been disposed`);
    return N(this.#e);
  }
}
class k extends F {
  constructor(e) {
    super(e, 32, "Account root");
  }
}
class Ot extends F {
  constructor(e) {
    super(e, 64, "OPAQUE export key");
  }
}
class Ae extends F {
  constructor(e) {
    super(e, 16, "Transfer secret");
  }
}
class ie extends F {
  constructor(e) {
    super(e, 32, "Recipient private key");
  }
}
function m(t) {
  return t[C]("Account root");
}
function At(t) {
  return t[C]("OPAQUE export key");
}
function It(t) {
  return t[C]("Transfer secret");
}
function Ie(t) {
  return t[C]("Recipient private key");
}
const _e = 1024;
function Ce(t) {
  if (typeof t != "string" || K(t).length === 0)
    throw new Error("Password must not be empty");
  if (K(t).length > _e)
    throw new Error(`Password must not exceed ${_e} UTF-8 bytes`);
}
function ce(t) {
  if (t.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function b(t, e, r) {
  try {
    s(t, e);
  } catch {
    throw new Error(`${r} is not a canonical ${e}-byte OPAQUE message`);
  }
}
function ke(t, e) {
  if (b(t, 32, "OPAQUE server static public key"), e !== void 0) {
    const r = s(t, 32), n = s(e, 32);
    if (!A(r, n))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function se(t) {
  ce(t);
  const e = c(t.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", e]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", e])
  };
}
function Te(t) {
  return new Ot(
    s(t, L.exportKey.bytes)
  );
}
class Ct {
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
    b(e, 64, "OPAQUE registration response"), await _.ready;
    try {
      const a = _.client.finishRegistration({
        password: n,
        clientRegistrationState: o,
        registrationResponse: e,
        identifiers: se(this.#r),
        keyStretching: L.keyStretching
      });
      return b(a.registrationRecord, 192, "OPAQUE registration record"), ke(a.serverStaticPublicKey, r), {
        registrationRecord: a.registrationRecord,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: Te(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function rr(t, e) {
  Ce(t), ce(e), await _.ready;
  const r = _.client.startRegistration({ password: t });
  return b(r.registrationRequest, 32, "OPAQUE registration request"), b(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new Ct(t, r.clientRegistrationState, e)
  };
}
class kt {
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
    b(e, 320, "OPAQUE login response"), await _.ready;
    try {
      const a = _.client.finishLogin({
        password: n,
        clientLoginState: o,
        loginResponse: e,
        identifiers: se(this.#r),
        keyStretching: L.keyStretching
      });
      if (!a)
        throw new Error("OPAQUE authentication failed");
      return b(a.finishLoginRequest, 64, "OPAQUE login finalization"), ke(a.serverStaticPublicKey, r), {
        finishLoginRequest: a.finishLoginRequest,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: Te(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function nr(t, e) {
  Ce(t), ce(e), await _.ready;
  const r = _.client.startLogin({ password: t });
  return b(r.startLoginRequest, 96, "OPAQUE login request"), b(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new kt(t, r.clientLoginState, e)
  };
}
const Ue = "xchacha20poly1305-ietf", te = 1048576;
function qe(t, e) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protocol envelope must be an object");
  if (M(
    t,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), t.v !== 2 || t.alg !== Ue)
    throw new Error("Unsupported protocol envelope profile");
  const r = s(
    t.nonce_b64u,
    e.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), n = s(t.ciphertext_b64u);
  if (n.length < e.crypto_aead_xchacha20poly1305_ietf_ABYTES || n.length > te + e.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: n };
}
async function x(t, e, r) {
  await i.ready;
  const n = i.randombytes_buf(i.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return R(t, e, r, n);
}
async function R(t, e, r, n) {
  await i.ready;
  const o = i;
  if (h(t, o.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), h(n, o.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(e instanceof Uint8Array) || e.length > te)
    throw new Error(`Protocol plaintext must not exceed ${te} bytes`);
  const a = o.crypto_aead_xchacha20poly1305_ietf_encrypt(
    e,
    r.bytes(),
    null,
    n,
    t
  );
  return {
    v: 2,
    alg: Ue,
    nonce_b64u: c(n),
    ciphertext_b64u: c(a)
  };
}
async function B(t, e, r) {
  await i.ready;
  const n = i;
  h(t, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: o, ciphertext: a } = qe(e, n);
  try {
    return n.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      a,
      r.bytes(),
      o,
      t
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function or(t) {
  await i.ready, qe(t, i);
  const e = JSON.stringify({
    v: t.v,
    alg: t.alg,
    nonce_b64u: t.nonce_b64u,
    ciphertext_b64u: t.ciphertext_b64u
  });
  return c(await I(K(e)));
}
function De(t) {
  if (t.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function je(t, e) {
  const r = At(t);
  try {
    return await p(r, e.bytes(), X);
  } finally {
    r.fill(0);
  }
}
async function ar() {
  return await i.ready, new k(i.randombytes_buf(32));
}
function Tt(t) {
  return new k(t);
}
async function Ut(t, e, r) {
  De(r);
  const n = await je(e, r), o = m(t);
  try {
    return await x(n, o, r);
  } finally {
    n.fill(0), o.fill(0);
  }
}
async function qt(t, e, r) {
  De(r);
  const n = await je(e, r);
  let o;
  try {
    return o = await B(n, t, r), new k(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function ir(t, e, r, n, o) {
  const a = await qt(t, e, r);
  try {
    return await Ut(a, n, o);
  } finally {
    a.dispose();
  }
}
function Ye(t) {
  if (t.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Ne(t, e) {
  const r = m(t);
  try {
    return await p(r, e.bytes(), Z);
  } finally {
    r.fill(0);
  }
}
async function cr(t, e, r) {
  Ye(r), h(e, 32, "Object encryption key");
  const n = await Ne(t, r);
  try {
    return await x(n, e, r);
  } finally {
    n.fill(0);
  }
}
async function sr(t, e, r) {
  Ye(r);
  const n = await Ne(t, r);
  let o;
  try {
    return o = await B(n, e, r), h(o, 32, "Object encryption key"), o;
  } catch (a) {
    throw o?.fill(0), a;
  } finally {
    n.fill(0);
  }
}
function Le(t) {
  if (t.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  Se(t);
}
async function Me(t, e) {
  const r = m(t);
  try {
    return await p(r, e.bytes(), Ke);
  } finally {
    r.fill(0);
  }
}
async function Fe(t, e) {
  await i.ready, h(t, i.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = i.crypto_scalarmult_base(t), n = s(
    Se(e),
    i.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!A(r, n))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), n.fill(0);
  }
}
async function lr(t, e, r) {
  Le(r);
  const n = Ie(e);
  let o;
  try {
    return await Fe(n, r), o = await Me(t, r), await x(o, n, r);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function yr(t, e, r) {
  Le(r);
  const n = await Me(t, r);
  let o;
  try {
    return o = await B(n, e, r), await Fe(o, r), new ie(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
const le = 16;
function Ge(t) {
  if (t.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function Dt(t) {
  if (typeof t != "string" || !pt(t, O))
    throw new Error("Recovery phrase is invalid");
  let e;
  try {
    e = new Uint8Array(ut(t, O));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (e.length !== le || ne(e, O) !== t)
    throw e.fill(0), new Error("Recovery phrase is invalid");
  return e;
}
async function We(t, e) {
  return p(t, e.bytes(), ee);
}
async function pr(t, e) {
  const r = crypto.getRandomValues(new Uint8Array(le));
  return jt(t, e, r);
}
async function jt(t, e, r) {
  Ge(e), h(r, le, "Recovery entropy");
  const n = new Uint8Array(r), o = m(t);
  let a;
  try {
    const l = ne(n, O);
    return a = await We(n, e), {
      phrase: l,
      envelope: await x(a, o, e)
    };
  } finally {
    n.fill(0), o.fill(0), a?.fill(0);
  }
}
async function ur(t, e, r) {
  Ge(r);
  const n = Dt(t);
  let o, a;
  try {
    return o = await We(n, r), a = await B(o, e, r), new k(a);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    n.fill(0), o?.fill(0), a?.fill(0);
  }
}
const Qe = "ed25519-sha256-context-v2";
async function Ve(t, e) {
  await i.ready;
  const r = m(t);
  let n;
  try {
    return n = await p(
      r,
      Oe(e).bytes(),
      ft
    ), i.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function Yt(t, e) {
  const r = await Ve(t, e);
  try {
    return c(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function Nt(t, e, r) {
  await i.ready;
  const n = ae(e, r), o = await I(n.bytes()), a = await Ve(t, e);
  try {
    return {
      v: 2,
      alg: Qe,
      challenge_digest_b64u: c(o),
      signature_b64u: c(i.crypto_sign_detached(o, a.privateKey))
    };
  } finally {
    o.fill(0), a.privateKey.fill(0);
  }
}
async function dr(t, e, r, n, o) {
  if (await i.ready, !Number.isSafeInteger(o) || o < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!n || typeof n != "object" || Array.isArray(n))
    throw new Error("Recovery proof must be an object");
  if (M(
    n,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), n.v !== 2 || n.alg !== Qe)
    throw new Error("Unsupported recovery proof profile");
  const a = s(t, i.crypto_sign_PUBLICKEYBYTES), l = s(n.signature_b64u, i.crypto_sign_BYTES), y = s(n.challenge_digest_b64u, 32), E = await I(ae(e, r).bytes());
  return r.expiresAt < o || !A(y, E) ? !1 : i.crypto_sign_verify_detached(l, E, a);
}
const ye = 16, Y = 26, Lt = 4, Mt = K("atlaset-transfer-code-v2"), Ft = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function Gt(t, e) {
  const r = new Uint8Array(t.length + e.length);
  return r.set(t), r.set(e, t.length), r;
}
function Wt(t) {
  return t.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function He(t) {
  const e = Gt(Mt, t), r = await I(e);
  e.fill(0);
  const n = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), n.map((o) => Ft[o]).join("");
}
function Qt(t) {
  return t.match(/.{1,6}/g)?.join("-") ?? t;
}
async function fr() {
  const t = crypto.getRandomValues(new Uint8Array(ye));
  return $e(t);
}
async function $e(t) {
  h(t, ye, "Transfer secret");
  const e = new Uint8Array(t), r = J.encode(e);
  if (r.length !== Y)
    throw e.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const n = await He(e), o = new Ae(e);
  return e.fill(0), { code: Qt(`${r}${n}`), secret: o };
}
async function hr(t) {
  if (typeof t != "string" || !/^[0-9A-Za-z -]+$/.test(t))
    throw new Error("Transfer code is invalid");
  const e = Wt(t.replace(/[ -]/g, ""));
  if (e.length !== Y + Lt)
    throw new Error("Transfer code is invalid");
  const r = e.slice(0, Y);
  let n;
  try {
    n = J.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (n.length !== ye || J.encode(n) !== r || e.slice(Y) !== await He(n))
    throw n.fill(0), new Error("Transfer code is invalid");
  return new Ae(n);
}
function ze(t) {
  if (t.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function Je(t, e) {
  const r = It(t);
  try {
    return await p(r, e.bytes(), Pe);
  } finally {
    r.fill(0);
  }
}
async function wr(t, e, r) {
  ze(r);
  const n = await Je(e, r);
  try {
    return await x(n, t, r);
  } finally {
    n.fill(0);
  }
}
async function Er(t, e, r) {
  ze(r);
  const n = await Je(e, r);
  try {
    return await B(n, t, r);
  } finally {
    n.fill(0);
  }
}
const pe = "x25519-xsalsa20poly1305-sealedbox", re = 65536;
async function br() {
  await i.ready;
  const t = i.crypto_box_keypair(), e = {
    publicKeyB64u: c(t.publicKey),
    privateKey: new ie(t.privateKey)
  };
  return t.privateKey.fill(0), e;
}
function gr(t) {
  return new ie(s(t, 32));
}
async function Vt(t) {
  await i.ready, h(t, i.crypto_box_SEEDBYTES, "Recipient key seed");
  const e = i.crypto_box_seed_keypair(t), r = {
    publicKeyB64u: c(e.publicKey),
    privateKeyB64u: c(e.privateKey)
  };
  return e.privateKey.fill(0), r;
}
function Xe(t, e) {
  if (!(e instanceof Uint8Array) || e.length > re)
    throw new Error(`Sealed grant payload must not exceed ${re} bytes`);
  return me([
    "atlaset",
    2,
    "sealed-grant",
    c(t.bytes()),
    c(e)
  ]);
}
function Ht(t, e) {
  let r;
  try {
    r = JSON.parse(Re(e));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const n = s(r[3]);
  if (!A(n, t.bytes()))
    throw new Error("Sealed grant context does not match");
  const o = s(r[4]);
  if (o.length > re)
    throw new Error("Sealed grant payload is too large");
  return o;
}
async function Ze(t, e, r) {
  await i.ready;
  const n = s(e, i.crypto_box_PUBLICKEYBYTES), o = i.crypto_box_seal(Xe(r, t), n);
  return { v: 2, alg: pe, ciphertext_b64u: c(o) };
}
async function $t(t, e, r, n) {
  await i.ready;
  const o = i;
  h(n, o.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const a = s(
    e,
    o.crypto_box_PUBLICKEYBYTES
  ), l = o.crypto_box_seed_keypair(n), y = new Uint8Array(l.publicKey.length + a.length);
  y.set(l.publicKey), y.set(a, l.publicKey.length);
  const E = o.crypto_generichash(o.crypto_box_NONCEBYTES, y), v = o.crypto_box_easy(
    Xe(r, t),
    E,
    a,
    l.privateKey
  ), g = new Uint8Array(l.publicKey.length + v.length);
  return g.set(l.publicKey), g.set(v, l.publicKey.length), l.privateKey.fill(0), E.fill(0), y.fill(0), { v: 2, alg: pe, ciphertext_b64u: c(g) };
}
async function et(t, e, r, n) {
  if (await i.ready, !t || typeof t != "object" || Array.isArray(t))
    throw new Error("Sealed grant must be an object");
  if (M(
    t,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), t.v !== 2 || t.alg !== pe)
    throw new Error("Unsupported sealed grant profile");
  const o = s(e, i.crypto_box_PUBLICKEYBYTES), a = Ie(r), l = s(t.ciphertext_b64u);
  try {
    const y = i.crypto_box_seal_open(l, o, a);
    if (!y)
      throw new Error("Sealed grant authentication failed");
    return Ht(n, y);
  } catch (y) {
    throw y instanceof Error && y.message.includes("context") ? y : new Error("Sealed grant authentication failed");
  } finally {
    a.fill(0);
  }
}
async function _r(t, e, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return h(t, 32, "Object encryption key"), Ze(t, e, r);
}
async function Kr(t, e, r, n) {
  if (n.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const o = await et(
    t,
    e,
    r,
    n
  );
  return h(o, 32, "Object encryption key"), o;
}
function ue(t) {
  if (t.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function zt(t) {
  return K(
    JSON.stringify({
      v: t.v,
      alg: t.alg,
      nonce_b64u: t.nonce_b64u,
      ciphertext_b64u: t.ciphertext_b64u
    })
  );
}
function Jt(t) {
  let e;
  try {
    e = JSON.parse(Re(t));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protected contact packet is malformed");
  const r = e;
  if (M(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function vr(t, e, r) {
  ue(r), await i.ready;
  const n = i.randombytes_buf(32), o = m(t);
  let a;
  try {
    a = await p(n, r.bytes(), ve);
    const l = await x(a, o, r), y = await Ze(
      zt(l),
      e,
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
async function Pr(t, e, r, n) {
  ue(n);
  const o = await et(
    t,
    e,
    r,
    n
  );
  return Jt(o);
}
async function Rr(t, e, r) {
  ue(r);
  const n = s(e, 32);
  let o, a;
  try {
    return o = await p(n, r.bytes(), ve), a = await B(o, t, r), new k(a);
  } finally {
    n.fill(0), o?.fill(0), a?.fill(0);
  }
}
function f(t, e = 0) {
  return Uint8Array.from({ length: t }, (r, n) => n + e & 255);
}
function S(t) {
  return c(new Uint8Array(32).fill(t));
}
async function mr() {
  const t = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, e = f(32, 64), r = Tt(e), n = f(64), o = vt(t, 7), a = Kt(t, 7), l = await p(
    n,
    o.bytes(),
    X
  ), y = await R(
    l,
    e,
    o,
    f(24, 31)
  ), E = "a23e4567-e89b-42d3-a456-426614174000", v = f(32, 101), g = Pt(t, E), de = await p(
    e,
    g.bytes(),
    Z
  ), tt = await R(
    de,
    v,
    g,
    f(24, 103)
  ), T = f(16, 11), U = mt(t, 3), fe = await p(
    T,
    U.bytes(),
    ee
  ), rt = await R(
    fe,
    e,
    U,
    f(24, 55)
  ), nt = ne(T, O), G = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: S(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: S(2),
    newPasswordEnvelopeDigestB64u: S(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: S(4)
  }, ot = await Nt(r, t, G), at = await Yt(r, t), W = f(16, 91), he = await $e(W), Q = Bt(t, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: S(8),
    expiresAt: 2e9
  }), we = await p(
    W,
    Q.bytes(),
    Pe
  ), Ee = K("synthetic protected contact packet"), it = await R(
    we,
    Ee,
    Q,
    f(24, 79)
  ), V = St(t, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: E,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), P = await Vt(f(32, 17)), q = {
    deploymentId: t.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, be = f(32, 181), H = Rt(q, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: t.ownerId,
    helperId: q.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: P.publicKeyB64u,
    relationshipEpoch: 2
  }), $ = await p(
    be,
    H.bytes(),
    Ke
  ), ge = s(P.privateKeyB64u, 32), ct = await R(
    $,
    ge,
    H,
    f(24, 127)
  ), st = c($), lt = await $t(
    v,
    P.publicKeyB64u,
    V,
    f(32, 49)
  ), yt = {
    opaqueCredentialB64u: c(a.bytes()),
    passwordRootB64u: c(o.bytes()),
    objectKeyB64u: c(g.bytes()),
    wordRootB64u: c(U.bytes()),
    recoveryProofKeyB64u: c(Oe(t).bytes()),
    recoveryProofB64u: c(ae(t, G).bytes()),
    contactTransferB64u: c(Q.bytes()),
    contactRecipientKeyB64u: c(H.bytes()),
    inheritanceGrantB64u: c(V.bytes())
  };
  return r.dispose(), he.secret.dispose(), l.fill(0), fe.fill(0), we.fill(0), de.fill(0), $.fill(0), ge.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: L,
    account: t,
    inputs: {
      rootB64u: c(e),
      opaqueExportKeyB64u: c(n),
      recoveryEntropyB64u: c(T),
      transferSecretB64u: c(W),
      transferPayloadB64u: c(Ee),
      objectOekB64u: c(v),
      helperRootB64u: c(be),
      recipientPrivateKeyB64u: P.privateKeyB64u,
      recipientPublicKeyB64u: P.publicKeyB64u
    },
    contexts: yt,
    opaque: {
      identifiers: se(a),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: c(
        await p(n, o.bytes(), X)
      ),
      envelope: y
    },
    objectKey: {
      objectId: E,
      wrappingKeyB64u: c(
        await p(e, g.bytes(), Z)
      ),
      envelope: tt
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: nt,
      wrappingKeyB64u: c(
        await p(T, U.bytes(), ee)
      ),
      envelope: rt
    },
    recoveryProof: { challenge: G, publicKeyB64u: at, proof: ot },
    contactTransfer: { code: he.code, envelope: it },
    contactRecipientKey: {
      helperAccount: q,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: t.ownerId,
      helperId: q.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: P.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: st,
      envelope: ct
    },
    inheritanceGrant: { context: V.kind, sealed: lt },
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
      "contact-recipient-owner-helper-key-epoch-or-purpose-substitution"
    ]
  };
}
export {
  k as AccountRootHandle,
  te as MAX_PROTOCOL_PLAINTEXT_BYTES,
  L as OPAQUE_CANDIDATE_PROFILE,
  oe as OPAQUE_CANDIDATE_PROFILE_ID,
  Ot as OpaqueExportKeyHandle,
  kt as OpaqueLoginHandle,
  Ct as OpaqueRegistrationHandle,
  Ue as PROTOCOL_ENVELOPE_ALGORITHM,
  gt as ProtocolContext,
  Qe as RECOVERY_PROOF_ALGORITHM,
  dt as RECOVERY_PROTOCOL_VERSION,
  ie as RecipientPrivateKeyHandle,
  pe as SEALED_GRANT_ALGORITHM,
  Ae as TransferSecretHandle,
  ar as createAccountRoot,
  vr as createContactPacket,
  Rt as createContactRecipientKeyContext,
  xt as createContactRootContext,
  Bt as createContactTransferContext,
  _r as createInheritanceGrant,
  St as createInheritanceGrantContext,
  Pt as createObjectKeyContext,
  Kt as createOpaqueCredentialContext,
  Ut as createPasswordEnvelope,
  vt as createPasswordRootContext,
  pr as createRecoveryKit,
  Nt as createRecoveryProof,
  ae as createRecoveryProofContext,
  Oe as createRecoveryProofKeyContext,
  fr as createTransferCode,
  mt as createWordRootContext,
  Yt as deriveRecoveryProofPublicKey,
  or as digestProtocolEnvelope,
  wr as encryptContactTransfer,
  br as generateRecipientKeypair,
  mr as generateRecoveryV2CandidateVectors,
  Te as importOpaqueExportKey,
  gr as importRecipientPrivateKey,
  se as opaqueProtocolIdentifiers,
  Pr as openContactContribution,
  Rr as openContactPacket,
  yr as openContactRecipientPrivateKeyEnvelope,
  Er as openContactTransfer,
  et as openContextBoundGrant,
  Kr as openInheritanceGrant,
  sr as openObjectKeyEnvelope,
  qt as openPasswordEnvelope,
  B as openProtocolEnvelope,
  ur as openRecoveryKit,
  hr as parseTransferCode,
  ir as rewrapAccountRoot,
  Ze as sealContextBoundGrant,
  x as sealProtocolEnvelope,
  nr as startOpaqueLogin,
  rr as startOpaqueRegistration,
  dr as verifyRecoveryProof,
  lr as wrapContactRecipientPrivateKey,
  cr as wrapObjectKey
};
//# sourceMappingURL=index.js.map
