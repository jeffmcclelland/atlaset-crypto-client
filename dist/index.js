import { base64urlnopad as Q, base32crockford as V } from "@scure/base";
import * as g from "@serenity-kit/opaque";
import i from "libsodium-wrappers-sumo";
import { entropyToMnemonic as J, validateMnemonic as Ge, mnemonicToEntropy as Qe } from "@scure/bip39";
import { wordlist as x } from "@scure/bip39/wordlists/english.js";
const Ve = 2, X = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", I = Object.freeze({
  id: X,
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
}), H = "atlaset/password-root-wrap/v2", $ = "atlaset/word-root-wrap/v2", He = "atlaset/recovery-proof/v2", ue = "atlaset/server-root-wrap/v1", pe = "atlaset/contact-transfer/v1", $e = new TextEncoder(), We = new TextDecoder("utf-8", { fatal: !0 });
function b(e) {
  return $e.encode(e);
}
function de(e) {
  return We.decode(e);
}
function c(e) {
  return Q.encode(e);
}
function l(e, t) {
  if (typeof e != "string" || e.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = Q.decode(e);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (Q.encode(r) !== e)
    throw new Error("Invalid canonical base64url data");
  if (t !== void 0 && r.length !== t)
    throw new Error(`Expected ${t} decoded bytes`);
  return r;
}
function k(e, t) {
  let r = e.length ^ t.length;
  const n = Math.max(e.length, t.length);
  for (let o = 0; o < n; o += 1)
    r |= (e[o] ?? 0) ^ (t[o] ?? 0);
  return r === 0;
}
function T(e) {
  return new Uint8Array(e);
}
function h(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== t)
    throw new Error(`${r} must be ${t} bytes`);
}
function U(e, t, r) {
  const n = Object.keys(e).sort(), o = [...t].sort();
  if (n.length !== o.length || n.some((a, s) => a !== o[s]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function fe(e) {
  return b(JSON.stringify(e));
}
function K(e) {
  return Uint8Array.from(e).buffer;
}
async function m(e) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", K(e)));
}
async function p(e, t, r) {
  const n = await m(t), o = await crypto.subtle.importKey(
    "raw",
    K(e),
    "HKDF",
    !1,
    ["deriveBits"]
  ), a = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: K(n),
      info: K(b(r))
    },
    o,
    256
  );
  return new Uint8Array(a);
}
const ze = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Je = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, he = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Xe {
  kind;
  #e;
  constructor(t, r, n) {
    if (t !== he)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = T(n), Object.freeze(this);
  }
  bytes() {
    return T(this.#e);
  }
  equals(t) {
    return k(this.#e, t.#e);
  }
}
function _(e, t, r) {
  return Ze(t), new Xe(
    he,
    e,
    fe([
      "atlaset",
      Ve,
      t.deploymentId,
      e,
      t.ownerId,
      t.rootEpoch,
      ...r
    ])
  );
}
function w(e, t) {
  if (typeof e != "string" || !ze.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function u(e, t) {
  if (!Number.isSafeInteger(e) || e < 0)
    throw new Error(`${t} must be a safe non-negative integer`);
}
function B(e, t) {
  try {
    l(e, 32);
  } catch {
    throw new Error(`${t} must be a canonical 32-byte base64url digest`);
  }
}
function Ze(e) {
  if (typeof e.deploymentId != "string" || !Je.test(e.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  w(e.ownerId, "ownerId"), u(e.rootEpoch, "rootEpoch");
}
function et(e, t) {
  return u(t, "credentialGeneration"), _("opaque-credential", e, [
    X,
    t
  ]);
}
function tt(e, t) {
  return u(t, "credentialGeneration"), _("password-root", e, [
    X,
    t
  ]);
}
function rt(e, t) {
  return u(t, "kitEpoch"), _("word-root", e, [t]);
}
function we(e) {
  return _("recovery-proof-key", e, []);
}
function Z(e, t) {
  if (w(t.operationId, "operationId"), l(t.nonceB64u, 32), u(t.expiresAt, "expiresAt"), u(t.expectedSecurityEpoch, "expectedSecurityEpoch"), u(t.expectedRelationshipEpoch, "expectedRelationshipEpoch"), u(t.newCredentialGeneration, "newCredentialGeneration"), B(t.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), B(t.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(t.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return B(t.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), _("recovery-proof", e, [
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
function nt(e, t) {
  return w(t.relationshipId, "relationshipId"), w(t.helperId, "helperId"), w(t.helperKeyId, "helperKeyId"), u(t.relationshipEpoch, "relationshipEpoch"), _("contact-root", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch
  ]);
}
function ot(e, t) {
  return nt(e, t), w(t.requestId, "requestId"), u(t.requestEpoch, "requestEpoch"), B(t.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), u(t.expiresAt, "expiresAt"), _("contact-transfer", e, [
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
function at(e, t) {
  return w(t.recipientId, "recipientId"), w(t.recipientKeyId, "recipientKeyId"), w(t.objectId, "objectId"), u(t.objectVersion, "objectVersion"), u(t.scopeEpoch, "scopeEpoch"), u(t.grantEpoch, "grantEpoch"), _("inheritance-grant", e, [
    t.recipientId,
    t.recipientKeyId,
    t.objectId,
    t.objectVersion,
    t.scopeEpoch,
    t.grantEpoch
  ]);
}
const S = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class q {
  #e;
  constructor(t, r, n) {
    h(t, r, n), this.#e = T(t);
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
    return T(this.#e);
  }
}
class A extends q {
  constructor(t) {
    super(t, 32, "Account root");
  }
}
class it extends q {
  constructor(t) {
    super(t, 64, "OPAQUE export key");
  }
}
class Ee extends q {
  constructor(t) {
    super(t, 16, "Transfer secret");
  }
}
class ge extends q {
  constructor(t) {
    super(t, 32, "Recipient private key");
  }
}
function D(e) {
  return e[S]("Account root");
}
function ct(e) {
  return e[S]("OPAQUE export key");
}
function st(e) {
  return e[S]("Transfer secret");
}
function lt(e) {
  return e[S]("Recipient private key");
}
const ye = 1024;
function be(e) {
  if (typeof e != "string" || b(e).length === 0)
    throw new Error("Password must not be empty");
  if (b(e).length > ye)
    throw new Error(`Password must not exceed ${ye} UTF-8 bytes`);
}
function ee(e) {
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
function _e(e, t) {
  if (E(e, 32, "OPAQUE server static public key"), t !== void 0) {
    const r = l(e, 32), n = l(t, 32);
    if (!k(r, n))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function te(e) {
  ee(e);
  const t = c(e.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", t]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", t])
  };
}
function ve(e) {
  return new it(
    l(e, I.exportKey.bytes)
  );
}
class yt {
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
    E(t, 64, "OPAQUE registration response"), await g.ready;
    try {
      const a = g.client.finishRegistration({
        password: n,
        clientRegistrationState: o,
        registrationResponse: t,
        identifiers: te(this.#r),
        keyStretching: I.keyStretching
      });
      return E(a.registrationRecord, 192, "OPAQUE registration record"), _e(a.serverStaticPublicKey, r), {
        registrationRecord: a.registrationRecord,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: ve(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function kt(e, t) {
  be(e), ee(t), await g.ready;
  const r = g.client.startRegistration({ password: e });
  return E(r.registrationRequest, 32, "OPAQUE registration request"), E(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new yt(e, r.clientRegistrationState, t)
  };
}
class ut {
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
    E(t, 320, "OPAQUE login response"), await g.ready;
    try {
      const a = g.client.finishLogin({
        password: n,
        clientLoginState: o,
        loginResponse: t,
        identifiers: te(this.#r),
        keyStretching: I.keyStretching
      });
      if (!a)
        throw new Error("OPAQUE authentication failed");
      return E(a.finishLoginRequest, 64, "OPAQUE login finalization"), _e(a.serverStaticPublicKey, r), {
        finishLoginRequest: a.finishLoginRequest,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: ve(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Ut(e, t) {
  be(e), ee(t), await g.ready;
  const r = g.client.startLogin({ password: e });
  return E(r.startLoginRequest, 96, "OPAQUE login request"), E(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new ut(e, r.clientLoginState, t)
  };
}
const Pe = "xchacha20poly1305-ietf", W = 1048576;
function Re(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protocol envelope must be an object");
  if (U(
    e,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), e.v !== 2 || e.alg !== Pe)
    throw new Error("Unsupported protocol envelope profile");
  const r = l(
    e.nonce_b64u,
    t.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), n = l(e.ciphertext_b64u);
  if (n.length < t.crypto_aead_xchacha20poly1305_ietf_ABYTES || n.length > W + t.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: n };
}
async function Y(e, t, r) {
  await i.ready;
  const n = i.randombytes_buf(i.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return O(e, t, r, n);
}
async function O(e, t, r, n) {
  await i.ready;
  const o = i;
  if (h(e, o.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), h(n, o.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(t instanceof Uint8Array) || t.length > W)
    throw new Error(`Protocol plaintext must not exceed ${W} bytes`);
  const a = o.crypto_aead_xchacha20poly1305_ietf_encrypt(
    t,
    r.bytes(),
    null,
    n,
    e
  );
  return {
    v: 2,
    alg: Pe,
    nonce_b64u: c(n),
    ciphertext_b64u: c(a)
  };
}
async function N(e, t, r) {
  await i.ready;
  const n = i;
  h(e, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: o, ciphertext: a } = Re(t, n);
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
async function qt(e) {
  await i.ready, Re(e, i);
  const t = JSON.stringify({
    v: e.v,
    alg: e.alg,
    nonce_b64u: e.nonce_b64u,
    ciphertext_b64u: e.ciphertext_b64u
  });
  return c(await m(b(t)));
}
function xe(e) {
  if (e.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function me(e, t) {
  const r = ct(e);
  try {
    return await p(r, t.bytes(), H);
  } finally {
    r.fill(0);
  }
}
async function Dt() {
  return await i.ready, new A(i.randombytes_buf(32));
}
function pt(e) {
  return new A(e);
}
async function dt(e, t, r) {
  xe(r);
  const n = await me(t, r), o = D(e);
  try {
    return await Y(n, o, r);
  } finally {
    n.fill(0), o.fill(0);
  }
}
async function ft(e, t, r) {
  xe(r);
  const n = await me(t, r);
  let o;
  try {
    return o = await N(n, e, r), new A(o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
async function Yt(e, t, r, n, o) {
  const a = await ft(e, t, r);
  try {
    return await dt(a, n, o);
  } finally {
    a.dispose();
  }
}
const re = 16;
function Se(e) {
  if (e.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function ht(e) {
  if (typeof e != "string" || !Ge(e, x))
    throw new Error("Recovery phrase is invalid");
  let t;
  try {
    t = new Uint8Array(Qe(e, x));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (t.length !== re || J(t, x) !== e)
    throw t.fill(0), new Error("Recovery phrase is invalid");
  return t;
}
async function Ae(e, t) {
  return p(e, t.bytes(), $);
}
async function Nt(e, t) {
  const r = crypto.getRandomValues(new Uint8Array(re));
  return wt(e, t, r);
}
async function wt(e, t, r) {
  Se(t), h(r, re, "Recovery entropy");
  const n = new Uint8Array(r), o = D(e);
  let a;
  try {
    const s = J(n, x);
    return a = await Ae(n, t), {
      phrase: s,
      envelope: await Y(a, o, t)
    };
  } finally {
    n.fill(0), o.fill(0), a?.fill(0);
  }
}
async function Lt(e, t, r) {
  Se(r);
  const n = ht(e);
  let o, a;
  try {
    return o = await Ae(n, r), a = await N(o, t, r), new A(a);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    n.fill(0), o?.fill(0), a?.fill(0);
  }
}
const Ke = "ed25519-sha256-context-v2";
async function Be(e, t) {
  await i.ready;
  const r = D(e);
  let n;
  try {
    return n = await p(
      r,
      we(t).bytes(),
      He
    ), i.crypto_sign_seed_keypair(n);
  } finally {
    r.fill(0), n?.fill(0);
  }
}
async function Et(e, t) {
  const r = await Be(e, t);
  try {
    return c(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function gt(e, t, r) {
  await i.ready;
  const n = Z(t, r), o = await m(n.bytes()), a = await Be(e, t);
  try {
    return {
      v: 2,
      alg: Ke,
      challenge_digest_b64u: c(o),
      signature_b64u: c(i.crypto_sign_detached(o, a.privateKey))
    };
  } finally {
    o.fill(0), a.privateKey.fill(0);
  }
}
async function Mt(e, t, r, n, o) {
  if (await i.ready, !Number.isSafeInteger(o) || o < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!n || typeof n != "object" || Array.isArray(n))
    throw new Error("Recovery proof must be an object");
  if (U(
    n,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), n.v !== 2 || n.alg !== Ke)
    throw new Error("Unsupported recovery proof profile");
  const a = l(e, i.crypto_sign_PUBLICKEYBYTES), s = l(n.signature_b64u, i.crypto_sign_BYTES), y = l(n.challenge_digest_b64u, 32), d = await m(Z(t, r).bytes());
  return r.expiresAt < o || !k(y, d) ? !1 : i.crypto_sign_verify_detached(s, d, a);
}
const ne = 16, C = 26, bt = 4, _t = b("atlaset-transfer-code-v2"), vt = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function Pt(e, t) {
  const r = new Uint8Array(e.length + t.length);
  return r.set(e), r.set(t, e.length), r;
}
function Rt(e) {
  return e.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function Oe(e) {
  const t = Pt(_t, e), r = await m(t);
  t.fill(0);
  const n = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), n.map((o) => vt[o]).join("");
}
function xt(e) {
  return e.match(/.{1,6}/g)?.join("-") ?? e;
}
async function jt() {
  const e = crypto.getRandomValues(new Uint8Array(ne));
  return Ce(e);
}
async function Ce(e) {
  h(e, ne, "Transfer secret");
  const t = new Uint8Array(e), r = V.encode(t);
  if (r.length !== C)
    throw t.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const n = await Oe(t), o = new Ee(t);
  return t.fill(0), { code: xt(`${r}${n}`), secret: o };
}
async function Ft(e) {
  if (typeof e != "string" || !/^[0-9A-Za-z -]+$/.test(e))
    throw new Error("Transfer code is invalid");
  const t = Rt(e.replace(/[ -]/g, ""));
  if (t.length !== C + bt)
    throw new Error("Transfer code is invalid");
  const r = t.slice(0, C);
  let n;
  try {
    n = V.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (n.length !== ne || V.encode(n) !== r || t.slice(C) !== await Oe(n))
    throw n.fill(0), new Error("Transfer code is invalid");
  return new Ee(n);
}
function Te(e) {
  if (e.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function Ie(e, t) {
  const r = st(e);
  try {
    return await p(r, t.bytes(), pe);
  } finally {
    r.fill(0);
  }
}
async function Gt(e, t, r) {
  Te(r);
  const n = await Ie(t, r);
  try {
    return await Y(n, e, r);
  } finally {
    n.fill(0);
  }
}
async function Qt(e, t, r) {
  Te(r);
  const n = await Ie(t, r);
  try {
    return await N(n, e, r);
  } finally {
    n.fill(0);
  }
}
const oe = "x25519-xsalsa20poly1305-sealedbox", z = 65536;
async function Vt() {
  await i.ready;
  const e = i.crypto_box_keypair(), t = {
    publicKeyB64u: c(e.publicKey),
    privateKey: new ge(e.privateKey)
  };
  return e.privateKey.fill(0), t;
}
function Ht(e) {
  return new ge(l(e, 32));
}
async function mt(e) {
  await i.ready, h(e, i.crypto_box_SEEDBYTES, "Recipient key seed");
  const t = i.crypto_box_seed_keypair(e), r = {
    publicKeyB64u: c(t.publicKey),
    privateKeyB64u: c(t.privateKey)
  };
  return t.privateKey.fill(0), r;
}
function ke(e, t) {
  if (!(t instanceof Uint8Array) || t.length > z)
    throw new Error(`Sealed grant payload must not exceed ${z} bytes`);
  return fe([
    "atlaset",
    2,
    "sealed-grant",
    c(e.bytes()),
    c(t)
  ]);
}
function St(e, t) {
  let r;
  try {
    r = JSON.parse(de(t));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const n = l(r[3]);
  if (!k(n, e.bytes()))
    throw new Error("Sealed grant context does not match");
  const o = l(r[4]);
  if (o.length > z)
    throw new Error("Sealed grant payload is too large");
  return o;
}
async function Ue(e, t, r) {
  await i.ready;
  const n = l(t, i.crypto_box_PUBLICKEYBYTES), o = i.crypto_box_seal(ke(r, e), n);
  return { v: 2, alg: oe, ciphertext_b64u: c(o) };
}
async function At(e, t, r, n) {
  await i.ready;
  const o = i;
  h(n, o.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const a = l(
    t,
    o.crypto_box_PUBLICKEYBYTES
  ), s = o.crypto_box_seed_keypair(n), y = new Uint8Array(s.publicKey.length + a.length);
  y.set(s.publicKey), y.set(a, s.publicKey.length);
  const d = o.crypto_generichash(o.crypto_box_NONCEBYTES, y), v = o.crypto_box_easy(
    ke(r, e),
    d,
    a,
    s.privateKey
  ), P = new Uint8Array(s.publicKey.length + v.length);
  return P.set(s.publicKey), P.set(v, s.publicKey.length), s.privateKey.fill(0), d.fill(0), y.fill(0), { v: 2, alg: oe, ciphertext_b64u: c(P) };
}
async function qe(e, t, r, n) {
  if (await i.ready, !e || typeof e != "object" || Array.isArray(e))
    throw new Error("Sealed grant must be an object");
  if (U(
    e,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), e.v !== 2 || e.alg !== oe)
    throw new Error("Unsupported sealed grant profile");
  const o = l(t, i.crypto_box_PUBLICKEYBYTES), a = lt(r), s = l(e.ciphertext_b64u);
  try {
    const y = i.crypto_box_seal_open(s, o, a);
    if (!y)
      throw new Error("Sealed grant authentication failed");
    return St(n, y);
  } catch (y) {
    throw y instanceof Error && y.message.includes("context") ? y : new Error("Sealed grant authentication failed");
  } finally {
    a.fill(0);
  }
}
async function $t(e, t, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return h(e, 32, "Object encryption key"), Ue(e, t, r);
}
async function Wt(e, t, r, n) {
  if (n.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const o = await qe(
    e,
    t,
    r,
    n
  );
  return h(o, 32, "Object encryption key"), o;
}
function ae(e) {
  if (e.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function Kt(e) {
  return b(
    JSON.stringify({
      v: e.v,
      alg: e.alg,
      nonce_b64u: e.nonce_b64u,
      ciphertext_b64u: e.ciphertext_b64u
    })
  );
}
function Bt(e) {
  let t;
  try {
    t = JSON.parse(de(e));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protected contact packet is malformed");
  const r = t;
  if (U(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function zt(e, t, r) {
  ae(r), await i.ready;
  const n = i.randombytes_buf(32), o = D(e);
  let a;
  try {
    a = await p(n, r.bytes(), ue);
    const s = await Y(a, o, r), y = await Ue(
      Kt(s),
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
async function Jt(e, t, r, n) {
  ae(n);
  const o = await qe(
    e,
    t,
    r,
    n
  );
  return Bt(o);
}
async function Xt(e, t, r) {
  ae(r);
  const n = l(t, 32);
  let o, a;
  try {
    return o = await p(n, r.bytes(), ue), a = await N(o, e, r), new A(a);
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
async function Zt() {
  const e = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, t = f(32, 64), r = pt(t), n = f(64), o = tt(e, 7), a = et(e, 7), s = await p(
    n,
    o.bytes(),
    H
  ), y = await O(
    s,
    t,
    o,
    f(24, 31)
  ), d = f(16, 11), v = rt(e, 3), P = await p(
    d,
    v.bytes(),
    $
  ), De = await O(
    P,
    t,
    v,
    f(24, 55)
  ), Ye = J(d, x), L = {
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
  }, Ne = await gt(r, e, L), Le = await Et(r, e), M = f(16, 91), ie = await Ce(M), j = ot(e, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: R(8),
    expiresAt: 2e9
  }), ce = await p(
    M,
    j.bytes(),
    pe
  ), se = b("synthetic protected contact packet"), Me = await O(
    ce,
    se,
    j,
    f(24, 79)
  ), F = at(e, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: "a23e4567-e89b-42d3-a456-426614174000",
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), G = await mt(f(32, 17)), le = f(32, 101), je = await At(
    le,
    G.publicKeyB64u,
    F,
    f(32, 49)
  ), Fe = {
    opaqueCredentialB64u: c(a.bytes()),
    passwordRootB64u: c(o.bytes()),
    wordRootB64u: c(v.bytes()),
    recoveryProofKeyB64u: c(we(e).bytes()),
    recoveryProofB64u: c(Z(e, L).bytes()),
    contactTransferB64u: c(j.bytes()),
    inheritanceGrantB64u: c(F.bytes())
  };
  return r.dispose(), ie.secret.dispose(), s.fill(0), P.fill(0), ce.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-independent-review",
    syntheticPublicInputsOnly: !0,
    profile: I,
    account: e,
    inputs: {
      rootB64u: c(t),
      opaqueExportKeyB64u: c(n),
      recoveryEntropyB64u: c(d),
      transferSecretB64u: c(M),
      transferPayloadB64u: c(se),
      inheritanceOekB64u: c(le),
      recipientPrivateKeyB64u: G.privateKeyB64u,
      recipientPublicKeyB64u: G.publicKeyB64u
    },
    contexts: Fe,
    opaque: {
      identifiers: te(a),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: c(
        await p(n, o.bytes(), H)
      ),
      envelope: y
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: Ye,
      wrappingKeyB64u: c(
        await p(d, v.bytes(), $)
      ),
      envelope: De
    },
    recoveryProof: { challenge: L, publicKeyB64u: Le, proof: Ne },
    contactTransfer: { code: ie.code, envelope: Me },
    inheritanceGrant: { context: F.kind, sealed: je },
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
  A as AccountRootHandle,
  W as MAX_PROTOCOL_PLAINTEXT_BYTES,
  I as OPAQUE_CANDIDATE_PROFILE,
  X as OPAQUE_CANDIDATE_PROFILE_ID,
  it as OpaqueExportKeyHandle,
  ut as OpaqueLoginHandle,
  yt as OpaqueRegistrationHandle,
  Pe as PROTOCOL_ENVELOPE_ALGORITHM,
  Xe as ProtocolContext,
  Ke as RECOVERY_PROOF_ALGORITHM,
  Ve as RECOVERY_PROTOCOL_VERSION,
  ge as RecipientPrivateKeyHandle,
  oe as SEALED_GRANT_ALGORITHM,
  Ee as TransferSecretHandle,
  Dt as createAccountRoot,
  zt as createContactPacket,
  nt as createContactRootContext,
  ot as createContactTransferContext,
  $t as createInheritanceGrant,
  at as createInheritanceGrantContext,
  et as createOpaqueCredentialContext,
  dt as createPasswordEnvelope,
  tt as createPasswordRootContext,
  Nt as createRecoveryKit,
  gt as createRecoveryProof,
  Z as createRecoveryProofContext,
  we as createRecoveryProofKeyContext,
  jt as createTransferCode,
  rt as createWordRootContext,
  Et as deriveRecoveryProofPublicKey,
  qt as digestProtocolEnvelope,
  Gt as encryptContactTransfer,
  Vt as generateRecipientKeypair,
  Zt as generateRecoveryV2CandidateVectors,
  ve as importOpaqueExportKey,
  Ht as importRecipientPrivateKey,
  te as opaqueProtocolIdentifiers,
  Jt as openContactContribution,
  Xt as openContactPacket,
  Qt as openContactTransfer,
  qe as openContextBoundGrant,
  Wt as openInheritanceGrant,
  ft as openPasswordEnvelope,
  N as openProtocolEnvelope,
  Lt as openRecoveryKit,
  Ft as parseTransferCode,
  Yt as rewrapAccountRoot,
  Ue as sealContextBoundGrant,
  Y as sealProtocolEnvelope,
  Ut as startOpaqueLogin,
  kt as startOpaqueRegistration,
  Mt as verifyRecoveryProof
};
//# sourceMappingURL=index.js.map
