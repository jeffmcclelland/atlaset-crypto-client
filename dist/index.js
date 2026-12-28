import { base64urlnopad as Ye, base32crockford as Ge } from "@scure/base";
import * as ce from "@serenity-kit/opaque";
import p from "libsodium-wrappers-sumo";
import { d as ne, e as xe } from "./dataEncryption-9noXaor7.js";
import { entropyToMnemonic as rt, validateMnemonic as Tr, mnemonicToEntropy as Vr } from "@scure/bip39";
import { wordlist as me } from "@scure/bip39/wordlists/english.js";
const Ur = 2, it = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", Me = Object.freeze({
  id: it,
  status: "candidate-requires-owner-review",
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
}), We = "atlaset/password-root-wrap/v2", ze = "atlaset/object-key-wrap/v2", Lr = "atlaset/metadata-lookup-key-wrap/v2", Pt = "atlaset/contact-recipient-key-wrap/v2", St = "atlaset/inheritance-recipient-key-wrap/v2", Qe = "atlaset/word-root-wrap/v2", Nr = "atlaset/recovery-proof/v2", qr = "atlaset/inheritance-manifest-proof/v2", Je = "atlaset/migration-secret-wrap/v1", Ot = "atlaset/server-root-wrap/v1", At = "atlaset/contact-transfer/v1", Fr = new TextEncoder(), $r = new TextDecoder("utf-8", { fatal: !0 });
function se(e) {
  return Fr.encode(e);
}
function Bt(e) {
  return $r.decode(e);
}
function d(e) {
  return Ye.encode(e);
}
function g(e, t) {
  if (typeof e != "string" || e.length === 0)
    throw new Error("Expected non-empty base64url data");
  let r;
  try {
    r = Ye.decode(e);
  } catch {
    throw new Error("Invalid canonical base64url data");
  }
  if (Ye.encode(r) !== e)
    throw new Error("Invalid canonical base64url data");
  if (t !== void 0 && r.length !== t)
    throw new Error(`Expected ${t} decoded bytes`);
  return r;
}
function pe(e, t) {
  let r = e.length ^ t.length;
  const i = Math.max(e.length, t.length);
  for (let n = 0; n < i; n += 1)
    r |= (e[n] ?? 0) ^ (t[n] ?? 0);
  return r === 0;
}
function Oe(e) {
  return new Uint8Array(e);
}
function D(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== t)
    throw new Error(`${r} must be ${t} bytes`);
}
function l(e, t, r) {
  const i = Object.keys(e).sort(), n = [...t].sort();
  if (i.length !== n.length || i.some((o, s) => o !== n[s]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function Ce(e) {
  return se(JSON.stringify(e));
}
function Pe(e) {
  return Uint8Array.from(e).buffer;
}
async function ie(e) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", Pe(e)));
}
async function v(e, t, r) {
  const i = await ie(t), n = await crypto.subtle.importKey(
    "raw",
    Pe(e),
    "HKDF",
    !1,
    ["deriveBits"]
  ), o = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: Pe(i),
      info: Pe(se(r))
    },
    n,
    256
  );
  return new Uint8Array(o);
}
const Yr = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Gr = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, Mt = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Wr {
  kind;
  #e;
  constructor(t, r, i) {
    if (t !== Mt)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = Oe(i), Object.freeze(this);
  }
  bytes() {
    return Oe(this.#e);
  }
  equals(t) {
    return pe(this.#e, t.#e);
  }
}
function A(e, t, r) {
  return nt(t), new Wr(
    Mt,
    e,
    Ce([
      "atlaset",
      Ur,
      t.deploymentId,
      e,
      t.ownerId,
      t.rootEpoch,
      ...r
    ])
  );
}
function k(e, t) {
  if (typeof e != "string" || !Yr.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function _(e, t) {
  if (!Number.isSafeInteger(e) || e < 0)
    throw new Error(`${t} must be a safe non-negative integer`);
}
function be(e, t) {
  try {
    g(e, 32);
  } catch {
    throw new Error(`${t} must be a canonical 32-byte base64url digest`);
  }
}
function nt(e) {
  if (typeof e.deploymentId != "string" || !Gr.test(e.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  k(e.ownerId, "ownerId"), _(e.rootEpoch, "rootEpoch");
}
function zr(e, t) {
  return _(t, "credentialGeneration"), A("opaque-credential", e, [
    it,
    t
  ]);
}
function Qr(e, t) {
  return _(t, "credentialGeneration"), A("password-root", e, [
    it,
    t
  ]);
}
function ot(e, t) {
  return k(t, "objectId"), A("object-key", e, [t]);
}
function at(e) {
  return A("metadata-lookup-key", e, []);
}
const Ct = /* @__PURE__ */ new WeakMap();
function Jr(e, t) {
  if (k(t.relationshipId, "relationshipId"), k(t.ownerId, "ownerId"), k(t.helperId, "helperId"), k(t.helperKeyId, "helperKeyId"), g(t.helperPublicKeyB64u, 32), _(t.relationshipEpoch, "relationshipEpoch"), e.ownerId !== t.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = A("contact-recipient-key", e, [
    t.ownerId,
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.helperPublicKeyB64u,
    t.relationshipEpoch,
    "recovery"
  ]);
  return Ct.set(r, t.helperPublicKeyB64u), r;
}
function Dt(e) {
  const t = Ct.get(e);
  if (!t)
    throw new Error("Contact recipient-key context must come from its fixed-schema builder");
  return t;
}
const Ht = /* @__PURE__ */ new WeakMap();
function Xr(e, t) {
  if (k(t.ownerId, "ownerId"), k(t.recipientId, "recipientId"), k(t.relationshipId, "relationshipId"), k(t.recipientKeyId, "recipientKeyId"), g(t.recipientPublicKeyB64u, 32), _(t.relationshipEpoch, "relationshipEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (e.ownerId !== t.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = A("inheritance-recipient-key", e, [
    t.ownerId,
    t.recipientId,
    t.relationshipId,
    t.recipientKeyId,
    t.recipientPublicKeyB64u,
    t.relationshipEpoch,
    t.purpose
  ]);
  return Ht.set(r, t.recipientPublicKeyB64u), r;
}
function Tt(e) {
  const t = Ht.get(e);
  if (!t)
    throw new Error("Inheritance recipient-key context must come from its fixed-schema builder");
  return t;
}
function Zr(e, t) {
  return _(t, "kitEpoch"), A("word-root", e, [t]);
}
function Vt(e) {
  return A("recovery-proof-key", e, []);
}
function Ut(e) {
  return A("inheritance-manifest-key", e, ["inheritance"]);
}
function ct(e, t) {
  if (be(t.manifestDigestB64u, "manifestDigestB64u"), k(t.objectId, "objectId"), _(t.objectVersion, "objectVersion"), k(t.recipientId, "recipientId"), k(t.recipientKeyId, "recipientKeyId"), g(t.recipientPublicKeyB64u, 32), k(t.relationshipId, "relationshipId"), _(t.relationshipEpoch, "relationshipEpoch"), _(t.scopeEpoch, "scopeEpoch"), _(t.grantEpoch, "grantEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return A("inheritance-manifest", e, [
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
function st(e, t) {
  if (k(t.operationId, "operationId"), g(t.nonceB64u, 32), _(t.expiresAt, "expiresAt"), _(t.expectedSecurityEpoch, "expectedSecurityEpoch"), _(t.expectedRelationshipEpoch, "expectedRelationshipEpoch"), _(t.newCredentialGeneration, "newCredentialGeneration"), be(t.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), be(t.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(t.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return be(t.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), A("recovery-proof", e, [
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
function ei(e, t) {
  return k(t.relationshipId, "relationshipId"), k(t.helperId, "helperId"), k(t.helperKeyId, "helperKeyId"), _(t.relationshipEpoch, "relationshipEpoch"), A("contact-root", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch
  ]);
}
function ti(e, t) {
  return ei(e, t), k(t.requestId, "requestId"), _(t.requestEpoch, "requestEpoch"), be(t.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), _(t.expiresAt, "expiresAt"), A("contact-transfer", e, [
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
function ri(e, t) {
  return k(t.recipientId, "recipientId"), k(t.recipientKeyId, "recipientKeyId"), k(t.objectId, "objectId"), _(t.objectVersion, "objectVersion"), _(t.scopeEpoch, "scopeEpoch"), _(t.grantEpoch, "grantEpoch"), A("inheritance-grant", e, [
    t.recipientId,
    t.recipientKeyId,
    t.objectId,
    t.objectVersion,
    t.scopeEpoch,
    t.grantEpoch
  ]);
}
function Lt(e, t) {
  if (k(t.operationId, "operationId"), _(t.sourceRootEpoch, "sourceRootEpoch"), _(t.targetRootEpoch, "targetRootEpoch"), t.targetRootEpoch <= t.sourceRootEpoch || e.rootEpoch !== t.targetRootEpoch)
    throw new Error("Migration target root epoch must advance and match the account context");
  if (!/^[0-9a-f]{64}$/.test(t.manifestDigestHex))
    throw new Error("manifestDigestHex must be a lowercase SHA-256 digest");
  if (t.purpose !== "retained-account-hierarchy-rotation")
    throw new Error("Migration purpose is unsupported");
}
const Nt = /* @__PURE__ */ new WeakMap(), qt = /* @__PURE__ */ new WeakMap();
function le(e, t) {
  if (Lt(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  _(t.objectVersion, "objectVersion"), t.secretKind === "sharing-private-key" && g(t.publicKeyB64u, 32);
  const r = A("migration-secret", e, [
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
  return Nt.set(r, t.secretKind), t.secretKind === "sharing-private-key" && qt.set(r, t.publicKeyB64u), r;
}
function ii(e) {
  const t = Nt.get(e);
  if (!t) throw new Error("Migration secret context must come from its fixed-schema builder");
  return t;
}
function ni(e) {
  const t = qt.get(e);
  if (!t) throw new Error("Migration sharing-key context has no pinned public key");
  return t;
}
function pt(e, t) {
  if (Lt(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  return _(t.objectVersion, "objectVersion"), k(t.recipientId, "recipientId"), k(t.recipientKeyId, "recipientKeyId"), g(t.recipientPublicKeyB64u, 32), A("migration-recipient-grant", e, [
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
const Ie = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class De {
  #e;
  constructor(t, r, i) {
    D(t, r, i), this.#e = Oe(t);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [Ie](t) {
    if (!this.#e)
      throw new Error(`${t} has been disposed`);
    return Oe(this.#e);
  }
}
class he extends De {
  constructor(t) {
    super(t, 32, "Account root");
  }
}
class oi extends De {
  constructor(t) {
    super(t, 64, "OPAQUE export key");
  }
}
class Ft extends De {
  constructor(t) {
    super(t, 16, "Transfer secret");
  }
}
class ke extends De {
  constructor(t) {
    super(t, 32, "Recipient private key");
  }
}
function G(e) {
  return e[Ie]("Account root");
}
function ai(e) {
  return e[Ie]("OPAQUE export key");
}
function ci(e) {
  return e[Ie]("Transfer secret");
}
function dt(e) {
  return e[Ie]("Recipient private key");
}
const xt = 1024;
function $t(e) {
  if (typeof e != "string" || se(e).length === 0)
    throw new Error("Password must not be empty");
  if (se(e).length > xt)
    throw new Error(`Password must not exceed ${xt} UTF-8 bytes`);
}
function lt(e) {
  if (e.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function re(e, t, r) {
  try {
    g(e, t);
  } catch {
    throw new Error(`${r} is not a canonical ${t}-byte OPAQUE message`);
  }
}
function Yt(e, t) {
  if (re(e, 32, "OPAQUE server static public key"), t !== void 0) {
    const r = g(e, 32), i = g(t, 32);
    if (!pe(r, i))
      throw new Error("OPAQUE server static public key does not match the pinned key");
  }
}
function yt(e) {
  lt(e);
  const t = d(e.bytes());
  return {
    client: JSON.stringify(["atlaset", 2, "opaque-client", t]),
    server: JSON.stringify(["atlaset", 2, "opaque-server", t])
  };
}
function Gt(e) {
  return new oi(
    g(e, Me.exportKey.bytes)
  );
}
class si {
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
    re(t, 64, "OPAQUE registration response"), await ce.ready;
    try {
      const o = ce.client.finishRegistration({
        password: i,
        clientRegistrationState: n,
        registrationResponse: t,
        identifiers: yt(this.#r),
        keyStretching: Me.keyStretching
      });
      return re(o.registrationRecord, 192, "OPAQUE registration record"), Yt(o.serverStaticPublicKey, r), {
        registrationRecord: o.registrationRecord,
        serverStaticPublicKeyB64u: o.serverStaticPublicKey,
        exportKey: Gt(o.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Zi(e, t) {
  $t(e), lt(t), await ce.ready;
  const r = ce.client.startRegistration({ password: e });
  return re(r.registrationRequest, 32, "OPAQUE registration request"), re(r.clientRegistrationState, 64, "OPAQUE registration state"), {
    registrationRequest: r.registrationRequest,
    handle: new si(e, r.clientRegistrationState, t)
  };
}
class pi {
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
    re(t, 320, "OPAQUE login response"), await ce.ready;
    try {
      const o = ce.client.finishLogin({
        password: i,
        clientLoginState: n,
        loginResponse: t,
        identifiers: yt(this.#r),
        keyStretching: Me.keyStretching
      });
      if (!o)
        throw new Error("OPAQUE authentication failed");
      return re(o.finishLoginRequest, 64, "OPAQUE login finalization"), Yt(o.serverStaticPublicKey, r), {
        finishLoginRequest: o.finishLoginRequest,
        serverStaticPublicKeyB64u: o.serverStaticPublicKey,
        exportKey: Gt(o.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function en(e, t) {
  $t(e), lt(t), await ce.ready;
  const r = ce.client.startLogin({ password: e });
  return re(r.startLoginRequest, 96, "OPAQUE login request"), re(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new pi(e, r.clientLoginState, t)
  };
}
const Wt = "xchacha20poly1305-ietf", Xe = 1048576;
function zt(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protocol envelope must be an object");
  if (l(
    e,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), e.v !== 2 || e.alg !== Wt)
    throw new Error("Unsupported protocol envelope profile");
  const r = g(
    e.nonce_b64u,
    t.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), i = g(e.ciphertext_b64u);
  if (i.length < t.crypto_aead_xchacha20poly1305_ietf_ABYTES || i.length > Xe + t.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: i };
}
async function Y(e, t, r) {
  await p.ready;
  const i = p.randombytes_buf(p.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return ee(e, t, r, i);
}
async function ee(e, t, r, i) {
  await p.ready;
  const n = p;
  if (D(e, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), D(i, n.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(t instanceof Uint8Array) || t.length > Xe)
    throw new Error(`Protocol plaintext must not exceed ${Xe} bytes`);
  const o = n.crypto_aead_xchacha20poly1305_ietf_encrypt(
    t,
    r.bytes(),
    null,
    i,
    e
  );
  return {
    v: 2,
    alg: Wt,
    nonce_b64u: d(i),
    ciphertext_b64u: d(o)
  };
}
async function W(e, t, r) {
  await p.ready;
  const i = p;
  D(e, i.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: n, ciphertext: o } = zt(t, i);
  try {
    return i.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      o,
      r.bytes(),
      n,
      e
    );
  } catch {
    throw new Error("Protocol envelope authentication failed");
  }
}
async function tn(e) {
  await p.ready, zt(e, p);
  const t = JSON.stringify({
    v: e.v,
    alg: e.alg,
    nonce_b64u: e.nonce_b64u,
    ciphertext_b64u: e.ciphertext_b64u
  });
  return d(await ie(se(t)));
}
function Qt(e) {
  if (e.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function Jt(e, t) {
  const r = ai(e);
  try {
    return await v(r, t.bytes(), We);
  } finally {
    r.fill(0);
  }
}
async function di() {
  return await p.ready, new he(p.randombytes_buf(32));
}
function Rt(e) {
  return new he(e);
}
async function li(e, t, r) {
  Qt(r);
  const i = await Jt(t, r), n = G(e);
  try {
    return await Y(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function yi(e, t, r) {
  Qt(r);
  const i = await Jt(t, r);
  let n;
  try {
    return n = await W(i, e, r), new he(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function rn(e, t, r, i, n) {
  const o = await yi(e, t, r);
  try {
    return await li(o, i, n);
  } finally {
    o.dispose();
  }
}
function Xt(e) {
  if (e.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Zt(e, t) {
  const r = G(e);
  try {
    return await v(r, t.bytes(), ze);
  } finally {
    r.fill(0);
  }
}
async function ui(e, t, r) {
  Xt(r), D(t, 32, "Object encryption key");
  const i = await Zt(e, r);
  try {
    return await Y(i, t, r);
  } finally {
    i.fill(0);
  }
}
async function fi(e, t, r) {
  Xt(r);
  const i = await Zt(e, r);
  let n;
  try {
    return n = await W(i, t, r), D(n, 32, "Object encryption key"), n;
  } catch (o) {
    throw n?.fill(0), o;
  } finally {
    i.fill(0);
  }
}
const er = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, hi = /^[A-Z][A-Z0-9_]*$/, gi = "";
class tr {
  #e;
  #t;
  constructor(t, r) {
    if (!er.test(t) || r.length !== 32) throw new Error("Metadata lookup key is invalid");
    this.#e = t, this.#t = new Uint8Array(r), Object.freeze(this);
  }
  get isDisposed() {
    return this.#t === null;
  }
  dispose() {
    this.#t?.fill(0), this.#t = null;
  }
  ownerId() {
    return this.#e;
  }
  copyKey() {
    if (!this.#t) throw new Error("Metadata lookup key has been disposed");
    return new Uint8Array(this.#t);
  }
}
function rr(e) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Metadata lookup account binding is invalid");
  l(
    e,
    ["deploymentId", "ownerId", "rootEpoch"],
    "Metadata lookup account binding"
  ), nt(e);
}
async function ir(e, t) {
  const r = G(e);
  try {
    return await v(
      r,
      at(t).bytes(),
      Lr
    );
  } finally {
    r.fill(0);
  }
}
async function wi(e, t) {
  rr(t), await p.ready;
  const r = at(t), i = await ir(e, t), n = p.randombytes_buf(32);
  try {
    return await Y(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function nr(e, t, r) {
  rr(t);
  const i = at(t), n = await ir(e, t);
  let o;
  try {
    if (o = await W(n, r, i), o.length !== 32) throw new Error("Metadata lookup key has invalid length");
    return new tr(t.ownerId, o);
  } finally {
    n.fill(0), o?.fill(0);
  }
}
function te(e, t) {
  if (typeof e != "string" || !er.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function mi(e, t) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Private lookup input is invalid");
  const r = t;
  if (typeof r.value != "string") throw new Error("Private lookup value must be a string");
  const i = r.value.trim().replace(/\s+/g, " ").toLowerCase();
  let n;
  switch (r.kind) {
    case "item_label":
      if (l(r, ["kind", "category", "value"], "Private lookup input"), r.category !== "map_node" && r.category !== "attachment")
        throw new Error("Private lookup item category is invalid");
      n = [r.category];
      break;
    case "document_folder_name":
      l(r, ["kind", "mapId", "parentId", "value"], "Private lookup input"), te(r.mapId, "mapId"), r.parentId !== "root" && te(r.parentId, "parentId"), n = [r.mapId, r.parentId];
      break;
    case "map_tag_name":
      l(r, ["kind", "mapId", "value"], "Private lookup input"), te(r.mapId, "mapId"), n = [r.mapId];
      break;
    case "map_view_name":
      l(r, ["kind", "mapId", "value"], "Private lookup input"), te(r.mapId, "mapId"), n = [r.mapId];
      break;
    case "map_view_group_name":
      l(r, ["kind", "viewId", "value"], "Private lookup input"), te(r.viewId, "viewId"), n = [r.viewId];
      break;
    case "relationship_role":
      if (l(
        r,
        ["kind", "mapId", "lowId", "highId", "direction", "value"],
        "Private lookup input"
      ), te(r.mapId, "mapId"), te(r.lowId, "lowId"), te(r.highId, "highId"), r.lowId >= r.highId)
        throw new Error("Private lookup endpoints must be distinct and ascending");
      if (!["forward", "reverse", "symmetric"].includes(r.direction))
        throw new Error("Private lookup direction is invalid");
      if (!hi.test(r.value) || r.value === "CONTAINS")
        throw new Error("Private lookup relationship role is invalid");
      n = [
        r.mapId,
        r.lowId,
        r.highId,
        r.direction
      ];
      break;
    default:
      throw new Error("Private lookup kind is unsupported");
  }
  return i ? ["atlaset-private-lookup-v1", r.kind, e, ...n, i].join(gi) : null;
}
async function bi(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== 32) throw new Error("Metadata lookup key is invalid");
  te(t, "ownerId");
  const i = mi(t, r);
  if (i === null) return null;
  const n = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(e).buffer,
    { name: "HMAC", hash: "SHA-256" },
    !1,
    ["sign"]
  ), o = new Uint8Array(await crypto.subtle.sign(
    "HMAC",
    n,
    new TextEncoder().encode(i)
  ));
  return Array.from(o, (s) => s.toString(16).padStart(2, "0")).join("");
}
async function Ei(e, t) {
  if (!(e instanceof tr)) throw new Error("Metadata lookup key is not package-owned");
  const r = e.copyKey();
  try {
    return await bi(r, e.ownerId(), t);
  } finally {
    r.fill(0);
  }
}
const He = "x25519-xsalsa20poly1305-sealedbox", Ze = 65536;
async function nn() {
  await p.ready;
  const e = p.crypto_box_keypair(), t = {
    publicKeyB64u: d(e.publicKey),
    privateKey: new ke(e.privateKey)
  };
  return e.privateKey.fill(0), t;
}
function on(e) {
  return new ke(g(e, 32));
}
async function Fe(e) {
  await p.ready, D(e, p.crypto_box_SEEDBYTES, "Recipient key seed");
  const t = p.crypto_box_seed_keypair(e), r = {
    publicKeyB64u: d(t.publicKey),
    privateKeyB64u: d(t.privateKey)
  };
  return t.privateKey.fill(0), r;
}
function or(e, t) {
  if (!(t instanceof Uint8Array) || t.length > Ze)
    throw new Error(`Sealed grant payload must not exceed ${Ze} bytes`);
  return Ce([
    "atlaset",
    2,
    "sealed-grant",
    d(e.bytes()),
    d(t)
  ]);
}
function Ii(e, t) {
  let r;
  try {
    r = JSON.parse(Bt(t));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const i = g(r[3]);
  if (!pe(i, e.bytes()))
    throw new Error("Sealed grant context does not match");
  const n = g(r[4]);
  if (n.length > Ze)
    throw new Error("Sealed grant payload is too large");
  return n;
}
async function ut(e, t, r) {
  await p.ready;
  const i = g(t, p.crypto_box_PUBLICKEYBYTES), n = p.crypto_box_seal(or(r, e), i);
  return { v: 2, alg: He, ciphertext_b64u: d(n) };
}
async function $e(e, t, r, i) {
  await p.ready;
  const n = p;
  D(i, n.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const o = g(
    t,
    n.crypto_box_PUBLICKEYBYTES
  ), s = n.crypto_box_seed_keypair(i), u = new Uint8Array(s.publicKey.length + o.length);
  u.set(s.publicKey), u.set(o, s.publicKey.length);
  const E = n.crypto_generichash(n.crypto_box_NONCEBYTES, u), K = n.crypto_box_easy(
    or(r, e),
    E,
    o,
    s.privateKey
  ), C = new Uint8Array(s.publicKey.length + K.length);
  return C.set(s.publicKey), C.set(K, s.publicKey.length), s.privateKey.fill(0), E.fill(0), u.fill(0), { v: 2, alg: He, ciphertext_b64u: d(C) };
}
async function ar(e, t, r, i) {
  if (await p.ready, !e || typeof e != "object" || Array.isArray(e))
    throw new Error("Sealed grant must be an object");
  if (l(
    e,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), e.v !== 2 || e.alg !== He)
    throw new Error("Unsupported sealed grant profile");
  const n = g(t, p.crypto_box_PUBLICKEYBYTES), o = dt(r), s = g(e.ciphertext_b64u);
  try {
    const u = p.crypto_box_seal_open(s, n, o);
    if (!u)
      throw new Error("Sealed grant authentication failed");
    return Ii(i, u);
  } catch (u) {
    throw u instanceof Error && u.message.includes("context") ? u : new Error("Sealed grant authentication failed");
  } finally {
    o.fill(0);
  }
}
async function an(e, t, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return D(e, 32, "Object encryption key"), ut(e, t, r);
}
async function cn(e, t, r, i) {
  if (i.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  const n = await ar(
    e,
    t,
    r,
    i
  );
  return D(n, 32, "Object encryption key"), n;
}
const Te = "atlaset-account-migration-catalogue-v1", fe = "atlaset-account-migration-catalogue-v2", et = "retained-account-hierarchy-rotation", Ae = /^[a-z][a-z0-9_]{0,63}$/, tt = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/, P = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Ee = /^[0-9a-f]{64}$/, L = "", ki = 48;
class cr {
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
function sr(e) {
  return Array.from(e, (t) => t.toString(16).padStart(2, "0")).join("");
}
function O(e) {
  return `${e.family}${L}${e.objectId}${L}${e.objectVersion}`;
}
function ue(e, t, r = 0) {
  if (!Number.isSafeInteger(e) || e < r) throw new Error(`${t} is invalid`);
}
function S(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error(`${t} must be an object`);
}
function we(e, t) {
  if (S(e, t), l(e, ["algorithm", "ciphertext", "nonce"], t), e.algorithm !== "xsalsa20-poly1305" || typeof e.ciphertext != "string" || typeof e.nonce != "string")
    throw new Error(`${t} is unsupported or malformed`);
}
function _i(e) {
  switch (S(e, "Migration lookup adapter"), e.kind) {
    case "item_label":
      if (l(e, ["kind", "category"], "Migration lookup adapter"), e.category !== "map_node" && e.category !== "attachment")
        throw new Error("Migration lookup category is invalid");
      return;
    case "document_folder_name":
      if (l(e, ["kind", "mapId", "parentId"], "Migration lookup adapter"), !P.test(e.mapId) || e.parentId !== "root" && !P.test(e.parentId))
        throw new Error("Migration lookup folder scope is invalid");
      return;
    case "map_tag_name":
      if (l(e, ["kind", "mapId"], "Migration lookup adapter"), !P.test(e.mapId)) throw new Error("Migration lookup map scope is invalid");
      return;
    case "map_view_name":
      if (l(e, ["kind", "mapId"], "Migration lookup adapter"), !P.test(e.mapId)) throw new Error("Migration View lookup scope is invalid");
      return;
    case "map_view_group_name":
      if (l(e, ["kind", "viewId"], "Migration lookup adapter"), !P.test(e.viewId)) throw new Error("Migration Group lookup scope is invalid");
      return;
    case "relationship_role":
      if (l(e, ["kind", "mapId", "lowId", "highId"], "Migration lookup adapter"), !P.test(e.mapId) || !P.test(e.lowId) || !P.test(e.highId) || e.lowId >= e.highId)
        throw new Error("Migration lookup relationship scope is invalid");
      return;
    case "relationship_containment":
      if (l(e, ["kind", "mapId", "sourceId", "targetId"], "Migration lookup adapter"), !P.test(e.mapId) || !P.test(e.sourceId) || !P.test(e.targetId) || e.sourceId === e.targetId)
        throw new Error("Migration containment scope is invalid");
      return;
    default:
      throw new Error("Migration lookup adapter is unsupported");
  }
}
function vi(e) {
  switch (e.kind) {
    case "item_label":
      return [e.kind, e.category];
    case "document_folder_name":
      return [e.kind, e.mapId, e.parentId];
    case "map_tag_name":
      return [e.kind, e.mapId];
    case "map_view_name":
      return [e.kind, e.mapId];
    case "map_view_group_name":
      return [e.kind, e.viewId];
    case "relationship_role":
      return [e.kind, e.mapId, e.lowId, e.highId];
    case "relationship_containment":
      return [
        e.kind,
        e.mapId,
        e.sourceId,
        e.targetId
      ];
  }
}
function Ki(e, t) {
  switch (S(e, "Migration adapter"), e.kind) {
    case "legacy-object":
      t === Te ? l(e, ["kind"], "Migration adapter") : (l(
        e,
        e.lookup === void 0 ? ["kind"] : ["kind", "lookup"],
        "Migration adapter"
      ), e.lookup !== void 0 && _i(e.lookup));
      return;
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      l(e, ["kind"], "Migration adapter");
      return;
    case "legacy-attachment":
      l(e, ["kind", "parentFamily", "parentObjectId", "parentObjectVersion"], "Migration adapter");
      return;
    case "key-reference":
      l(e, ["kind", "targetFamily", "targetObjectId", "targetObjectVersion"], "Migration adapter");
      return;
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      l(e, ["kind", "groupId"], "Migration adapter");
      return;
    case "recipient-grant":
      l(e, [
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
function xi(e, t) {
  switch (e.kind) {
    case "legacy-object":
      return t === Te ? [e.kind] : [e.kind, e.lookup ? vi(e.lookup) : null];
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
function Ri(e) {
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
      xi(t.adapter, e.schema)
    ])
  ];
}
async function pr(e) {
  return sr(await ie(Ce(Ri(e))));
}
function ji(e, t) {
  if (S(e, "Migration catalogue entry"), l(e, [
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
  ], "Migration catalogue entry"), !Ae.test(e.family)) throw new Error("Migration entry family is invalid");
  if (typeof e.objectId != "string" || !tt.test(e.objectId))
    throw new Error("Migration entry objectId is invalid");
  if (ue(e.objectVersion, "Migration entry objectVersion", 1), !["rotate", "recreate", "retire", "preserve"].includes(e.disposition))
    throw new Error("Migration entry disposition is unsupported");
  if (!Ee.test(e.sourceDigestHex)) throw new Error("Migration source digest is invalid");
  if (ue(e.sourceBytes, "Migration sourceBytes"), typeof e.requiresKey != "boolean" || typeof e.keyPresent != "boolean" || typeof e.isBlob != "boolean")
    throw new Error("Migration entry flags are invalid");
  if (e.blockerCode !== null || e.requiresKey && !e.keyPresent)
    throw new Error("Migration catalogue contains a blocked or missing-key entry");
  const r = e.adapter;
  if (Ki(r, t), t === fe && r.kind === "legacy-object") {
    const i = {
      content_item: "item_label",
      content_unmapped_item: "item_label",
      content_document_folder: "document_folder_name",
      content_map_tag: "map_tag_name",
      content_map_view_group: "map_view_group_name"
    }, n = /* @__PURE__ */ new Set([
      "content_annotation",
      "content_chat_session",
      "content_map_view",
      "content_table_configuration",
      "content_unmapped_system_item"
    ]), o = e.family === "content_relationship" && (r.lookup?.kind === "relationship_role" || r.lookup?.kind === "relationship_containment");
    if (i[e.family] && r.lookup?.kind !== i[e.family] || e.family === "content_relationship" && !o || e.family === "content_map_view" && r.lookup !== void 0 && r.lookup.kind !== "map_view_name" || n.has(e.family) && e.family !== "content_map_view" && r.lookup !== void 0 || !i[e.family] && !n.has(e.family) && e.family !== "content_relationship")
      throw new Error("Migration object lookup adapter is unsupported or missing");
  }
  if (r.kind === "legacy-object" && (e.disposition !== "rotate" || !e.requiresKey || e.isBlob))
    throw new Error("Legacy object adapter does not match its manifest entry");
  if (r.kind === "legacy-attachment" && (e.disposition !== "rotate" || !e.requiresKey || !e.isBlob))
    throw new Error("Legacy attachment adapter does not match its manifest entry");
  if (r.kind === "legacy-metadata-key" && (e.disposition !== "rotate" || !e.requiresKey))
    throw new Error("Metadata-key adapter does not match its manifest entry");
  if (r.kind === "retire" && e.disposition !== "retire") throw new Error("Retire adapter mismatch");
  if (r.kind === "preserve" && e.disposition !== "preserve") throw new Error("Preserve adapter mismatch");
  if (r.kind === "recreate-sharing-public" && e.disposition !== "recreate")
    throw new Error("Sharing public-key adapter must recreate authority");
  if (r.kind === "rotate-sharing-private" && e.disposition !== "rotate")
    throw new Error("Sharing private-key adapter must rotate authority");
  if (r.kind === "key-reference" && e.disposition !== "rotate")
    throw new Error("Key reference adapter must rotate authority");
  if (r.kind === "recipient-grant" && e.disposition !== "recreate")
    throw new Error("Recipient-grant adapter must recreate authority");
}
async function ft(e) {
  if (S(e, "Account migration catalogue"), l(e, [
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
  ], "Account migration catalogue"), !e || e.schema !== Te && e.schema !== fe)
    throw new Error("Unsupported account migration catalogue");
  if (nt({
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }), !P.test(e.operationId))
    throw new Error("Migration operationId is invalid");
  if (ue(e.sourceRootEpoch, "sourceRootEpoch"), ue(e.targetRootEpoch, "targetRootEpoch", 1), e.targetRootEpoch <= e.sourceRootEpoch) throw new Error("Migration target epoch must advance");
  if (e.purpose !== et) throw new Error("Migration purpose is unsupported");
  if (!Ee.test(e.sourceManifestDigestHex))
    throw new Error("Migration source manifest digest is invalid");
  if (!Array.isArray(e.entries) || e.entries.length < 1 || e.entries.length > 1e5)
    throw new Error("Migration catalogue size is invalid");
  let t = "";
  const r = /* @__PURE__ */ new Set();
  for (const o of e.entries) {
    ji(o, e.schema);
    const s = O(o);
    if (r.has(s)) throw new Error("Migration catalogue contains a duplicate entry");
    if (t && s <= t) throw new Error("Migration catalogue is not canonically ordered");
    r.add(s), t = s;
  }
  if (!Ee.test(e.digestHex) || await pr(e) !== e.digestHex)
    throw new Error("Migration catalogue digest does not match");
  for (const o of e.entries) {
    const s = o.adapter;
    if ("targetFamily" in s) {
      if (!Ae.test(s.targetFamily) || !tt.test(s.targetObjectId))
        throw new Error("Migration adapter target is invalid");
      ue(s.targetObjectVersion, "Migration adapter targetObjectVersion", 1);
    }
    if (s.kind === "legacy-attachment") {
      if (!Ae.test(s.parentFamily) || !tt.test(s.parentObjectId))
        throw new Error("Migration attachment parent is invalid");
      ue(s.parentObjectVersion, "Migration attachment parentObjectVersion", 1);
    }
    if ((s.kind === "recreate-sharing-public" || s.kind === "rotate-sharing-private") && !P.test(s.groupId))
      throw new Error("Migration sharing groupId is invalid");
    if (s.kind === "recipient-grant") {
      if (!P.test(s.recipientId) || !P.test(s.recipientKeyId))
        throw new Error("Migration recipient grant identity is invalid");
      g(s.recipientPublicKeyB64u, 32);
    }
    if ("targetFamily" in s) {
      const u = `${s.targetFamily}${L}${s.targetObjectId}${L}${s.targetObjectVersion}`;
      if (!r.has(u)) throw new Error("Migration adapter references an absent object");
    }
    if (s.kind === "legacy-attachment") {
      const u = `${s.parentFamily}${L}${s.parentObjectId}${L}${s.parentObjectVersion}`;
      if (!r.has(u)) throw new Error("Migration attachment references an absent parent");
    }
  }
  if (e.schema === fe && e.entries.filter((o) => o.adapter.kind === "legacy-metadata-key").length !== 1)
    throw new Error("Migration lookup authority is missing or duplicated");
  const i = e.entries.flatMap((o) => o.adapter.kind === "recreate-sharing-public" ? [{ entry: o, groupId: o.adapter.groupId }] : []), n = e.entries.flatMap((o) => o.adapter.kind === "rotate-sharing-private" ? [{ entry: o, groupId: o.adapter.groupId }] : []);
  if (i.length !== n.length || i.some((o) => !n.some((s) => s.groupId === o.groupId)))
    throw new Error("Migration sharing hierarchy is incomplete");
  if (i.length > 1) throw new Error("Multiple migration sharing hierarchies are unsupported");
}
async function sn(e, t) {
  if (await p.ready, typeof e != "string" || e.length < 1) throw new Error("Migration password is required");
  if (!(t instanceof Uint8Array) || t.length !== p.crypto_pwhash_SALTBYTES)
    throw new Error(`Migration salt must be ${p.crypto_pwhash_SALTBYTES} bytes`);
  const r = p.from_string(e), i = p.crypto_pwhash(
    32,
    r,
    t,
    p.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    p.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    p.crypto_pwhash_ALG_DEFAULT
  );
  try {
    return new cr(i);
  } finally {
    i.fill(0), r.fill(0);
  }
}
function dr(e) {
  if (!(e instanceof cr)) throw new Error("Legacy migration key is not package-owned");
  return e.copy();
}
async function Re(e, t) {
  await p.ready;
  let r;
  try {
    r = p.from_base64(t);
  } catch {
    throw new Error("Legacy envelope is invalid");
  }
  if (r.length <= p.crypto_secretbox_NONCEBYTES + p.crypto_secretbox_MACBYTES)
    throw new Error("Legacy envelope is invalid");
  const i = r.slice(0, p.crypto_secretbox_NONCEBYTES), n = r.slice(p.crypto_secretbox_NONCEBYTES), o = p.crypto_secretbox_open_easy(n, i, e);
  if (!o) throw new Error("Legacy envelope authentication failed");
  return o;
}
function ht(e) {
  return {
    operationId: e.operationId,
    sourceRootEpoch: e.sourceRootEpoch,
    targetRootEpoch: e.targetRootEpoch,
    manifestDigestHex: e.digestHex,
    purpose: e.purpose
  };
}
async function Be(e, t) {
  const r = G(e);
  try {
    return await v(r, t.bytes(), Je);
  } finally {
    r.fill(0);
  }
}
async function Pi(e, t, r) {
  if (r.kind !== "migration-secret") throw new Error("Migration secret context is required");
  if (ii(r) !== "sharing-private-key")
    throw new Error("Migration sharing-private-key context is required");
  const i = await Be(e, r);
  let n;
  try {
    n = await W(i, t, r);
    const o = p.crypto_scalarmult_base(n), s = g(ni(r), 32);
    try {
      if (!pe(o, s))
        throw new Error("Migrated sharing private key does not match its pinned public key");
    } finally {
      o.fill(0), s.fill(0);
    }
    return new ke(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function lr(e) {
  const t = {
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  };
  return le(t, {
    ...ht(e),
    secretKind: "target-root",
    family: "account_root",
    objectId: e.ownerId,
    objectVersion: e.targetRootEpoch
  });
}
async function Si(e, t, r) {
  await ft(r);
  const i = dr(e);
  let n;
  try {
    return n = await W(i, t, lr(r)), new he(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function X(e) {
  return sr(await ie(Ce(e)));
}
function oe(e) {
  return [e.v, e.alg, e.nonce_b64u, e.ciphertext_b64u];
}
function Oi(e) {
  return [e.algorithm, e.nonce, e.ciphertext];
}
function ae(e) {
  return [e.v, e.algorithm, e.slot, Oi(e.envelope)];
}
function yr(e) {
  return [e.family, e.objectId, e.objectVersion, e.lookupHash];
}
function Ai(e, t) {
  if (S(t, "Migration lookup payload"), e.kind === "item_label") {
    if (typeof t.label != "string") throw new Error("Migrated item label is missing");
    return { kind: e.kind, category: e.category, value: t.label };
  }
  if (e.kind === "document_folder_name") {
    if (typeof t.name != "string") throw new Error("Migrated folder name is missing");
    return { kind: e.kind, mapId: e.mapId, parentId: e.parentId, value: t.name };
  }
  if (e.kind === "map_tag_name") {
    if (typeof t.name != "string") throw new Error("Migrated tag name is missing");
    return { kind: e.kind, mapId: e.mapId, value: t.name };
  }
  if (e.kind === "map_view_name" || e.kind === "map_view_group_name") {
    if (t.version !== 1 || typeof t.name != "string")
      throw new Error("Migrated View or Group name is missing");
    return e.kind === "map_view_name" ? { kind: e.kind, mapId: e.mapId, value: t.name } : { kind: e.kind, viewId: e.viewId, value: t.name };
  }
  const r = t.role ?? t.relationshipType, i = t.sourceId ?? t.sourceItemId, n = t.targetId ?? t.targetItemId;
  if (typeof r != "string" || typeof i != "string" || typeof n != "string" || t.mapId !== e.mapId || t.role !== void 0 && t.relationshipType !== void 0 && t.role !== t.relationshipType || t.sourceId !== void 0 && t.sourceItemId !== void 0 && t.sourceId !== t.sourceItemId || t.targetId !== void 0 && t.targetItemId !== void 0 && t.targetId !== t.targetItemId)
    throw new Error("Migrated relationship lookup payload is incomplete");
  if (e.kind === "relationship_containment") {
    if (r !== "CONTAINS" || i !== e.sourceId || n !== e.targetId)
      throw new Error("Migrated containment does not match its catalogue");
    return null;
  }
  if (r === "CONTAINS") throw new Error("Containment cannot use a relationship role lookup");
  const o = i === e.lowId && n === e.highId, s = i === e.highId && n === e.lowId;
  if (!o && !s) throw new Error("Migrated relationship endpoints do not match");
  const E = (/* @__PURE__ */ new Set([
    "IS_SPOUSE_OR_CIVIL_PARTNER_OF",
    "IS_DOMESTIC_PARTNER_OF",
    "IS_FAMILY_RELATED_TO",
    "IS_BUSINESS_PARTNER_OF",
    "IS_CO_OWNER_WITH"
  ])).has(r) ? "symmetric" : o ? "forward" : "reverse";
  if (t.direction !== void 0 && t.direction !== E)
    throw new Error("Migrated relationship direction does not match its endpoints");
  return {
    kind: e.kind,
    mapId: e.mapId,
    lowId: e.lowId,
    highId: e.highId,
    direction: E,
    value: r
  };
}
async function ur(e, t, r) {
  if (t.adapter.kind !== "legacy-object" || !t.adapter.lookup)
    throw new Error("Migration lookup adapter is missing");
  const i = Ai(t.adapter.lookup, r);
  if (i === null) return null;
  const n = await Ei(e, i);
  if (n === null) throw new Error("Migration lookup value is empty");
  return {
    family: t.family,
    objectId: t.objectId,
    objectVersion: t.objectVersion,
    lookupHash: n
  };
}
function fr(e) {
  return [e.v, e.alg, e.ciphertext_b64u];
}
function je(e, t) {
  if (S(e, t), l(e, ["v", "algorithm", "slot", "envelope"], t), e.v !== 1 || e.algorithm !== "xsalsa20-poly1305" || typeof e.slot != "string" || !Ae.test(e.slot))
    throw new Error(`${t} is unsupported or malformed`);
  we(e.envelope, `${t} envelope`);
}
function jt(e, t, r) {
  const i = O(t);
  if (e && i <= e) throw new Error(`${r} is duplicated or not canonically ordered`);
  return i;
}
async function pn(e, t, r) {
  await p.ready, await ft(t);
  const i = t.schema === fe;
  if (S(r, "Staged account hierarchy"), l(r, [
    "v",
    "targetRootEnvelope",
    "sourceManifestDigestHex",
    "catalogueDigestHex",
    "stagingDigestHex",
    "stagedObjects",
    "stagedAttachments",
    "recipientGrants",
    "metadataLookupKeyEnvelope",
    "sharingHierarchy",
    ...i ? ["stagedLookups"] : []
  ], "Staged account hierarchy"), r.v !== 1 || r.sourceManifestDigestHex !== t.sourceManifestDigestHex || r.catalogueDigestHex !== t.digestHex || !Ee.test(r.stagingDigestHex) || !Array.isArray(r.stagedObjects) || i && !Array.isArray(r.stagedLookups) || !Array.isArray(r.stagedAttachments) || !Array.isArray(r.recipientGrants))
    throw new Error("Staged account hierarchy does not match its catalogue");
  const n = t.entries.filter((f) => f.adapter.kind === "legacy-object"), o = n.filter((f) => f.adapter.kind === "legacy-object" && f.adapter.lookup !== void 0 && f.adapter.lookup.kind !== "relationship_containment"), s = t.entries.filter((f) => f.adapter.kind === "legacy-attachment"), u = t.entries.filter((f) => f.adapter.kind === "recipient-grant"), E = t.entries.filter((f) => f.adapter.kind === "legacy-metadata-key"), K = t.entries.filter((f) => f.adapter.kind === "recreate-sharing-public"), C = t.entries.filter((f) => f.adapter.kind === "rotate-sharing-private");
  if (r.stagedObjects.length !== n.length || i && r.stagedLookups?.length !== o.length || r.stagedAttachments.length !== s.length || r.recipientGrants.length !== u.length || r.metadataLookupKeyEnvelope !== null != (E.length === 1) || r.sharingHierarchy !== null != (K.length === 1))
    throw new Error("Staged account hierarchy is incomplete or contains extras");
  const H = await Si(
    e,
    r.targetRootEnvelope,
    t
  ), N = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, V = ht(t), B = /* @__PURE__ */ new Map(), q = [];
  let z = null;
  try {
    i && (z = await nr(
      H,
      N,
      r.metadataLookupKeyEnvelope
    ));
    let f = "";
    for (const a of r.stagedObjects) {
      if (S(a, "Staged migration object"), l(a, [
        "v",
        "family",
        "objectId",
        "objectVersion",
        "sourceDigestHex",
        "wrappedOek",
        "ciphertext",
        "outputDigestHex"
      ], "Staged migration object"), a.v !== 1 || typeof a.family != "string" || typeof a.objectId != "string" || !Number.isSafeInteger(a.objectVersion) || typeof a.sourceDigestHex != "string" || typeof a.outputDigestHex != "string" || !Array.isArray(a.ciphertext) || a.ciphertext.length < 1 || a.ciphertext.length > 256)
        throw new Error("Staged migration object is malformed");
      f = jt(f, a, "Staged migration objects");
      const h = n.find((c) => O(c) === O(a));
      if (!h || a.sourceDigestHex !== h.sourceDigestHex)
        throw new Error("Staged migration object does not match its catalogue");
      const b = await fi(
        H,
        a.wrappedOek,
        ot(N, a.objectId)
      );
      try {
        const c = /* @__PURE__ */ new Set();
        let y;
        for (const m of a.ciphertext) {
          if (je(m, "Staged migration ciphertext"), c.has(m.slot)) throw new Error("Staged migration ciphertext slot is duplicated");
          c.add(m.slot);
          const w = await ne(m.envelope, b);
          m.slot === "encrypted_data" && (y = w);
        }
        if (i && h.adapter.kind === "legacy-object" && h.adapter.lookup) {
          if (y === void 0 || !z)
            throw new Error("Staged migration lookup source is missing");
          const m = await ur(z, h, y);
          m && q.push(m);
        }
        const I = await X([
          1,
          t.digestHex,
          a.family,
          a.objectId,
          a.objectVersion,
          a.sourceDigestHex,
          oe(a.wrappedOek),
          a.ciphertext.map(ae)
        ]);
        if (a.outputDigestHex !== I) throw new Error("Staged migration object digest does not match");
        B.set(O(a), new Uint8Array(b));
      } finally {
        b.fill(0);
      }
    }
    if (i)
      for (let a = 0; a < q.length; a++) {
        const h = r.stagedLookups[a];
        S(h, "Staged migration lookup"), l(
          h,
          ["family", "objectId", "objectVersion", "lookupHash"],
          "Staged migration lookup"
        );
        const b = q[a];
        if (h.family !== b.family || h.objectId !== b.objectId || h.objectVersion !== b.objectVersion || typeof h.lookupHash != "string" || !Ee.test(h.lookupHash) || h.lookupHash !== b.lookupHash)
          throw new Error("Staged migration lookup does not match its encrypted source");
      }
    f = "";
    for (const a of r.stagedAttachments) {
      if (S(a, "Staged migration attachment"), l(a, [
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
        ...i ? ["encryptedMetadata"] : [],
        "outputDigestHex"
      ], "Staged migration attachment"), a.v !== 1 || typeof a.family != "string" || typeof a.objectId != "string" || !Number.isSafeInteger(a.objectVersion) || typeof a.sourceDigestHex != "string" || typeof a.parentFamily != "string" || typeof a.parentObjectId != "string" || !Number.isSafeInteger(a.parentObjectVersion) || typeof a.outputDigestHex != "string")
        throw new Error("Staged migration attachment is malformed");
      f = jt(f, a, "Staged migration attachments");
      const h = s.find((w) => O(w) === O(a));
      if (!h || h.adapter.kind !== "legacy-attachment" || a.sourceDigestHex !== h.sourceDigestHex || a.parentFamily !== h.adapter.parentFamily || a.parentObjectId !== h.adapter.parentObjectId || a.parentObjectVersion !== h.adapter.parentObjectVersion)
        throw new Error("Staged migration attachment does not match its catalogue");
      if (je(a.encryptedFileKey, "Staged migration file-key ciphertext"), je(a.encryptedFileData, "Staged migration file-data ciphertext"), i && a.encryptedMetadata !== null && (je(a.encryptedMetadata, "Staged migration metadata ciphertext"), a.encryptedMetadata?.slot !== "encrypted_data"))
        throw new Error("Staged migration metadata slot is invalid");
      if (a.encryptedFileKey.slot !== "encrypted_file_key" || a.encryptedFileData.slot !== "encrypted_file_data")
        throw new Error("Staged migration attachment slots are invalid");
      const b = `${a.parentFamily}${L}${a.parentObjectId}${L}${a.parentObjectVersion}`, c = B.get(b);
      if (!c) throw new Error("Staged migration attachment parent key is unavailable");
      i && a.encryptedMetadata && await ne(a.encryptedMetadata.envelope, c);
      const y = await ne(a.encryptedFileKey.envelope, c);
      if (!y || typeof y != "object" || Array.isArray(y) || Object.keys(y).length !== 1 || !Array.isArray(y.dek) || y.dek.length !== 32 || y.dek.some((w) => !Number.isInteger(w) || w < 0 || w > 255))
        throw new Error("Staged migration attachment key payload is invalid");
      const I = Uint8Array.from(y.dek);
      try {
        await ne(a.encryptedFileData.envelope, I);
      } finally {
        I.fill(0);
      }
      const m = await X([
        1,
        t.digestHex,
        a.family,
        a.objectId,
        a.objectVersion,
        a.sourceDigestHex,
        a.parentFamily,
        a.parentObjectId,
        a.parentObjectVersion,
        ae(a.encryptedFileKey),
        ae(a.encryptedFileData),
        ...i ? [a.encryptedMetadata ? ae(a.encryptedMetadata) : null] : []
      ]);
      if (a.outputDigestHex !== m) throw new Error("Staged migration attachment digest does not match");
    }
    if (r.metadataLookupKeyEnvelope && !i) {
      const a = E[0], h = le(N, {
        ...V,
        secretKind: "metadata-lookup-key",
        family: a.family,
        objectId: a.objectId,
        objectVersion: a.objectVersion
      }), b = await Be(H, h);
      let c;
      try {
        if (c = await W(b, r.metadataLookupKeyEnvelope, h), c.length !== 32) throw new Error("Staged metadata lookup key has invalid length");
      } finally {
        b.fill(0), c?.fill(0);
      }
    }
    if (r.sharingHierarchy) {
      const a = r.sharingHierarchy;
      S(a, "Staged sharing hierarchy"), l(a, [
        "v",
        "groupId",
        "publicKeyB64u",
        "privateKeyEnvelope",
        "outputDigestHex"
      ], "Staged sharing hierarchy");
      const h = K[0], b = C[0];
      if (a.v !== 1 || h.adapter.kind !== "recreate-sharing-public" || b.adapter.kind !== "rotate-sharing-private" || a.groupId !== h.adapter.groupId || a.groupId !== b.adapter.groupId || typeof a.publicKeyB64u != "string" || typeof a.outputDigestHex != "string")
        throw new Error("Staged sharing hierarchy does not match its catalogue");
      g(a.publicKeyB64u, 32);
      const c = await X([
        1,
        t.digestHex,
        a.groupId,
        a.publicKeyB64u,
        oe(a.privateKeyEnvelope)
      ]);
      if (a.outputDigestHex !== c) throw new Error("Staged sharing hierarchy digest does not match");
      const y = le(N, {
        ...V,
        secretKind: "sharing-private-key",
        family: b.family,
        objectId: b.objectId,
        objectVersion: b.objectVersion,
        publicKeyB64u: a.publicKeyB64u
      });
      (await Pi(
        H,
        a.privateKeyEnvelope,
        y
      )).dispose();
    }
    const U = new Set(u);
    for (const a of r.recipientGrants) {
      if (S(a, "Staged migration recipient grant"), l(a, [
        "v",
        "family",
        "objectId",
        "objectVersion",
        "recipientId",
        "recipientKeyId",
        "recipientPublicKeyB64u",
        "grant",
        "outputDigestHex"
      ], "Staged migration recipient grant"), a.v !== 1 || typeof a.family != "string" || typeof a.objectId != "string" || !Number.isSafeInteger(a.objectVersion) || typeof a.recipientId != "string" || typeof a.recipientKeyId != "string" || typeof a.recipientPublicKeyB64u != "string" || typeof a.outputDigestHex != "string")
        throw new Error("Staged migration recipient grant is malformed");
      if (S(a.grant, "Staged migration sealed grant"), l(a.grant, ["v", "alg", "ciphertext_b64u"], "Staged migration sealed grant"), a.grant.v !== 2 || a.grant.alg !== He || typeof a.grant.ciphertext_b64u != "string")
        throw new Error("Staged migration sealed grant is unsupported");
      g(a.recipientPublicKeyB64u, 32);
      const h = g(a.grant.ciphertext_b64u);
      if (h.length <= ki || h.length > 65536)
        throw new Error("Staged migration sealed grant has invalid length");
      const b = [];
      for (const c of U) {
        if (c.adapter.kind !== "recipient-grant" || c.adapter.targetFamily !== a.family || c.adapter.targetObjectId !== a.objectId || c.adapter.targetObjectVersion !== a.objectVersion || c.adapter.recipientId !== a.recipientId || c.adapter.recipientKeyId !== a.recipientKeyId || c.adapter.recipientPublicKeyB64u !== a.recipientPublicKeyB64u) continue;
        const y = pt(N, {
          ...V,
          family: a.family,
          objectId: a.objectId,
          objectVersion: a.objectVersion,
          recipientId: a.recipientId,
          recipientKeyId: a.recipientKeyId,
          recipientPublicKeyB64u: a.recipientPublicKeyB64u
        });
        await X([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          y.kind,
          fr(a.grant)
        ]) === a.outputDigestHex && b.push(c);
      }
      if (b.length !== 1) throw new Error("Staged migration recipient grant does not match its catalogue");
      U.delete(b[0]);
    }
    if (U.size !== 0) throw new Error("Staged migration recipient grants are incomplete");
    const Q = await X([
      1,
      t.digestHex,
      oe(r.targetRootEnvelope),
      r.stagedObjects.map((a) => a.outputDigestHex),
      r.stagedAttachments.map((a) => a.outputDigestHex),
      r.recipientGrants.map((a) => a.outputDigestHex),
      r.metadataLookupKeyEnvelope ? oe(r.metadataLookupKeyEnvelope) : null,
      r.sharingHierarchy?.outputDigestHex ?? null,
      ...i ? [r.stagedLookups.map(yr)] : []
    ]);
    if (Q !== r.stagingDigestHex)
      throw new Error("Staged account hierarchy digest does not match");
    return {
      v: 1,
      targetRoot: H,
      sourceManifestDigestHex: r.sourceManifestDigestHex,
      catalogueDigestHex: r.catalogueDigestHex,
      stagingDigestHex: Q,
      targetRootEpoch: t.targetRootEpoch,
      stagedObjectCount: r.stagedObjects.length,
      ...i ? { stagedLookupCount: r.stagedLookups.length } : {},
      stagedAttachmentCount: r.stagedAttachments.length,
      recipientGrantCount: r.recipientGrants.length,
      metadataLookupKeyPresent: r.metadataLookupKeyEnvelope !== null,
      sharingHierarchyPresent: r.sharingHierarchy !== null
    };
  } catch (f) {
    throw H.dispose(), f;
  } finally {
    z?.dispose();
    for (const f of B.values()) f.fill(0);
  }
}
function Bi(e, t) {
  if (!Array.isArray(t)) throw new Error("Migration sources must be an array");
  const r = e.schema === fe, i = /* @__PURE__ */ new Map();
  for (const o of t) {
    S(o, "Migration source");
    const s = ["kind", "family", "objectId", "objectVersion", "sourceDigestHex"];
    if (o.kind === "legacy-object") {
      if (l(
        o,
        [
          ...s,
          "encryptedOek",
          "payloads",
          ...r && o.family === "content_relationship" ? ["legacyRelationship"] : []
        ],
        "Migration source"
      ), typeof o.encryptedOek != "string" || !Array.isArray(o.payloads) || o.payloads.length < 1 || o.payloads.length > 256)
        throw new Error("Migration object source is malformed");
      for (const K of o.payloads)
        S(K, "Migration object payload"), l(K, ["slot", "envelope"], "Migration object payload"), we(K.envelope, "Migration object envelope");
      if (r && o.family === "content_relationship" && (S(o.legacyRelationship, "Migration relationship source"), l(
        o.legacyRelationship,
        ["mapId", "sourceId", "targetId", "role"],
        "Migration relationship source"
      ), !P.test(o.legacyRelationship.mapId) || !P.test(o.legacyRelationship.sourceId) || !P.test(o.legacyRelationship.targetId) || typeof o.legacyRelationship.role != "string"))
        throw new Error("Migration relationship source is malformed");
    } else if (o.kind === "legacy-attachment")
      l(o, [
        ...s,
        "encryptedFileKey",
        "encryptedFileData",
        ...r ? ["encryptedMetadata"] : []
      ], "Migration source"), we(o.encryptedFileKey, "Migration attachment key envelope"), we(o.encryptedFileData, "Migration attachment data envelope"), r && o.encryptedMetadata !== null && we(o.encryptedMetadata, "Migration attachment metadata envelope");
    else if (o.kind === "legacy-metadata-key") {
      if (l(o, [...s, "encryptedMetadataLookupKey"], "Migration source"), typeof o.encryptedMetadataLookupKey != "string")
        throw new Error("Migration metadata-key source is malformed");
    } else
      throw new Error("Migration source adapter is unsupported");
    const u = O(o);
    if (i.has(u)) throw new Error("Migration sources contain a duplicate entry");
    const E = e.entries.find((K) => O(K) === u);
    if (!E || E.adapter.kind !== o.kind || E.sourceDigestHex !== o.sourceDigestHex)
      throw new Error("Migration source does not match the immutable catalogue");
    i.set(u, o);
  }
  const n = e.entries.filter((o) => ["legacy-object", "legacy-attachment", "legacy-metadata-key"].includes(o.adapter.kind));
  if (i.size !== n.length || n.some((o) => !i.has(O(o))))
    throw new Error("Migration sources are incomplete or contain extras");
  return i;
}
async function dn(e, t, r) {
  await p.ready, await ft(t);
  const i = t.schema === fe, n = Bi(t, r), o = dr(e), s = await di(), u = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, E = ht(t), K = /* @__PURE__ */ new Map(), C = [], H = [], N = [], V = [];
  let B = null, q = null, z = null;
  try {
    const f = t.entries.find((c) => c.adapter.kind === "legacy-metadata-key");
    if (i) {
      const c = n.get(O(f)), y = await Re(o, c.encryptedMetadataLookupKey);
      try {
        if (y.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
      } finally {
        y.fill(0);
      }
      B = await wi(s, u), q = await nr(s, u, B);
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-object") continue;
      const y = n.get(O(c)), I = await Re(o, y.encryptedOek), m = p.randombytes_buf(32);
      try {
        if (I.length !== 32) throw new Error("Legacy object key has invalid length");
        const w = /* @__PURE__ */ new Set(), M = [];
        let j;
        for (const R of y.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(R.slot) || w.has(R.slot))
            throw new Error("Migration payload slot is invalid or duplicated");
          w.add(R.slot);
          const F = await ne(R.envelope, I);
          R.slot === "encrypted_data" && (j = F), M.push({
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: R.slot,
            envelope: await xe(F, m)
          });
        }
        if (M.length < 1) throw new Error("Migration object has no ciphertext payload");
        if (i && c.family === "content_relationship") {
          S(j, "Migration relationship payload");
          const R = y.legacyRelationship;
          if ((j.role ?? j.relationshipType) !== R.role || (j.sourceId ?? j.sourceItemId) !== R.sourceId || (j.targetId ?? j.targetItemId) !== R.targetId || j.mapId !== R.mapId)
            throw new Error("Migrated relationship differs from its retained public row");
        }
        if (i && c.adapter.lookup) {
          if (j === void 0 || !q)
            throw new Error("Migration lookup source is missing");
          const R = await ur(q, c, j);
          R && H.push(R);
        }
        const Z = await ui(
          s,
          m,
          ot(u, c.objectId)
        ), T = await X([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.objectVersion,
          c.sourceDigestHex,
          oe(Z),
          M.map(ae)
        ]);
        C.push({
          v: 1,
          family: c.family,
          objectId: c.objectId,
          objectVersion: c.objectVersion,
          sourceDigestHex: c.sourceDigestHex,
          wrappedOek: Z,
          ciphertext: M,
          outputDigestHex: T
        }), K.set(O(c), new Uint8Array(m));
      } finally {
        I.fill(0), m.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-attachment") continue;
      const y = n.get(O(c)), I = `${c.adapter.parentFamily}${L}${c.adapter.parentObjectId}${L}${c.adapter.parentObjectVersion}`, m = K.get(I);
      if (!m) throw new Error("Migration attachment parent key is unavailable");
      const w = t.entries.find((T) => O(T) === I), M = n.get(I), j = await Re(o, M.encryptedOek), Z = p.randombytes_buf(32);
      try {
        const T = await ne(y.encryptedFileKey, j);
        if (!T || !Array.isArray(T.dek) || T.dek.length !== 32 || T.dek.some((F) => !Number.isInteger(F) || F < 0 || F > 255))
          throw new Error("Legacy attachment key payload is invalid");
        const R = Uint8Array.from(T.dek);
        try {
          const F = await ne(y.encryptedFileData, R), _e = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_key",
            envelope: await xe({ dek: Array.from(Z) }, m)
          }, ve = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_data",
            envelope: await xe(F, Z)
          }, $ = i && y.encryptedMetadata ? {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_data",
            envelope: await xe(await ne(y.encryptedMetadata, j), m)
          } : null, ge = await X([
            1,
            t.digestHex,
            c.family,
            c.objectId,
            c.objectVersion,
            c.sourceDigestHex,
            w.family,
            w.objectId,
            w.objectVersion,
            ae(_e),
            ae(ve),
            ...i ? [$ ? ae($) : null] : []
          ]);
          N.push({
            v: 1,
            family: c.family,
            objectId: c.objectId,
            objectVersion: c.objectVersion,
            sourceDigestHex: c.sourceDigestHex,
            parentFamily: w.family,
            parentObjectId: w.objectId,
            parentObjectVersion: w.objectVersion,
            encryptedFileKey: _e,
            encryptedFileData: ve,
            ...i ? { encryptedMetadata: $ } : {},
            outputDigestHex: ge
          });
        } finally {
          R.fill(0);
        }
      } finally {
        j.fill(0), Z.fill(0);
      }
    }
    if (f && !i) {
      if (t.entries.filter((M) => M.adapter.kind === "legacy-metadata-key").length !== 1)
        throw new Error("Multiple metadata lookup keys are unsupported");
      const c = n.get(O(f)), y = await Re(o, c.encryptedMetadataLookupKey), I = p.randombytes_buf(32), m = le(u, {
        ...E,
        secretKind: "metadata-lookup-key",
        family: f.family,
        objectId: f.objectId,
        objectVersion: f.objectVersion
      }), w = await Be(s, m);
      try {
        if (y.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
        B = await Y(w, I, m);
      } finally {
        y.fill(0), I.fill(0), w.fill(0);
      }
    }
    const U = t.entries.find((c) => c.adapter.kind === "recreate-sharing-public"), Q = t.entries.find((c) => c.adapter.kind === "rotate-sharing-private");
    if (U && Q && U.adapter.kind === "recreate-sharing-public" && Q.adapter.kind === "rotate-sharing-private") {
      const c = p.crypto_box_keypair(), y = d(c.publicKey), I = le(u, {
        ...E,
        secretKind: "sharing-private-key",
        family: Q.family,
        objectId: Q.objectId,
        objectVersion: Q.objectVersion,
        publicKeyB64u: y
      }), m = await Be(s, I);
      try {
        const w = await Y(m, c.privateKey, I);
        z = {
          v: 1,
          groupId: U.adapter.groupId,
          publicKeyB64u: y,
          privateKeyEnvelope: w,
          outputDigestHex: await X([
            1,
            t.digestHex,
            U.adapter.groupId,
            y,
            oe(w)
          ])
        };
      } finally {
        c.privateKey.fill(0), m.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "recipient-grant") continue;
      const y = `${c.adapter.targetFamily}${L}${c.adapter.targetObjectId}${L}${c.adapter.targetObjectVersion}`, I = K.get(y);
      if (!I) throw new Error("Migration recipient grant target key is unavailable");
      const m = pt(u, {
        ...E,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u
      }), w = await ut(I, c.adapter.recipientPublicKeyB64u, m);
      V.push({
        v: 1,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u,
        grant: w,
        outputDigestHex: await X([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          m.kind,
          fr(w)
        ])
      });
    }
    const a = G(s);
    let h;
    try {
      h = await Y(
        o,
        a,
        lr(t)
      );
    } finally {
      a.fill(0);
    }
    const b = await X([
      1,
      t.digestHex,
      oe(h),
      C.map((c) => c.outputDigestHex),
      N.map((c) => c.outputDigestHex),
      V.map((c) => c.outputDigestHex),
      B ? oe(B) : null,
      z?.outputDigestHex ?? null,
      ...i ? [H.map(yr)] : []
    ]);
    return {
      v: 1,
      targetRoot: s,
      targetRootEnvelope: h,
      sourceManifestDigestHex: t.sourceManifestDigestHex,
      catalogueDigestHex: t.digestHex,
      stagingDigestHex: b,
      stagedObjects: C,
      ...i ? { stagedLookups: H } : {},
      stagedAttachments: N,
      recipientGrants: V,
      metadataLookupKeyEnvelope: B,
      sharingHierarchy: z
    };
  } catch (f) {
    throw s.dispose(), f;
  } finally {
    o.fill(0), q?.dispose();
    for (const f of K.values()) f.fill(0);
  }
}
function hr(e) {
  if (e.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  Dt(e);
}
async function gr(e, t) {
  const r = G(e);
  try {
    return await v(r, t.bytes(), Pt);
  } finally {
    r.fill(0);
  }
}
async function wr(e, t) {
  await p.ready, D(e, p.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = p.crypto_scalarmult_base(e), i = g(
    Dt(t),
    p.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!pe(r, i))
      throw new Error("Recipient private key does not match the pinned public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function ln(e, t, r) {
  hr(r);
  const i = dt(t);
  let n;
  try {
    return await wr(i, r), n = await gr(e, r), await Y(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function yn(e, t, r) {
  hr(r);
  const i = await gr(e, r);
  let n;
  try {
    return n = await W(i, t, r), await wr(n, r), new ke(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function mr(e) {
  if (e.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  Tt(e);
}
async function br(e, t) {
  const r = G(e);
  try {
    return await v(
      r,
      t.bytes(),
      St
    );
  } finally {
    r.fill(0);
  }
}
async function Er(e, t) {
  await p.ready, D(e, p.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = p.crypto_scalarmult_base(e), i = g(
    Tt(t),
    p.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!pe(r, i))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function un(e, t, r) {
  mr(r);
  const i = dt(t);
  let n;
  try {
    return await Er(i, r), n = await br(e, r), await Y(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function fn(e, t, r) {
  mr(r);
  const i = await br(e, r);
  let n;
  try {
    return n = await W(i, t, r), await Er(n, r), new ke(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
const gt = 16;
function Ir(e) {
  if (e.kind !== "word-root")
    throw new Error("Recovery kit requires a word-root context");
}
function Mi(e) {
  if (typeof e != "string" || !Tr(e, me))
    throw new Error("Recovery phrase is invalid");
  let t;
  try {
    t = new Uint8Array(Vr(e, me));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (t.length !== gt || rt(t, me) !== e)
    throw t.fill(0), new Error("Recovery phrase is invalid");
  return t;
}
async function kr(e, t) {
  return v(e, t.bytes(), Qe);
}
async function hn(e, t) {
  const r = crypto.getRandomValues(new Uint8Array(gt));
  return Ci(e, t, r);
}
async function Ci(e, t, r) {
  Ir(t), D(r, gt, "Recovery entropy");
  const i = new Uint8Array(r), n = G(e);
  let o;
  try {
    const s = rt(i, me);
    return o = await kr(i, t), {
      phrase: s,
      envelope: await Y(o, n, t)
    };
  } finally {
    i.fill(0), n.fill(0), o?.fill(0);
  }
}
async function gn(e, t, r) {
  Ir(r);
  const i = Mi(e);
  let n, o;
  try {
    return n = await kr(i, r), o = await W(n, t, r), new he(o);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    i.fill(0), n?.fill(0), o?.fill(0);
  }
}
const _r = "ed25519-sha256-context-v2";
async function vr(e, t) {
  await p.ready;
  const r = G(e);
  let i;
  try {
    return i = await v(
      r,
      Vt(t).bytes(),
      Nr
    ), p.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function Di(e, t) {
  const r = await vr(e, t);
  try {
    return d(r.publicKey);
  } finally {
    r.privateKey.fill(0);
  }
}
async function Hi(e, t, r) {
  await p.ready;
  const i = st(t, r), n = await ie(i.bytes()), o = await vr(e, t);
  try {
    return {
      v: 2,
      alg: _r,
      challenge_digest_b64u: d(n),
      signature_b64u: d(p.crypto_sign_detached(n, o.privateKey))
    };
  } finally {
    n.fill(0), o.privateKey.fill(0);
  }
}
async function wn(e, t, r, i, n) {
  if (await p.ready, !Number.isSafeInteger(n) || n < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!i || typeof i != "object" || Array.isArray(i))
    throw new Error("Recovery proof must be an object");
  if (l(
    i,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), i.v !== 2 || i.alg !== _r)
    throw new Error("Unsupported recovery proof profile");
  const o = g(e, p.crypto_sign_PUBLICKEYBYTES), s = g(i.signature_b64u, p.crypto_sign_BYTES), u = g(i.challenge_digest_b64u, 32), E = await ie(st(t, r).bytes());
  return r.expiresAt < n || !pe(u, E) ? !1 : p.crypto_sign_verify_detached(s, E, o);
}
const Kr = "ed25519-sha256-inheritance-context-v2";
async function Ti(e, t) {
  await p.ready;
  const r = G(e);
  let i;
  try {
    return i = await v(
      r,
      Ut(t).bytes(),
      qr
    ), p.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function Vi(e, t, r) {
  await p.ready;
  const i = await ie(ct(t, r).bytes()), n = await Ti(e, t);
  try {
    return {
      publicKeyB64u: d(n.publicKey),
      proof: {
        v: 2,
        alg: Kr,
        context_digest_b64u: d(i),
        signature_b64u: d(p.crypto_sign_detached(i, n.privateKey))
      }
    };
  } finally {
    i.fill(0), n.privateKey.fill(0);
  }
}
async function mn(e, t, r, i) {
  if (await p.ready, !i || typeof i != "object" || Array.isArray(i))
    throw new Error("Inheritance manifest proof must be an object");
  if (l(
    i,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), i.v !== 2 || i.alg !== Kr)
    throw new Error("Unsupported inheritance manifest proof profile");
  const n = g(e, p.crypto_sign_PUBLICKEYBYTES), o = g(i.signature_b64u, p.crypto_sign_BYTES), s = g(i.context_digest_b64u, 32), u = await ie(ct(t, r).bytes());
  return pe(s, u) ? p.crypto_sign_verify_detached(o, u, n) : !1;
}
const wt = 16, Se = 26, Ui = 4, Li = se("atlaset-transfer-code-v2"), Ni = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function qi(e, t) {
  const r = new Uint8Array(e.length + t.length);
  return r.set(e), r.set(t, e.length), r;
}
function Fi(e) {
  return e.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function xr(e) {
  const t = qi(Li, e), r = await ie(t);
  t.fill(0);
  const i = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), i.map((n) => Ni[n]).join("");
}
function $i(e) {
  return e.match(/.{1,6}/g)?.join("-") ?? e;
}
async function bn() {
  const e = crypto.getRandomValues(new Uint8Array(wt));
  return Rr(e);
}
async function Rr(e) {
  D(e, wt, "Transfer secret");
  const t = new Uint8Array(e), r = Ge.encode(t);
  if (r.length !== Se)
    throw t.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const i = await xr(t), n = new Ft(t);
  return t.fill(0), { code: $i(`${r}${i}`), secret: n };
}
async function En(e) {
  if (typeof e != "string" || !/^[0-9A-Za-z -]+$/.test(e))
    throw new Error("Transfer code is invalid");
  const t = Fi(e.replace(/[ -]/g, ""));
  if (t.length !== Se + Ui)
    throw new Error("Transfer code is invalid");
  const r = t.slice(0, Se);
  let i;
  try {
    i = Ge.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (i.length !== wt || Ge.encode(i) !== r || t.slice(Se) !== await xr(i))
    throw i.fill(0), new Error("Transfer code is invalid");
  return new Ft(i);
}
function jr(e) {
  if (e.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function Pr(e, t) {
  const r = ci(e);
  try {
    return await v(r, t.bytes(), At);
  } finally {
    r.fill(0);
  }
}
async function In(e, t, r) {
  jr(r);
  const i = await Pr(t, r);
  try {
    return await Y(i, e, r);
  } finally {
    i.fill(0);
  }
}
async function kn(e, t, r) {
  jr(r);
  const i = await Pr(t, r);
  try {
    return await W(i, e, r);
  } finally {
    i.fill(0);
  }
}
function mt(e) {
  if (e.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function Yi(e) {
  return se(
    JSON.stringify({
      v: e.v,
      alg: e.alg,
      nonce_b64u: e.nonce_b64u,
      ciphertext_b64u: e.ciphertext_b64u
    })
  );
}
function Gi(e) {
  let t;
  try {
    t = JSON.parse(Bt(e));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protected contact packet is malformed");
  const r = t;
  if (l(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function _n(e, t, r) {
  mt(r), await p.ready;
  const i = p.randombytes_buf(32), n = G(e);
  let o;
  try {
    o = await v(i, r.bytes(), Ot);
    const s = await Y(o, n, r), u = await ut(
      Yi(s),
      t,
      r
    );
    return {
      v: 2,
      service_complement_b64u: d(i),
      sealed_packet: u
    };
  } finally {
    i.fill(0), n.fill(0), o?.fill(0);
  }
}
async function vn(e, t, r, i) {
  mt(i);
  const n = await ar(
    e,
    t,
    r,
    i
  );
  return Gi(n);
}
async function Kn(e, t, r) {
  mt(r);
  const i = g(t, 32);
  let n, o;
  try {
    return n = await v(i, r.bytes(), Ot), o = await W(n, e, r), new he(o);
  } finally {
    i.fill(0), n?.fill(0), o?.fill(0);
  }
}
function x(e, t = 0) {
  return Uint8Array.from({ length: e }, (r, i) => i + t & 255);
}
function ye(e) {
  return d(new Uint8Array(32).fill(e));
}
async function xn() {
  const e = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, t = x(32, 64), r = Rt(t), i = x(64), n = Qr(e, 7), o = zr(e, 7), s = await v(
    i,
    n.bytes(),
    We
  ), u = await ee(
    s,
    t,
    n,
    x(24, 31)
  ), E = "a23e4567-e89b-42d3-a456-426614174000", K = x(32, 101), C = ot(e, E), H = await v(
    t,
    C.bytes(),
    ze
  ), N = await ee(
    H,
    K,
    C,
    x(24, 103)
  ), V = x(16, 11), B = Zr(e, 3), q = await v(
    V,
    B.bytes(),
    Qe
  ), z = await ee(
    q,
    t,
    B,
    x(24, 55)
  ), f = rt(V, me), U = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: ye(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: ye(2),
    newPasswordEnvelopeDigestB64u: ye(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: ye(4)
  }, Q = await Hi(r, e, U), a = await Di(r, e), h = x(16, 91), b = await Rr(h), c = ti(e, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: ye(8),
    expiresAt: 2e9
  }), y = await v(
    h,
    c.bytes(),
    At
  ), I = se("synthetic protected contact packet"), m = await ee(
    y,
    I,
    c,
    x(24, 79)
  ), w = ri(e, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: E,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), M = await Fe(x(32, 17)), j = {
    deploymentId: e.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, Z = x(32, 181), T = Jr(j, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: e.ownerId,
    helperId: j.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: M.publicKeyB64u,
    relationshipEpoch: 2
  }), R = await v(
    Z,
    T.bytes(),
    Pt
  ), F = g(M.privateKeyB64u, 32), _e = await ee(
    R,
    F,
    T,
    x(24, 127)
  ), ve = d(R), $ = {
    deploymentId: e.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, ge = x(32, 211), Sr = Rt(ge), J = await Fe(x(32, 37)), Ve = Xr(
    $,
    {
      ownerId: e.ownerId,
      recipientId: $.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: J.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), bt = await v(
    ge,
    Ve.bytes(),
    St
  ), Et = g(
    J.privateKeyB64u,
    32
  ), Or = await ee(
    bt,
    Et,
    Ve,
    x(24, 139)
  ), Ar = await $e(
    K,
    J.publicKeyB64u,
    w,
    x(32, 73)
  ), Ue = {
    manifestDigestB64u: ye(10),
    objectId: E,
    objectVersion: 4,
    recipientId: $.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: J.publicKeyB64u,
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: "inheritance"
  }, It = await Vi(
    r,
    e,
    Ue
  ), Br = await $e(
    K,
    M.publicKeyB64u,
    w,
    x(32, 49)
  ), de = {
    schema: Te,
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    operationId: "b23e4567-e89b-42d3-a456-426614174000",
    sourceRootEpoch: 3,
    targetRootEpoch: e.rootEpoch,
    purpose: et,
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
  de.digestHex = await pr(de);
  const Ke = {
    operationId: de.operationId,
    sourceRootEpoch: de.sourceRootEpoch,
    targetRootEpoch: de.targetRootEpoch,
    manifestDigestHex: de.digestHex,
    purpose: et
  }, Le = le(e, {
    ...Ke,
    secretKind: "metadata-lookup-key",
    family: "profile_key",
    objectId: e.ownerId,
    objectVersion: 1
  }), kt = await v(
    t,
    Le.bytes(),
    Je
  ), Mr = await ee(
    kt,
    x(32, 151),
    Le,
    x(24, 173)
  ), Ne = await Fe(x(32, 57)), qe = le(e, {
    ...Ke,
    secretKind: "sharing-private-key",
    family: "sharing_private_key",
    objectId: e.ownerId,
    objectVersion: 1,
    publicKeyB64u: Ne.publicKeyB64u
  }), _t = await v(
    t,
    qe.bytes(),
    Je
  ), vt = g(Ne.privateKeyB64u, 32), Cr = await ee(
    _t,
    vt,
    qe,
    x(24, 197)
  ), Kt = pt(e, {
    ...Ke,
    family: "content_item",
    objectId: E,
    objectVersion: 4,
    recipientId: $.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: J.publicKeyB64u
  }), Dr = await $e(
    K,
    J.publicKeyB64u,
    Kt,
    x(32, 93)
  ), Hr = {
    opaqueCredentialB64u: d(o.bytes()),
    passwordRootB64u: d(n.bytes()),
    objectKeyB64u: d(C.bytes()),
    wordRootB64u: d(B.bytes()),
    recoveryProofKeyB64u: d(Vt(e).bytes()),
    recoveryProofB64u: d(st(e, U).bytes()),
    contactTransferB64u: d(c.bytes()),
    contactRecipientKeyB64u: d(T.bytes()),
    inheritanceRecipientKeyB64u: d(Ve.bytes()),
    inheritanceGrantB64u: d(w.bytes()),
    inheritanceManifestKeyB64u: d(Ut(e).bytes()),
    inheritanceManifestB64u: d(
      ct(e, Ue).bytes()
    ),
    migrationMetadataKeyB64u: d(Le.bytes()),
    migrationSharingPrivateKeyB64u: d(qe.bytes()),
    migrationRecipientGrantB64u: d(Kt.bytes())
  };
  return r.dispose(), b.secret.dispose(), s.fill(0), q.fill(0), y.fill(0), H.fill(0), R.fill(0), F.fill(0), Sr.dispose(), bt.fill(0), Et.fill(0), kt.fill(0), _t.fill(0), vt.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-owner-review",
    syntheticPublicInputsOnly: !0,
    profile: Me,
    account: e,
    inputs: {
      rootB64u: d(t),
      opaqueExportKeyB64u: d(i),
      recoveryEntropyB64u: d(V),
      transferSecretB64u: d(h),
      transferPayloadB64u: d(I),
      objectOekB64u: d(K),
      helperRootB64u: d(Z),
      recipientPrivateKeyB64u: M.privateKeyB64u,
      recipientPublicKeyB64u: M.publicKeyB64u,
      inheritanceRecipientRootB64u: d(ge),
      inheritanceRecipientPrivateKeyB64u: J.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: J.publicKeyB64u
    },
    contexts: Hr,
    opaque: {
      identifiers: yt(o),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: d(
        await v(i, n.bytes(), We)
      ),
      envelope: u
    },
    objectKey: {
      objectId: E,
      wrappingKeyB64u: d(
        await v(t, C.bytes(), ze)
      ),
      envelope: N
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: f,
      wrappingKeyB64u: d(
        await v(V, B.bytes(), Qe)
      ),
      envelope: z
    },
    recoveryProof: { challenge: U, publicKeyB64u: a, proof: Q },
    contactTransfer: { code: b.code, envelope: m },
    contactRecipientKey: {
      helperAccount: j,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: e.ownerId,
      helperId: j.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: M.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: ve,
      envelope: _e
    },
    inheritanceRecipientKey: {
      recipientAccount: $,
      ownerId: e.ownerId,
      recipientId: $.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: J.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: Or,
      grant: Ar
    },
    inheritanceManifestProof: {
      challenge: Ue,
      publicKeyB64u: It.publicKeyB64u,
      proof: It.proof
    },
    migration: {
      catalogue: de,
      binding: Ke,
      metadataLookupKeyEnvelope: Mr,
      sharingHierarchy: {
        publicKeyB64u: Ne.publicKeyB64u,
        privateKeyEnvelope: Cr
      },
      recipientGrant: {
        recipientId: $.ownerId,
        recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
        recipientPublicKeyB64u: J.publicKeyB64u,
        objectId: E,
        objectVersion: 4,
        sealed: Dr
      }
    },
    inheritanceGrant: { context: w.kind, sealed: Br },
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
  Te as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  fe as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2,
  et as ACCOUNT_MIGRATION_PURPOSE,
  he as AccountRootHandle,
  Kr as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  Xe as MAX_PROTOCOL_PLAINTEXT_BYTES,
  Me as OPAQUE_CANDIDATE_PROFILE,
  it as OPAQUE_CANDIDATE_PROFILE_ID,
  oi as OpaqueExportKeyHandle,
  pi as OpaqueLoginHandle,
  si as OpaqueRegistrationHandle,
  Wt as PROTOCOL_ENVELOPE_ALGORITHM,
  Wr as ProtocolContext,
  _r as RECOVERY_PROOF_ALGORITHM,
  Ur as RECOVERY_PROTOCOL_VERSION,
  ke as RecipientPrivateKeyHandle,
  He as SEALED_GRANT_ALGORITHM,
  Ft as TransferSecretHandle,
  di as createAccountRoot,
  _n as createContactPacket,
  Jr as createContactRecipientKeyContext,
  ei as createContactRootContext,
  ti as createContactTransferContext,
  an as createInheritanceGrant,
  ri as createInheritanceGrantContext,
  ct as createInheritanceManifestContext,
  Ut as createInheritanceManifestKeyContext,
  Vi as createInheritanceManifestProof,
  Xr as createInheritanceRecipientKeyContext,
  at as createMetadataLookupKeyContext,
  wi as createMetadataLookupKeyEnvelope,
  pt as createMigrationRecipientGrantContext,
  le as createMigrationSecretContext,
  ot as createObjectKeyContext,
  zr as createOpaqueCredentialContext,
  li as createPasswordEnvelope,
  Qr as createPasswordRootContext,
  hn as createRecoveryKit,
  Hi as createRecoveryProof,
  st as createRecoveryProofContext,
  Vt as createRecoveryProofKeyContext,
  bn as createTransferCode,
  Zr as createWordRootContext,
  sn as deriveLegacyMigrationKey,
  Ei as derivePrivateLookupHash,
  Di as deriveRecoveryProofPublicKey,
  pr as digestMigrationCatalogue,
  tn as digestProtocolEnvelope,
  In as encryptContactTransfer,
  nn as generateRecipientKeypair,
  xn as generateRecoveryV2CandidateVectors,
  Gt as importOpaqueExportKey,
  on as importRecipientPrivateKey,
  ii as migrationSecretKind,
  ni as migrationSecretPublicKey,
  yt as opaqueProtocolIdentifiers,
  vn as openContactContribution,
  Kn as openContactPacket,
  yn as openContactRecipientPrivateKeyEnvelope,
  kn as openContactTransfer,
  ar as openContextBoundGrant,
  cn as openInheritanceGrant,
  fn as openInheritanceRecipientPrivateKeyEnvelope,
  nr as openMetadataLookupKey,
  Si as openMigratedAccountRootEnvelope,
  Pi as openMigratedSharingPrivateKeyEnvelope,
  fi as openObjectKeyEnvelope,
  yi as openPasswordEnvelope,
  W as openProtocolEnvelope,
  gn as openRecoveryKit,
  En as parseTransferCode,
  pn as reconcileStagedAccountKeyHierarchy,
  rn as rewrapAccountRoot,
  dn as rotateAccountKeyHierarchy,
  ut as sealContextBoundGrant,
  Y as sealProtocolEnvelope,
  en as startOpaqueLogin,
  Zi as startOpaqueRegistration,
  mn as verifyInheritanceManifestProof,
  wn as verifyRecoveryProof,
  ln as wrapContactRecipientPrivateKey,
  un as wrapInheritanceRecipientPrivateKey,
  ui as wrapObjectKey
};
//# sourceMappingURL=index.js.map
