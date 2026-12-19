import { base64urlnopad as Ye, base32crockford as Ge } from "@scure/base";
import * as ne from "@serenity-kit/opaque";
import p from "libsodium-wrappers-sumo";
import { d as ye, e as qe } from "./dataEncryption-9noXaor7.js";
import { entropyToMnemonic as rt, validateMnemonic as Tr, mnemonicToEntropy as Vr } from "@scure/bip39";
import { wordlist as he } from "@scure/bip39/wordlists/english.js";
const Ur = 2, it = "atlaset-opaque-v2-serenity-1.1.0-ristretto255-sha512-argon2id-m65536-t3-p4", Se = Object.freeze({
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
}), We = "atlaset/password-root-wrap/v2", ze = "atlaset/object-key-wrap/v2", Lr = "atlaset/metadata-lookup-key-wrap/v2", Pt = "atlaset/contact-recipient-key-wrap/v2", Bt = "atlaset/inheritance-recipient-key-wrap/v2", Qe = "atlaset/word-root-wrap/v2", qr = "atlaset/recovery-proof/v2", Fr = "atlaset/inheritance-manifest-proof/v2", Je = "atlaset/migration-secret-wrap/v1", St = "atlaset/server-root-wrap/v1", At = "atlaset/contact-transfer/v1", Nr = new TextEncoder(), $r = new TextDecoder("utf-8", { fatal: !0 });
function oe(e) {
  return Nr.encode(e);
}
function Ot(e) {
  return $r.decode(e);
}
function d(e) {
  return Ye.encode(e);
}
function y(e, t) {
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
function ae(e, t) {
  let r = e.length ^ t.length;
  const i = Math.max(e.length, t.length);
  for (let n = 0; n < i; n += 1)
    r |= (e[n] ?? 0) ^ (t[n] ?? 0);
  return r === 0;
}
function Re(e) {
  return new Uint8Array(e);
}
function C(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== t)
    throw new Error(`${r} must be ${t} bytes`);
}
function u(e, t, r) {
  const i = Object.keys(e).sort(), n = [...t].sort();
  if (i.length !== n.length || i.some((a, s) => a !== n[s]))
    throw new Error(`${r} contains unsupported or missing fields`);
}
function Ae(e) {
  return oe(JSON.stringify(e));
}
function _e(e) {
  return Uint8Array.from(e).buffer;
}
async function re(e) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", _e(e)));
}
async function _(e, t, r) {
  const i = await re(t), n = await crypto.subtle.importKey(
    "raw",
    _e(e),
    "HKDF",
    !1,
    ["deriveBits"]
  ), a = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: _e(i),
      info: _e(oe(r))
    },
    n,
    256
  );
  return new Uint8Array(a);
}
const Yr = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, Gr = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/, Mt = /* @__PURE__ */ Symbol("atlaset-protocol-context-constructor");
class Wr {
  kind;
  #e;
  constructor(t, r, i) {
    if (t !== Mt)
      throw new Error("Protocol contexts must be created by a fixed-schema context builder");
    this.kind = r, this.#e = Re(i), Object.freeze(this);
  }
  bytes() {
    return Re(this.#e);
  }
  equals(t) {
    return ae(this.#e, t.#e);
  }
}
function S(e, t, r) {
  return nt(t), new Wr(
    Mt,
    e,
    Ae([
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
function K(e, t) {
  if (!Number.isSafeInteger(e) || e < 0)
    throw new Error(`${t} must be a safe non-negative integer`);
}
function ge(e, t) {
  try {
    y(e, 32);
  } catch {
    throw new Error(`${t} must be a canonical 32-byte base64url digest`);
  }
}
function nt(e) {
  if (typeof e.deploymentId != "string" || !Gr.test(e.deploymentId))
    throw new Error("deploymentId must be a canonical deployment identifier");
  k(e.ownerId, "ownerId"), K(e.rootEpoch, "rootEpoch");
}
function zr(e, t) {
  return K(t, "credentialGeneration"), S("opaque-credential", e, [
    it,
    t
  ]);
}
function Qr(e, t) {
  return K(t, "credentialGeneration"), S("password-root", e, [
    it,
    t
  ]);
}
function ot(e, t) {
  return k(t, "objectId"), S("object-key", e, [t]);
}
function at(e) {
  return S("metadata-lookup-key", e, []);
}
const Ct = /* @__PURE__ */ new WeakMap();
function Jr(e, t) {
  if (k(t.relationshipId, "relationshipId"), k(t.ownerId, "ownerId"), k(t.helperId, "helperId"), k(t.helperKeyId, "helperKeyId"), y(t.helperPublicKeyB64u, 32), K(t.relationshipEpoch, "relationshipEpoch"), e.ownerId !== t.helperId)
    throw new Error("helperId must match the helper AccountRoot owner");
  const r = S("contact-recipient-key", e, [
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
  if (k(t.ownerId, "ownerId"), k(t.recipientId, "recipientId"), k(t.relationshipId, "relationshipId"), k(t.recipientKeyId, "recipientKeyId"), y(t.recipientPublicKeyB64u, 32), K(t.relationshipEpoch, "relationshipEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  if (e.ownerId !== t.recipientId)
    throw new Error("recipientId must match the recipient AccountRoot owner");
  const r = S("inheritance-recipient-key", e, [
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
  return K(t, "kitEpoch"), S("word-root", e, [t]);
}
function Vt(e) {
  return S("recovery-proof-key", e, []);
}
function Ut(e) {
  return S("inheritance-manifest-key", e, ["inheritance"]);
}
function ct(e, t) {
  if (ge(t.manifestDigestB64u, "manifestDigestB64u"), k(t.objectId, "objectId"), K(t.objectVersion, "objectVersion"), k(t.recipientId, "recipientId"), k(t.recipientKeyId, "recipientKeyId"), y(t.recipientPublicKeyB64u, 32), k(t.relationshipId, "relationshipId"), K(t.relationshipEpoch, "relationshipEpoch"), K(t.scopeEpoch, "scopeEpoch"), K(t.grantEpoch, "grantEpoch"), t.purpose !== "inheritance") throw new Error("purpose must be inheritance");
  return S("inheritance-manifest", e, [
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
  if (k(t.operationId, "operationId"), y(t.nonceB64u, 32), K(t.expiresAt, "expiresAt"), K(t.expectedSecurityEpoch, "expectedSecurityEpoch"), K(t.expectedRelationshipEpoch, "expectedRelationshipEpoch"), K(t.newCredentialGeneration, "newCredentialGeneration"), ge(t.newOpaqueRegistrationDigestB64u, "newOpaqueRegistrationDigestB64u"), ge(t.newPasswordEnvelopeDigestB64u, "newPasswordEnvelopeDigestB64u"), !["replace-all", "preserve"].includes(t.factorResetPolicy))
    throw new Error("factorResetPolicy must be replace-all or preserve");
  return ge(t.replacementKeyManifestDigestB64u, "replacementKeyManifestDigestB64u"), S("recovery-proof", e, [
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
  return k(t.relationshipId, "relationshipId"), k(t.helperId, "helperId"), k(t.helperKeyId, "helperKeyId"), K(t.relationshipEpoch, "relationshipEpoch"), S("contact-root", e, [
    t.relationshipId,
    t.helperId,
    t.helperKeyId,
    t.relationshipEpoch
  ]);
}
function ti(e, t) {
  return ei(e, t), k(t.requestId, "requestId"), K(t.requestEpoch, "requestEpoch"), ge(t.requestingDeviceKeyDigestB64u, "requestingDeviceKeyDigestB64u"), K(t.expiresAt, "expiresAt"), S("contact-transfer", e, [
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
  return k(t.recipientId, "recipientId"), k(t.recipientKeyId, "recipientKeyId"), k(t.objectId, "objectId"), K(t.objectVersion, "objectVersion"), K(t.scopeEpoch, "scopeEpoch"), K(t.grantEpoch, "grantEpoch"), S("inheritance-grant", e, [
    t.recipientId,
    t.recipientKeyId,
    t.objectId,
    t.objectVersion,
    t.scopeEpoch,
    t.grantEpoch
  ]);
}
function Lt(e, t) {
  if (k(t.operationId, "operationId"), K(t.sourceRootEpoch, "sourceRootEpoch"), K(t.targetRootEpoch, "targetRootEpoch"), t.targetRootEpoch <= t.sourceRootEpoch || e.rootEpoch !== t.targetRootEpoch)
    throw new Error("Migration target root epoch must advance and match the account context");
  if (!/^[0-9a-f]{64}$/.test(t.manifestDigestHex))
    throw new Error("manifestDigestHex must be a lowercase SHA-256 digest");
  if (t.purpose !== "retained-account-hierarchy-rotation")
    throw new Error("Migration purpose is unsupported");
}
const qt = /* @__PURE__ */ new WeakMap(), Ft = /* @__PURE__ */ new WeakMap();
function pe(e, t) {
  if (Lt(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  K(t.objectVersion, "objectVersion"), t.secretKind === "sharing-private-key" && y(t.publicKeyB64u, 32);
  const r = S("migration-secret", e, [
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
  return qt.set(r, t.secretKind), t.secretKind === "sharing-private-key" && Ft.set(r, t.publicKeyB64u), r;
}
function ii(e) {
  const t = qt.get(e);
  if (!t) throw new Error("Migration secret context must come from its fixed-schema builder");
  return t;
}
function ni(e) {
  const t = Ft.get(e);
  if (!t) throw new Error("Migration sharing-key context has no pinned public key");
  return t;
}
function pt(e, t) {
  if (Lt(e, t), !/^[a-z][a-z0-9_]{0,63}$/.test(t.family)) throw new Error("Migration family is invalid");
  if (typeof t.objectId != "string" || t.objectId.length < 1 || t.objectId.length > 256)
    throw new Error("Migration objectId is invalid");
  return K(t.objectVersion, "objectVersion"), k(t.recipientId, "recipientId"), k(t.recipientKeyId, "recipientKeyId"), y(t.recipientPublicKeyB64u, 32), S("migration-recipient-grant", e, [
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
const me = /* @__PURE__ */ Symbol("atlaset-internal-secret-access");
class Oe {
  #e;
  constructor(t, r, i) {
    C(t, r, i), this.#e = Re(t);
  }
  get isDisposed() {
    return this.#e === null;
  }
  dispose() {
    this.#e?.fill(0), this.#e = null;
  }
  [me](t) {
    if (!this.#e)
      throw new Error(`${t} has been disposed`);
    return Re(this.#e);
  }
}
class fe extends Oe {
  constructor(t) {
    super(t, 32, "Account root");
  }
}
class oi extends Oe {
  constructor(t) {
    super(t, 64, "OPAQUE export key");
  }
}
class Nt extends Oe {
  constructor(t) {
    super(t, 16, "Transfer secret");
  }
}
class Ee extends Oe {
  constructor(t) {
    super(t, 32, "Recipient private key");
  }
}
function Y(e) {
  return e[me]("Account root");
}
function ai(e) {
  return e[me]("OPAQUE export key");
}
function ci(e) {
  return e[me]("Transfer secret");
}
function dt(e) {
  return e[me]("Recipient private key");
}
const xt = 1024;
function $t(e) {
  if (typeof e != "string" || oe(e).length === 0)
    throw new Error("Password must not be empty");
  if (oe(e).length > xt)
    throw new Error(`Password must not exceed ${xt} UTF-8 bytes`);
}
function lt(e) {
  if (e.kind !== "opaque-credential")
    throw new Error("OPAQUE requires an opaque-credential context");
}
function te(e, t, r) {
  try {
    y(e, t);
  } catch {
    throw new Error(`${r} is not a canonical ${t}-byte OPAQUE message`);
  }
}
function Yt(e, t) {
  if (te(e, 32, "OPAQUE server static public key"), t !== void 0) {
    const r = y(e, 32), i = y(t, 32);
    if (!ae(r, i))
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
    y(e, Se.exportKey.bytes)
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
    te(t, 64, "OPAQUE registration response"), await ne.ready;
    try {
      const a = ne.client.finishRegistration({
        password: i,
        clientRegistrationState: n,
        registrationResponse: t,
        identifiers: yt(this.#r),
        keyStretching: Se.keyStretching
      });
      return te(a.registrationRecord, 192, "OPAQUE registration record"), Yt(a.serverStaticPublicKey, r), {
        registrationRecord: a.registrationRecord,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: Gt(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function Zi(e, t) {
  $t(e), lt(t), await ne.ready;
  const r = ne.client.startRegistration({ password: e });
  return te(r.registrationRequest, 32, "OPAQUE registration request"), te(r.clientRegistrationState, 64, "OPAQUE registration state"), {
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
    te(t, 320, "OPAQUE login response"), await ne.ready;
    try {
      const a = ne.client.finishLogin({
        password: i,
        clientLoginState: n,
        loginResponse: t,
        identifiers: yt(this.#r),
        keyStretching: Se.keyStretching
      });
      if (!a)
        throw new Error("OPAQUE authentication failed");
      return te(a.finishLoginRequest, 64, "OPAQUE login finalization"), Yt(a.serverStaticPublicKey, r), {
        finishLoginRequest: a.finishLoginRequest,
        serverStaticPublicKeyB64u: a.serverStaticPublicKey,
        exportKey: Gt(a.exportKey)
      };
    } finally {
      this.dispose();
    }
  }
}
async function en(e, t) {
  $t(e), lt(t), await ne.ready;
  const r = ne.client.startLogin({ password: e });
  return te(r.startLoginRequest, 96, "OPAQUE login request"), te(r.clientLoginState, 192, "OPAQUE login state"), {
    startLoginRequest: r.startLoginRequest,
    handle: new pi(e, r.clientLoginState, t)
  };
}
const Wt = "xchacha20poly1305-ietf", Xe = 1048576;
function zt(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error("Protocol envelope must be an object");
  if (u(
    e,
    ["v", "alg", "nonce_b64u", "ciphertext_b64u"],
    "Protocol envelope"
  ), e.v !== 2 || e.alg !== Wt)
    throw new Error("Unsupported protocol envelope profile");
  const r = y(
    e.nonce_b64u,
    t.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
  ), i = y(e.ciphertext_b64u);
  if (i.length < t.crypto_aead_xchacha20poly1305_ietf_ABYTES || i.length > Xe + t.crypto_aead_xchacha20poly1305_ietf_ABYTES)
    throw new Error("Protocol envelope ciphertext has invalid length");
  return { nonce: r, ciphertext: i };
}
async function $(e, t, r) {
  await p.ready;
  const i = p.randombytes_buf(p.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
  return ee(e, t, r, i);
}
async function ee(e, t, r, i) {
  await p.ready;
  const n = p;
  if (C(e, n.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key"), C(i, n.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, "Protocol envelope nonce"), !(t instanceof Uint8Array) || t.length > Xe)
    throw new Error(`Protocol plaintext must not exceed ${Xe} bytes`);
  const a = n.crypto_aead_xchacha20poly1305_ietf_encrypt(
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
    ciphertext_b64u: d(a)
  };
}
async function G(e, t, r) {
  await p.ready;
  const i = p;
  C(e, i.crypto_aead_xchacha20poly1305_ietf_KEYBYTES, "Protocol envelope key");
  const { nonce: n, ciphertext: a } = zt(t, i);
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
async function tn(e) {
  await p.ready, zt(e, p);
  const t = JSON.stringify({
    v: e.v,
    alg: e.alg,
    nonce_b64u: e.nonce_b64u,
    ciphertext_b64u: e.ciphertext_b64u
  });
  return d(await re(oe(t)));
}
function Qt(e) {
  if (e.kind !== "password-root")
    throw new Error("Password root wrapping requires a password-root context");
}
async function Jt(e, t) {
  const r = ai(e);
  try {
    return await _(r, t.bytes(), We);
  } finally {
    r.fill(0);
  }
}
async function di() {
  return await p.ready, new fe(p.randombytes_buf(32));
}
function jt(e) {
  return new fe(e);
}
async function li(e, t, r) {
  Qt(r);
  const i = await Jt(t, r), n = Y(e);
  try {
    return await $(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function yi(e, t, r) {
  Qt(r);
  const i = await Jt(t, r);
  let n;
  try {
    return n = await G(i, e, r), new fe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function rn(e, t, r, i, n) {
  const a = await yi(e, t, r);
  try {
    return await li(a, i, n);
  } finally {
    a.dispose();
  }
}
function Xt(e) {
  if (e.kind !== "object-key")
    throw new Error("Object-key wrapping requires an object-key context");
}
async function Zt(e, t) {
  const r = Y(e);
  try {
    return await _(r, t.bytes(), ze);
  } finally {
    r.fill(0);
  }
}
async function ui(e, t, r) {
  Xt(r), C(t, 32, "Object encryption key");
  const i = await Zt(e, r);
  try {
    return await $(i, t, r);
  } finally {
    i.fill(0);
  }
}
async function fi(e, t, r) {
  Xt(r);
  const i = await Zt(e, r);
  let n;
  try {
    return n = await G(i, t, r), C(n, 32, "Object encryption key"), n;
  } catch (a) {
    throw n?.fill(0), a;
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
  u(
    e,
    ["deploymentId", "ownerId", "rootEpoch"],
    "Metadata lookup account binding"
  ), nt(e);
}
async function ir(e, t) {
  const r = Y(e);
  try {
    return await _(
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
    return await $(i, n, r);
  } finally {
    i.fill(0), n.fill(0);
  }
}
async function nr(e, t, r) {
  rr(t);
  const i = at(t), n = await ir(e, t);
  let a;
  try {
    if (a = await G(n, r, i), a.length !== 32) throw new Error("Metadata lookup key has invalid length");
    return new tr(t.ownerId, a);
  } finally {
    n.fill(0), a?.fill(0);
  }
}
function se(e, t) {
  if (typeof e != "string" || !er.test(e))
    throw new Error(`${t} must be a canonical lowercase UUID`);
}
function bi(e, t) {
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Private lookup input is invalid");
  const r = t;
  if (typeof r.value != "string") throw new Error("Private lookup value must be a string");
  const i = r.value.trim().replace(/\s+/g, " ").toLowerCase();
  let n;
  switch (r.kind) {
    case "item_label":
      if (u(r, ["kind", "category", "value"], "Private lookup input"), r.category !== "map_node" && r.category !== "attachment")
        throw new Error("Private lookup item category is invalid");
      n = [r.category];
      break;
    case "document_folder_name":
      u(r, ["kind", "mapId", "parentId", "value"], "Private lookup input"), se(r.mapId, "mapId"), r.parentId !== "root" && se(r.parentId, "parentId"), n = [r.mapId, r.parentId];
      break;
    case "map_tag_name":
      u(r, ["kind", "mapId", "value"], "Private lookup input"), se(r.mapId, "mapId"), n = [r.mapId];
      break;
    case "relationship_role":
      if (u(
        r,
        ["kind", "mapId", "lowId", "highId", "direction", "value"],
        "Private lookup input"
      ), se(r.mapId, "mapId"), se(r.lowId, "lowId"), se(r.highId, "highId"), r.lowId >= r.highId)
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
async function mi(e, t, r) {
  if (!(e instanceof Uint8Array) || e.length !== 32) throw new Error("Metadata lookup key is invalid");
  se(t, "ownerId");
  const i = bi(t, r);
  if (i === null) return null;
  const n = await crypto.subtle.importKey(
    "raw",
    Uint8Array.from(e).buffer,
    { name: "HMAC", hash: "SHA-256" },
    !1,
    ["sign"]
  ), a = new Uint8Array(await crypto.subtle.sign(
    "HMAC",
    n,
    new TextEncoder().encode(i)
  ));
  return Array.from(a, (s) => s.toString(16).padStart(2, "0")).join("");
}
async function Ei(e, t) {
  if (!(e instanceof tr)) throw new Error("Metadata lookup key is not package-owned");
  const r = e.copyKey();
  try {
    return await mi(r, e.ownerId(), t);
  } finally {
    r.fill(0);
  }
}
const Me = "x25519-xsalsa20poly1305-sealedbox", Ze = 65536;
async function nn() {
  await p.ready;
  const e = p.crypto_box_keypair(), t = {
    publicKeyB64u: d(e.publicKey),
    privateKey: new Ee(e.privateKey)
  };
  return e.privateKey.fill(0), t;
}
function on(e) {
  return new Ee(y(e, 32));
}
async function Fe(e) {
  await p.ready, C(e, p.crypto_box_SEEDBYTES, "Recipient key seed");
  const t = p.crypto_box_seed_keypair(e), r = {
    publicKeyB64u: d(t.publicKey),
    privateKeyB64u: d(t.privateKey)
  };
  return t.privateKey.fill(0), r;
}
function or(e, t) {
  if (!(t instanceof Uint8Array) || t.length > Ze)
    throw new Error(`Sealed grant payload must not exceed ${Ze} bytes`);
  return Ae([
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
    r = JSON.parse(Ot(t));
  } catch {
    throw new Error("Sealed grant payload is malformed");
  }
  if (!Array.isArray(r) || r.length !== 5 || r[0] !== "atlaset" || r[1] !== 2 || r[2] !== "sealed-grant" || typeof r[3] != "string" || typeof r[4] != "string")
    throw new Error("Sealed grant payload is malformed");
  const i = y(r[3]);
  if (!ae(i, e.bytes()))
    throw new Error("Sealed grant context does not match");
  const n = y(r[4]);
  if (n.length > Ze)
    throw new Error("Sealed grant payload is too large");
  return n;
}
async function ut(e, t, r) {
  await p.ready;
  const i = y(t, p.crypto_box_PUBLICKEYBYTES), n = p.crypto_box_seal(or(r, e), i);
  return { v: 2, alg: Me, ciphertext_b64u: d(n) };
}
async function Ne(e, t, r, i) {
  await p.ready;
  const n = p;
  C(i, n.crypto_box_SEEDBYTES, "Sealed grant ephemeral seed");
  const a = y(
    t,
    n.crypto_box_PUBLICKEYBYTES
  ), s = n.crypto_box_seed_keypair(i), l = new Uint8Array(s.publicKey.length + a.length);
  l.set(s.publicKey), l.set(a, s.publicKey.length);
  const I = n.crypto_generichash(n.crypto_box_NONCEBYTES, l), A = n.crypto_box_easy(
    or(r, e),
    I,
    a,
    s.privateKey
  ), j = new Uint8Array(s.publicKey.length + A.length);
  return j.set(s.publicKey), j.set(A, s.publicKey.length), s.privateKey.fill(0), I.fill(0), l.fill(0), { v: 2, alg: Me, ciphertext_b64u: d(j) };
}
async function ar(e, t, r, i) {
  if (await p.ready, !e || typeof e != "object" || Array.isArray(e))
    throw new Error("Sealed grant must be an object");
  if (u(
    e,
    ["v", "alg", "ciphertext_b64u"],
    "Sealed grant"
  ), e.v !== 2 || e.alg !== Me)
    throw new Error("Unsupported sealed grant profile");
  const n = y(t, p.crypto_box_PUBLICKEYBYTES), a = dt(r), s = y(e.ciphertext_b64u);
  try {
    const l = p.crypto_box_seal_open(s, n, a);
    if (!l)
      throw new Error("Sealed grant authentication failed");
    return Ii(i, l);
  } catch (l) {
    throw l instanceof Error && l.message.includes("context") ? l : new Error("Sealed grant authentication failed");
  } finally {
    a.fill(0);
  }
}
async function an(e, t, r) {
  if (r.kind !== "inheritance-grant")
    throw new Error("Inheritance grant requires an inheritance-grant context");
  return C(e, 32, "Object encryption key"), ut(e, t, r);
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
  return C(n, 32, "Object encryption key"), n;
}
const Ce = "atlaset-account-migration-catalogue-v1", we = "atlaset-account-migration-catalogue-v2", et = "retained-account-hierarchy-rotation", Pe = /^[a-z][a-z0-9_]{0,63}$/, tt = /^[A-Za-z0-9][A-Za-z0-9:._-]{0,255}$/, z = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/, be = /^[0-9a-f]{64}$/, L = "", ki = 48;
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
function B(e) {
  return `${e.family}${L}${e.objectId}${L}${e.objectVersion}`;
}
function le(e, t, r = 0) {
  if (!Number.isSafeInteger(e) || e < r) throw new Error(`${t} is invalid`);
}
function P(e, t) {
  if (!e || typeof e != "object" || Array.isArray(e))
    throw new Error(`${t} must be an object`);
}
function xe(e, t) {
  if (P(e, t), u(e, ["algorithm", "ciphertext", "nonce"], t), e.algorithm !== "xsalsa20-poly1305" || typeof e.ciphertext != "string" || typeof e.nonce != "string")
    throw new Error(`${t} is unsupported or malformed`);
}
function Ki(e) {
  switch (P(e, "Migration lookup adapter"), e.kind) {
    case "item_label":
      if (u(e, ["kind", "category"], "Migration lookup adapter"), e.category !== "map_node" && e.category !== "attachment")
        throw new Error("Migration lookup category is invalid");
      return;
    case "document_folder_name":
      if (u(e, ["kind", "mapId", "parentId"], "Migration lookup adapter"), !z.test(e.mapId) || e.parentId !== "root" && !z.test(e.parentId))
        throw new Error("Migration lookup folder scope is invalid");
      return;
    case "map_tag_name":
      if (u(e, ["kind", "mapId"], "Migration lookup adapter"), !z.test(e.mapId)) throw new Error("Migration lookup map scope is invalid");
      return;
    case "relationship_role":
      if (u(e, ["kind", "mapId", "lowId", "highId"], "Migration lookup adapter"), !z.test(e.mapId) || !z.test(e.lowId) || !z.test(e.highId) || e.lowId >= e.highId)
        throw new Error("Migration lookup relationship scope is invalid");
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
    case "relationship_role":
      return [e.kind, e.mapId, e.lowId, e.highId];
  }
}
function _i(e, t) {
  switch (P(e, "Migration adapter"), e.kind) {
    case "legacy-object":
      t === Ce ? u(e, ["kind"], "Migration adapter") : (u(e, ["kind", "lookup"], "Migration adapter"), Ki(e.lookup));
      return;
    case "legacy-metadata-key":
    case "retire":
    case "preserve":
      u(e, ["kind"], "Migration adapter");
      return;
    case "legacy-attachment":
      u(e, ["kind", "parentFamily", "parentObjectId", "parentObjectVersion"], "Migration adapter");
      return;
    case "key-reference":
      u(e, ["kind", "targetFamily", "targetObjectId", "targetObjectVersion"], "Migration adapter");
      return;
    case "recreate-sharing-public":
    case "rotate-sharing-private":
      u(e, ["kind", "groupId"], "Migration adapter");
      return;
    case "recipient-grant":
      u(e, [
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
      return t === Ce ? [e.kind] : [e.kind, e.lookup ? vi(e.lookup) : null];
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
function ji(e) {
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
  return sr(await re(Ae(ji(e))));
}
function Ri(e, t) {
  if (P(e, "Migration catalogue entry"), u(e, [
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
  ], "Migration catalogue entry"), !Pe.test(e.family)) throw new Error("Migration entry family is invalid");
  if (typeof e.objectId != "string" || !tt.test(e.objectId))
    throw new Error("Migration entry objectId is invalid");
  if (le(e.objectVersion, "Migration entry objectVersion", 1), !["rotate", "recreate", "retire", "preserve"].includes(e.disposition))
    throw new Error("Migration entry disposition is unsupported");
  if (!be.test(e.sourceDigestHex)) throw new Error("Migration source digest is invalid");
  if (le(e.sourceBytes, "Migration sourceBytes"), typeof e.requiresKey != "boolean" || typeof e.keyPresent != "boolean" || typeof e.isBlob != "boolean")
    throw new Error("Migration entry flags are invalid");
  if (e.blockerCode !== null || e.requiresKey && !e.keyPresent)
    throw new Error("Migration catalogue contains a blocked or missing-key entry");
  const r = e.adapter;
  if (_i(r, t), t === we && r.kind === "legacy-object") {
    const i = {
      content_item: "item_label",
      content_document_folder: "document_folder_name",
      content_map_tag: "map_tag_name",
      content_relationship: "relationship_role"
    };
    if (!i[e.family] || r.lookup?.kind !== i[e.family])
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
  if (P(e, "Account migration catalogue"), u(e, [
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
  ], "Account migration catalogue"), !e || e.schema !== Ce && e.schema !== we)
    throw new Error("Unsupported account migration catalogue");
  if (nt({
    deploymentId: e.deploymentId,
    ownerId: e.ownerId,
    rootEpoch: e.targetRootEpoch
  }), !z.test(e.operationId))
    throw new Error("Migration operationId is invalid");
  if (le(e.sourceRootEpoch, "sourceRootEpoch"), le(e.targetRootEpoch, "targetRootEpoch", 1), e.targetRootEpoch <= e.sourceRootEpoch) throw new Error("Migration target epoch must advance");
  if (e.purpose !== et) throw new Error("Migration purpose is unsupported");
  if (!be.test(e.sourceManifestDigestHex))
    throw new Error("Migration source manifest digest is invalid");
  if (!Array.isArray(e.entries) || e.entries.length < 1 || e.entries.length > 1e5)
    throw new Error("Migration catalogue size is invalid");
  let t = "";
  const r = /* @__PURE__ */ new Set();
  for (const a of e.entries) {
    Ri(a, e.schema);
    const s = B(a);
    if (r.has(s)) throw new Error("Migration catalogue contains a duplicate entry");
    if (t && s <= t) throw new Error("Migration catalogue is not canonically ordered");
    r.add(s), t = s;
  }
  if (!be.test(e.digestHex) || await pr(e) !== e.digestHex)
    throw new Error("Migration catalogue digest does not match");
  for (const a of e.entries) {
    const s = a.adapter;
    if ("targetFamily" in s) {
      if (!Pe.test(s.targetFamily) || !tt.test(s.targetObjectId))
        throw new Error("Migration adapter target is invalid");
      le(s.targetObjectVersion, "Migration adapter targetObjectVersion", 1);
    }
    if (s.kind === "legacy-attachment") {
      if (!Pe.test(s.parentFamily) || !tt.test(s.parentObjectId))
        throw new Error("Migration attachment parent is invalid");
      le(s.parentObjectVersion, "Migration attachment parentObjectVersion", 1);
    }
    if ((s.kind === "recreate-sharing-public" || s.kind === "rotate-sharing-private") && !z.test(s.groupId))
      throw new Error("Migration sharing groupId is invalid");
    if (s.kind === "recipient-grant") {
      if (!z.test(s.recipientId) || !z.test(s.recipientKeyId))
        throw new Error("Migration recipient grant identity is invalid");
      y(s.recipientPublicKeyB64u, 32);
    }
    if ("targetFamily" in s) {
      const l = `${s.targetFamily}${L}${s.targetObjectId}${L}${s.targetObjectVersion}`;
      if (!r.has(l)) throw new Error("Migration adapter references an absent object");
    }
    if (s.kind === "legacy-attachment") {
      const l = `${s.parentFamily}${L}${s.parentObjectId}${L}${s.parentObjectVersion}`;
      if (!r.has(l)) throw new Error("Migration attachment references an absent parent");
    }
  }
  if (e.schema === we && e.entries.filter((a) => a.adapter.kind === "legacy-metadata-key").length !== 1)
    throw new Error("Migration lookup authority is missing or duplicated");
  const i = e.entries.flatMap((a) => a.adapter.kind === "recreate-sharing-public" ? [{ entry: a, groupId: a.adapter.groupId }] : []), n = e.entries.flatMap((a) => a.adapter.kind === "rotate-sharing-private" ? [{ entry: a, groupId: a.adapter.groupId }] : []);
  if (i.length !== n.length || i.some((a) => !n.some((s) => s.groupId === a.groupId)))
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
async function ve(e, t) {
  await p.ready;
  let r;
  try {
    r = p.from_base64(t);
  } catch {
    throw new Error("Legacy envelope is invalid");
  }
  if (r.length <= p.crypto_secretbox_NONCEBYTES + p.crypto_secretbox_MACBYTES)
    throw new Error("Legacy envelope is invalid");
  const i = r.slice(0, p.crypto_secretbox_NONCEBYTES), n = r.slice(p.crypto_secretbox_NONCEBYTES), a = p.crypto_secretbox_open_easy(n, i, e);
  if (!a) throw new Error("Legacy envelope authentication failed");
  return a;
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
  const r = Y(e);
  try {
    return await _(r, t.bytes(), Je);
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
    n = await G(i, t, r);
    const a = p.crypto_scalarmult_base(n), s = y(ni(r), 32);
    try {
      if (!ae(a, s))
        throw new Error("Migrated sharing private key does not match its pinned public key");
    } finally {
      a.fill(0), s.fill(0);
    }
    return new Ee(n);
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
  return pe(t, {
    ...ht(e),
    secretKind: "target-root",
    family: "account_root",
    objectId: e.ownerId,
    objectVersion: e.targetRootEpoch
  });
}
async function Bi(e, t, r) {
  await ft(r);
  const i = dr(e);
  let n;
  try {
    return n = await G(i, t, lr(r)), new fe(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function Q(e) {
  return sr(await re(Ae(e)));
}
function ie(e) {
  return [e.v, e.alg, e.nonce_b64u, e.ciphertext_b64u];
}
function Si(e) {
  return [e.algorithm, e.nonce, e.ciphertext];
}
function ue(e) {
  return [e.v, e.algorithm, e.slot, Si(e.envelope)];
}
function yr(e) {
  return [e.family, e.objectId, e.objectVersion, e.lookupHash];
}
function Ai(e, t) {
  if (P(t, "Migration lookup payload"), e.kind === "item_label") {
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
  if (typeof t.role != "string" || typeof t.sourceId != "string" || typeof t.targetId != "string" || typeof t.direction != "string")
    throw new Error("Migrated relationship lookup payload is incomplete");
  const r = t.sourceId === e.lowId && t.targetId === e.highId, i = t.sourceId === e.highId && t.targetId === e.lowId;
  if (!r && !i) throw new Error("Migrated relationship endpoints do not match");
  if (t.direction !== "symmetric" && t.direction !== (r ? "forward" : "reverse"))
    throw new Error("Migrated relationship direction does not match its endpoints");
  return {
    kind: e.kind,
    mapId: e.mapId,
    lowId: e.lowId,
    highId: e.highId,
    direction: t.direction,
    value: t.role
  };
}
async function ur(e, t, r) {
  if (t.adapter.kind !== "legacy-object" || !t.adapter.lookup)
    throw new Error("Migration lookup adapter is missing");
  const i = await Ei(
    e,
    Ai(t.adapter.lookup, r)
  );
  if (i === null) throw new Error("Migration lookup value is empty");
  return {
    family: t.family,
    objectId: t.objectId,
    objectVersion: t.objectVersion,
    lookupHash: i
  };
}
function fr(e) {
  return [e.v, e.alg, e.ciphertext_b64u];
}
function $e(e, t) {
  if (P(e, t), u(e, ["v", "algorithm", "slot", "envelope"], t), e.v !== 1 || e.algorithm !== "xsalsa20-poly1305" || typeof e.slot != "string" || !Pe.test(e.slot))
    throw new Error(`${t} is unsupported or malformed`);
  xe(e.envelope, `${t} envelope`);
}
function Rt(e, t, r) {
  const i = B(t);
  if (e && i <= e) throw new Error(`${r} is duplicated or not canonically ordered`);
  return i;
}
async function pn(e, t, r) {
  await p.ready, await ft(t);
  const i = t.schema === we;
  if (P(r, "Staged account hierarchy"), u(r, [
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
  ], "Staged account hierarchy"), r.v !== 1 || r.sourceManifestDigestHex !== t.sourceManifestDigestHex || r.catalogueDigestHex !== t.digestHex || !be.test(r.stagingDigestHex) || !Array.isArray(r.stagedObjects) || i && !Array.isArray(r.stagedLookups) || !Array.isArray(r.stagedAttachments) || !Array.isArray(r.recipientGrants))
    throw new Error("Staged account hierarchy does not match its catalogue");
  const n = t.entries.filter((w) => w.adapter.kind === "legacy-object"), a = t.entries.filter((w) => w.adapter.kind === "legacy-attachment"), s = t.entries.filter((w) => w.adapter.kind === "recipient-grant"), l = t.entries.filter((w) => w.adapter.kind === "legacy-metadata-key"), I = t.entries.filter((w) => w.adapter.kind === "recreate-sharing-public"), A = t.entries.filter((w) => w.adapter.kind === "rotate-sharing-private");
  if (r.stagedObjects.length !== n.length || i && r.stagedLookups?.length !== n.length || r.stagedAttachments.length !== a.length || r.recipientGrants.length !== s.length || r.metadataLookupKeyEnvelope !== null != (l.length === 1) || r.sharingHierarchy !== null != (I.length === 1))
    throw new Error("Staged account hierarchy is incomplete or contains extras");
  const j = await Bi(
    e,
    r.targetRootEnvelope,
    t
  ), T = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, J = ht(t), V = /* @__PURE__ */ new Map(), O = [];
  let U = null;
  try {
    i && (U = await nr(
      j,
      T,
      r.metadataLookupKeyEnvelope
    ));
    let w = "";
    for (const o of r.stagedObjects) {
      if (P(o, "Staged migration object"), u(o, [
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
      w = Rt(w, o, "Staged migration objects");
      const f = n.find((g) => B(g) === B(o));
      if (!f || o.sourceDigestHex !== f.sourceDigestHex)
        throw new Error("Staged migration object does not match its catalogue");
      const h = await fi(
        j,
        o.wrappedOek,
        ot(T, o.objectId)
      );
      try {
        const g = /* @__PURE__ */ new Set();
        let c;
        for (const m of o.ciphertext) {
          if ($e(m, "Staged migration ciphertext"), g.has(m.slot)) throw new Error("Staged migration ciphertext slot is duplicated");
          g.add(m.slot);
          const E = await ye(m.envelope, h);
          m.slot === "encrypted_data" && (c = E);
        }
        if (i) {
          if (c === void 0 || !U)
            throw new Error("Staged migration lookup source is missing");
          O.push(await ur(U, f, c));
        }
        const b = await Q([
          1,
          t.digestHex,
          o.family,
          o.objectId,
          o.objectVersion,
          o.sourceDigestHex,
          ie(o.wrappedOek),
          o.ciphertext.map(ue)
        ]);
        if (o.outputDigestHex !== b) throw new Error("Staged migration object digest does not match");
        V.set(B(o), new Uint8Array(h));
      } finally {
        h.fill(0);
      }
    }
    if (i)
      for (let o = 0; o < O.length; o++) {
        const f = r.stagedLookups[o];
        P(f, "Staged migration lookup"), u(
          f,
          ["family", "objectId", "objectVersion", "lookupHash"],
          "Staged migration lookup"
        );
        const h = O[o];
        if (f.family !== h.family || f.objectId !== h.objectId || f.objectVersion !== h.objectVersion || typeof f.lookupHash != "string" || !be.test(f.lookupHash) || f.lookupHash !== h.lookupHash)
          throw new Error("Staged migration lookup does not match its encrypted source");
      }
    w = "";
    for (const o of r.stagedAttachments) {
      if (P(o, "Staged migration attachment"), u(o, [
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
      w = Rt(w, o, "Staged migration attachments");
      const f = a.find((E) => B(E) === B(o));
      if (!f || f.adapter.kind !== "legacy-attachment" || o.sourceDigestHex !== f.sourceDigestHex || o.parentFamily !== f.adapter.parentFamily || o.parentObjectId !== f.adapter.parentObjectId || o.parentObjectVersion !== f.adapter.parentObjectVersion)
        throw new Error("Staged migration attachment does not match its catalogue");
      if ($e(o.encryptedFileKey, "Staged migration file-key ciphertext"), $e(o.encryptedFileData, "Staged migration file-data ciphertext"), o.encryptedFileKey.slot !== "encrypted_file_key" || o.encryptedFileData.slot !== "encrypted_file_data")
        throw new Error("Staged migration attachment slots are invalid");
      const h = `${o.parentFamily}${L}${o.parentObjectId}${L}${o.parentObjectVersion}`, g = V.get(h);
      if (!g) throw new Error("Staged migration attachment parent key is unavailable");
      const c = await ye(o.encryptedFileKey.envelope, g);
      if (!c || typeof c != "object" || Array.isArray(c) || Object.keys(c).length !== 1 || !Array.isArray(c.dek) || c.dek.length !== 32 || c.dek.some((E) => !Number.isInteger(E) || E < 0 || E > 255))
        throw new Error("Staged migration attachment key payload is invalid");
      const b = Uint8Array.from(c.dek);
      try {
        await ye(o.encryptedFileData.envelope, b);
      } finally {
        b.fill(0);
      }
      const m = await Q([
        1,
        t.digestHex,
        o.family,
        o.objectId,
        o.objectVersion,
        o.sourceDigestHex,
        o.parentFamily,
        o.parentObjectId,
        o.parentObjectVersion,
        ue(o.encryptedFileKey),
        ue(o.encryptedFileData)
      ]);
      if (o.outputDigestHex !== m) throw new Error("Staged migration attachment digest does not match");
    }
    if (r.metadataLookupKeyEnvelope && !i) {
      const o = l[0], f = pe(T, {
        ...J,
        secretKind: "metadata-lookup-key",
        family: o.family,
        objectId: o.objectId,
        objectVersion: o.objectVersion
      }), h = await Be(j, f);
      let g;
      try {
        if (g = await G(h, r.metadataLookupKeyEnvelope, f), g.length !== 32) throw new Error("Staged metadata lookup key has invalid length");
      } finally {
        h.fill(0), g?.fill(0);
      }
    }
    if (r.sharingHierarchy) {
      const o = r.sharingHierarchy;
      P(o, "Staged sharing hierarchy"), u(o, [
        "v",
        "groupId",
        "publicKeyB64u",
        "privateKeyEnvelope",
        "outputDigestHex"
      ], "Staged sharing hierarchy");
      const f = I[0], h = A[0];
      if (o.v !== 1 || f.adapter.kind !== "recreate-sharing-public" || h.adapter.kind !== "rotate-sharing-private" || o.groupId !== f.adapter.groupId || o.groupId !== h.adapter.groupId || typeof o.publicKeyB64u != "string" || typeof o.outputDigestHex != "string")
        throw new Error("Staged sharing hierarchy does not match its catalogue");
      y(o.publicKeyB64u, 32);
      const g = await Q([
        1,
        t.digestHex,
        o.groupId,
        o.publicKeyB64u,
        ie(o.privateKeyEnvelope)
      ]);
      if (o.outputDigestHex !== g) throw new Error("Staged sharing hierarchy digest does not match");
      const c = pe(T, {
        ...J,
        secretKind: "sharing-private-key",
        family: h.family,
        objectId: h.objectId,
        objectVersion: h.objectVersion,
        publicKeyB64u: o.publicKeyB64u
      });
      (await Pi(
        j,
        o.privateKeyEnvelope,
        c
      )).dispose();
    }
    const R = new Set(s);
    for (const o of r.recipientGrants) {
      if (P(o, "Staged migration recipient grant"), u(o, [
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
      if (P(o.grant, "Staged migration sealed grant"), u(o.grant, ["v", "alg", "ciphertext_b64u"], "Staged migration sealed grant"), o.grant.v !== 2 || o.grant.alg !== Me || typeof o.grant.ciphertext_b64u != "string")
        throw new Error("Staged migration sealed grant is unsupported");
      y(o.recipientPublicKeyB64u, 32);
      const f = y(o.grant.ciphertext_b64u);
      if (f.length <= ki || f.length > 65536)
        throw new Error("Staged migration sealed grant has invalid length");
      const h = [];
      for (const g of R) {
        if (g.adapter.kind !== "recipient-grant" || g.adapter.targetFamily !== o.family || g.adapter.targetObjectId !== o.objectId || g.adapter.targetObjectVersion !== o.objectVersion || g.adapter.recipientId !== o.recipientId || g.adapter.recipientKeyId !== o.recipientKeyId || g.adapter.recipientPublicKeyB64u !== o.recipientPublicKeyB64u) continue;
        const c = pt(T, {
          ...J,
          family: o.family,
          objectId: o.objectId,
          objectVersion: o.objectVersion,
          recipientId: o.recipientId,
          recipientKeyId: o.recipientKeyId,
          recipientPublicKeyB64u: o.recipientPublicKeyB64u
        });
        await Q([
          1,
          t.digestHex,
          g.family,
          g.objectId,
          g.sourceDigestHex,
          c.kind,
          fr(o.grant)
        ]) === o.outputDigestHex && h.push(g);
      }
      if (h.length !== 1) throw new Error("Staged migration recipient grant does not match its catalogue");
      R.delete(h[0]);
    }
    if (R.size !== 0) throw new Error("Staged migration recipient grants are incomplete");
    const q = await Q([
      1,
      t.digestHex,
      ie(r.targetRootEnvelope),
      r.stagedObjects.map((o) => o.outputDigestHex),
      r.stagedAttachments.map((o) => o.outputDigestHex),
      r.recipientGrants.map((o) => o.outputDigestHex),
      r.metadataLookupKeyEnvelope ? ie(r.metadataLookupKeyEnvelope) : null,
      r.sharingHierarchy?.outputDigestHex ?? null,
      ...i ? [r.stagedLookups.map(yr)] : []
    ]);
    if (q !== r.stagingDigestHex)
      throw new Error("Staged account hierarchy digest does not match");
    return {
      v: 1,
      targetRoot: j,
      sourceManifestDigestHex: r.sourceManifestDigestHex,
      catalogueDigestHex: r.catalogueDigestHex,
      stagingDigestHex: q,
      targetRootEpoch: t.targetRootEpoch,
      stagedObjectCount: r.stagedObjects.length,
      ...i ? { stagedLookupCount: r.stagedLookups.length } : {},
      stagedAttachmentCount: r.stagedAttachments.length,
      recipientGrantCount: r.recipientGrants.length,
      metadataLookupKeyPresent: r.metadataLookupKeyEnvelope !== null,
      sharingHierarchyPresent: r.sharingHierarchy !== null
    };
  } catch (w) {
    throw j.dispose(), w;
  } finally {
    U?.dispose();
    for (const w of V.values()) w.fill(0);
  }
}
function Oi(e, t) {
  if (!Array.isArray(t)) throw new Error("Migration sources must be an array");
  const r = /* @__PURE__ */ new Map();
  for (const n of t) {
    P(n, "Migration source");
    const a = ["kind", "family", "objectId", "objectVersion", "sourceDigestHex"];
    if (n.kind === "legacy-object") {
      if (u(n, [...a, "encryptedOek", "payloads"], "Migration source"), typeof n.encryptedOek != "string" || !Array.isArray(n.payloads) || n.payloads.length < 1 || n.payloads.length > 256)
        throw new Error("Migration object source is malformed");
      for (const I of n.payloads)
        P(I, "Migration object payload"), u(I, ["slot", "envelope"], "Migration object payload"), xe(I.envelope, "Migration object envelope");
    } else if (n.kind === "legacy-attachment")
      u(n, [...a, "encryptedFileKey", "encryptedFileData"], "Migration source"), xe(n.encryptedFileKey, "Migration attachment key envelope"), xe(n.encryptedFileData, "Migration attachment data envelope");
    else if (n.kind === "legacy-metadata-key") {
      if (u(n, [...a, "encryptedMetadataLookupKey"], "Migration source"), typeof n.encryptedMetadataLookupKey != "string")
        throw new Error("Migration metadata-key source is malformed");
    } else
      throw new Error("Migration source adapter is unsupported");
    const s = B(n);
    if (r.has(s)) throw new Error("Migration sources contain a duplicate entry");
    const l = e.entries.find((I) => B(I) === s);
    if (!l || l.adapter.kind !== n.kind || l.sourceDigestHex !== n.sourceDigestHex)
      throw new Error("Migration source does not match the immutable catalogue");
    r.set(s, n);
  }
  const i = e.entries.filter((n) => ["legacy-object", "legacy-attachment", "legacy-metadata-key"].includes(n.adapter.kind));
  if (r.size !== i.length || i.some((n) => !r.has(B(n))))
    throw new Error("Migration sources are incomplete or contain extras");
  return r;
}
async function dn(e, t, r) {
  await p.ready, await ft(t);
  const i = t.schema === we, n = Oi(t, r), a = dr(e), s = await di(), l = {
    deploymentId: t.deploymentId,
    ownerId: t.ownerId,
    rootEpoch: t.targetRootEpoch
  }, I = ht(t), A = /* @__PURE__ */ new Map(), j = [], T = [], J = [], V = [];
  let O = null, U = null, w = null;
  try {
    const R = t.entries.find((c) => c.adapter.kind === "legacy-metadata-key");
    if (i) {
      const c = n.get(B(R)), b = await ve(a, c.encryptedMetadataLookupKey);
      try {
        if (b.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
      } finally {
        b.fill(0);
      }
      O = await wi(s, l), U = await nr(s, l, O);
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-object") continue;
      const b = n.get(B(c)), m = await ve(a, b.encryptedOek), E = p.randombytes_buf(32);
      try {
        if (m.length !== 32) throw new Error("Legacy object key has invalid length");
        const v = /* @__PURE__ */ new Set(), M = [];
        let F;
        for (const H of b.payloads) {
          if (!/^[a-z][a-z0-9_]{0,63}$/.test(H.slot) || v.has(H.slot))
            throw new Error("Migration payload slot is invalid or duplicated");
          v.add(H.slot);
          const N = await ye(H.envelope, m);
          H.slot === "encrypted_data" && (F = N), M.push({
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: H.slot,
            envelope: await qe(N, E)
          });
        }
        if (M.length < 1) throw new Error("Migration object has no ciphertext payload");
        if (i) {
          if (F === void 0 || !U)
            throw new Error("Migration lookup source is missing");
          T.push(await ur(U, c, F));
        }
        const X = await ui(
          s,
          E,
          ot(l, c.objectId)
        ), D = await Q([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.objectVersion,
          c.sourceDigestHex,
          ie(X),
          M.map(ue)
        ]);
        j.push({
          v: 1,
          family: c.family,
          objectId: c.objectId,
          objectVersion: c.objectVersion,
          sourceDigestHex: c.sourceDigestHex,
          wrappedOek: X,
          ciphertext: M,
          outputDigestHex: D
        }), A.set(B(c), new Uint8Array(E));
      } finally {
        m.fill(0), E.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "legacy-attachment") continue;
      const b = n.get(B(c)), m = `${c.adapter.parentFamily}${L}${c.adapter.parentObjectId}${L}${c.adapter.parentObjectVersion}`, E = A.get(m);
      if (!E) throw new Error("Migration attachment parent key is unavailable");
      const v = t.entries.find((D) => B(D) === m), M = n.get(m), F = await ve(a, M.encryptedOek), X = p.randombytes_buf(32);
      try {
        const D = await ye(b.encryptedFileKey, F);
        if (!D || !Array.isArray(D.dek) || D.dek.length !== 32 || D.dek.some((N) => !Number.isInteger(N) || N < 0 || N > 255))
          throw new Error("Legacy attachment key payload is invalid");
        const H = Uint8Array.from(D.dek);
        try {
          const N = await ye(b.encryptedFileData, H), Ie = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_key",
            envelope: await qe({ dek: Array.from(X) }, E)
          }, ke = {
            v: 1,
            algorithm: "xsalsa20-poly1305",
            slot: "encrypted_file_data",
            envelope: await qe(N, X)
          }, Z = await Q([
            1,
            t.digestHex,
            c.family,
            c.objectId,
            c.objectVersion,
            c.sourceDigestHex,
            v.family,
            v.objectId,
            v.objectVersion,
            ue(Ie),
            ue(ke)
          ]);
          J.push({
            v: 1,
            family: c.family,
            objectId: c.objectId,
            objectVersion: c.objectVersion,
            sourceDigestHex: c.sourceDigestHex,
            parentFamily: v.family,
            parentObjectId: v.objectId,
            parentObjectVersion: v.objectVersion,
            encryptedFileKey: Ie,
            encryptedFileData: ke,
            outputDigestHex: Z
          });
        } finally {
          H.fill(0);
        }
      } finally {
        F.fill(0), X.fill(0);
      }
    }
    if (R && !i) {
      if (t.entries.filter((M) => M.adapter.kind === "legacy-metadata-key").length !== 1)
        throw new Error("Multiple metadata lookup keys are unsupported");
      const c = n.get(B(R)), b = await ve(a, c.encryptedMetadataLookupKey), m = p.randombytes_buf(32), E = pe(l, {
        ...I,
        secretKind: "metadata-lookup-key",
        family: R.family,
        objectId: R.objectId,
        objectVersion: R.objectVersion
      }), v = await Be(s, E);
      try {
        if (b.length !== 32) throw new Error("Legacy metadata lookup key has invalid length");
        O = await $(v, m, E);
      } finally {
        b.fill(0), m.fill(0), v.fill(0);
      }
    }
    const q = t.entries.find((c) => c.adapter.kind === "recreate-sharing-public"), o = t.entries.find((c) => c.adapter.kind === "rotate-sharing-private");
    if (q && o && q.adapter.kind === "recreate-sharing-public" && o.adapter.kind === "rotate-sharing-private") {
      const c = p.crypto_box_keypair(), b = d(c.publicKey), m = pe(l, {
        ...I,
        secretKind: "sharing-private-key",
        family: o.family,
        objectId: o.objectId,
        objectVersion: o.objectVersion,
        publicKeyB64u: b
      }), E = await Be(s, m);
      try {
        const v = await $(E, c.privateKey, m);
        w = {
          v: 1,
          groupId: q.adapter.groupId,
          publicKeyB64u: b,
          privateKeyEnvelope: v,
          outputDigestHex: await Q([
            1,
            t.digestHex,
            q.adapter.groupId,
            b,
            ie(v)
          ])
        };
      } finally {
        c.privateKey.fill(0), E.fill(0);
      }
    }
    for (const c of t.entries) {
      if (c.adapter.kind !== "recipient-grant") continue;
      const b = `${c.adapter.targetFamily}${L}${c.adapter.targetObjectId}${L}${c.adapter.targetObjectVersion}`, m = A.get(b);
      if (!m) throw new Error("Migration recipient grant target key is unavailable");
      const E = pt(l, {
        ...I,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u
      }), v = await ut(m, c.adapter.recipientPublicKeyB64u, E);
      V.push({
        v: 1,
        family: c.adapter.targetFamily,
        objectId: c.adapter.targetObjectId,
        objectVersion: c.adapter.targetObjectVersion,
        recipientId: c.adapter.recipientId,
        recipientKeyId: c.adapter.recipientKeyId,
        recipientPublicKeyB64u: c.adapter.recipientPublicKeyB64u,
        grant: v,
        outputDigestHex: await Q([
          1,
          t.digestHex,
          c.family,
          c.objectId,
          c.sourceDigestHex,
          E.kind,
          fr(v)
        ])
      });
    }
    const f = Y(s);
    let h;
    try {
      h = await $(
        a,
        f,
        lr(t)
      );
    } finally {
      f.fill(0);
    }
    const g = await Q([
      1,
      t.digestHex,
      ie(h),
      j.map((c) => c.outputDigestHex),
      J.map((c) => c.outputDigestHex),
      V.map((c) => c.outputDigestHex),
      O ? ie(O) : null,
      w?.outputDigestHex ?? null,
      ...i ? [T.map(yr)] : []
    ]);
    return {
      v: 1,
      targetRoot: s,
      targetRootEnvelope: h,
      sourceManifestDigestHex: t.sourceManifestDigestHex,
      catalogueDigestHex: t.digestHex,
      stagingDigestHex: g,
      stagedObjects: j,
      ...i ? { stagedLookups: T } : {},
      stagedAttachments: J,
      recipientGrants: V,
      metadataLookupKeyEnvelope: O,
      sharingHierarchy: w
    };
  } catch (R) {
    throw s.dispose(), R;
  } finally {
    a.fill(0), U?.dispose();
    for (const R of A.values()) R.fill(0);
  }
}
function hr(e) {
  if (e.kind !== "contact-recipient-key")
    throw new Error("Contact recipient private-key wrapping requires a contact-recipient-key context");
  Dt(e);
}
async function gr(e, t) {
  const r = Y(e);
  try {
    return await _(r, t.bytes(), Pt);
  } finally {
    r.fill(0);
  }
}
async function wr(e, t) {
  await p.ready, C(e, p.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = p.crypto_scalarmult_base(e), i = y(
    Dt(t),
    p.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!ae(r, i))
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
    return await wr(i, r), n = await gr(e, r), await $(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function yn(e, t, r) {
  hr(r);
  const i = await gr(e, r);
  let n;
  try {
    return n = await G(i, t, r), await wr(n, r), new Ee(n);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
function br(e) {
  if (e.kind !== "inheritance-recipient-key")
    throw new Error("Inheritance recipient private-key wrapping requires an inheritance-recipient-key context");
  Tt(e);
}
async function mr(e, t) {
  const r = Y(e);
  try {
    return await _(
      r,
      t.bytes(),
      Bt
    );
  } finally {
    r.fill(0);
  }
}
async function Er(e, t) {
  await p.ready, C(e, p.crypto_box_SECRETKEYBYTES, "Recipient private key");
  const r = p.crypto_scalarmult_base(e), i = y(
    Tt(t),
    p.crypto_box_PUBLICKEYBYTES
  );
  try {
    if (!ae(r, i))
      throw new Error("Recipient private key does not match the pinned inheritance public key");
  } finally {
    r.fill(0), i.fill(0);
  }
}
async function un(e, t, r) {
  br(r);
  const i = dt(t);
  let n;
  try {
    return await Er(i, r), n = await mr(e, r), await $(n, i, r);
  } finally {
    i.fill(0), n?.fill(0);
  }
}
async function fn(e, t, r) {
  br(r);
  const i = await mr(e, r);
  let n;
  try {
    return n = await G(i, t, r), await Er(n, r), new Ee(n);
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
  if (typeof e != "string" || !Tr(e, he))
    throw new Error("Recovery phrase is invalid");
  let t;
  try {
    t = new Uint8Array(Vr(e, he));
  } catch {
    throw new Error("Recovery phrase is invalid");
  }
  if (t.length !== gt || rt(t, he) !== e)
    throw t.fill(0), new Error("Recovery phrase is invalid");
  return t;
}
async function kr(e, t) {
  return _(e, t.bytes(), Qe);
}
async function hn(e, t) {
  const r = crypto.getRandomValues(new Uint8Array(gt));
  return Ci(e, t, r);
}
async function Ci(e, t, r) {
  Ir(t), C(r, gt, "Recovery entropy");
  const i = new Uint8Array(r), n = Y(e);
  let a;
  try {
    const s = rt(i, he);
    return a = await kr(i, t), {
      phrase: s,
      envelope: await $(a, n, t)
    };
  } finally {
    i.fill(0), n.fill(0), a?.fill(0);
  }
}
async function gn(e, t, r) {
  Ir(r);
  const i = Mi(e);
  let n, a;
  try {
    return n = await kr(i, r), a = await G(n, t, r), new fe(a);
  } catch {
    throw new Error("Recovery kit could not be opened");
  } finally {
    i.fill(0), n?.fill(0), a?.fill(0);
  }
}
const Kr = "ed25519-sha256-context-v2";
async function vr(e, t) {
  await p.ready;
  const r = Y(e);
  let i;
  try {
    return i = await _(
      r,
      Vt(t).bytes(),
      qr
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
  const i = st(t, r), n = await re(i.bytes()), a = await vr(e, t);
  try {
    return {
      v: 2,
      alg: Kr,
      challenge_digest_b64u: d(n),
      signature_b64u: d(p.crypto_sign_detached(n, a.privateKey))
    };
  } finally {
    n.fill(0), a.privateKey.fill(0);
  }
}
async function wn(e, t, r, i, n) {
  if (await p.ready, !Number.isSafeInteger(n) || n < 0)
    throw new Error("nowSeconds must be a safe non-negative integer");
  if (!i || typeof i != "object" || Array.isArray(i))
    throw new Error("Recovery proof must be an object");
  if (u(
    i,
    ["v", "alg", "challenge_digest_b64u", "signature_b64u"],
    "Recovery proof"
  ), i.v !== 2 || i.alg !== Kr)
    throw new Error("Unsupported recovery proof profile");
  const a = y(e, p.crypto_sign_PUBLICKEYBYTES), s = y(i.signature_b64u, p.crypto_sign_BYTES), l = y(i.challenge_digest_b64u, 32), I = await re(st(t, r).bytes());
  return r.expiresAt < n || !ae(l, I) ? !1 : p.crypto_sign_verify_detached(s, I, a);
}
const _r = "ed25519-sha256-inheritance-context-v2";
async function Ti(e, t) {
  await p.ready;
  const r = Y(e);
  let i;
  try {
    return i = await _(
      r,
      Ut(t).bytes(),
      Fr
    ), p.crypto_sign_seed_keypair(i);
  } finally {
    r.fill(0), i?.fill(0);
  }
}
async function Vi(e, t, r) {
  await p.ready;
  const i = await re(ct(t, r).bytes()), n = await Ti(e, t);
  try {
    return {
      publicKeyB64u: d(n.publicKey),
      proof: {
        v: 2,
        alg: _r,
        context_digest_b64u: d(i),
        signature_b64u: d(p.crypto_sign_detached(i, n.privateKey))
      }
    };
  } finally {
    i.fill(0), n.privateKey.fill(0);
  }
}
async function bn(e, t, r, i) {
  if (await p.ready, !i || typeof i != "object" || Array.isArray(i))
    throw new Error("Inheritance manifest proof must be an object");
  if (u(
    i,
    ["v", "alg", "context_digest_b64u", "signature_b64u"],
    "Inheritance manifest proof"
  ), i.v !== 2 || i.alg !== _r)
    throw new Error("Unsupported inheritance manifest proof profile");
  const n = y(e, p.crypto_sign_PUBLICKEYBYTES), a = y(i.signature_b64u, p.crypto_sign_BYTES), s = y(i.context_digest_b64u, 32), l = await re(ct(t, r).bytes());
  return ae(s, l) ? p.crypto_sign_verify_detached(a, l, n) : !1;
}
const wt = 16, je = 26, Ui = 4, Li = oe("atlaset-transfer-code-v2"), qi = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function Fi(e, t) {
  const r = new Uint8Array(e.length + t.length);
  return r.set(e), r.set(t, e.length), r;
}
function Ni(e) {
  return e.toUpperCase().replaceAll("O", "0").replace(/[IL]/g, "1");
}
async function xr(e) {
  const t = Fi(Li, e), r = await re(t);
  t.fill(0);
  const i = [
    r[0] >> 3,
    (r[0] & 7) << 2 | r[1] >> 6,
    r[1] >> 1 & 31,
    (r[1] & 1) << 4 | r[2] >> 4
  ];
  return r.fill(0), i.map((n) => qi[n]).join("");
}
function $i(e) {
  return e.match(/.{1,6}/g)?.join("-") ?? e;
}
async function mn() {
  const e = crypto.getRandomValues(new Uint8Array(wt));
  return jr(e);
}
async function jr(e) {
  C(e, wt, "Transfer secret");
  const t = new Uint8Array(e), r = Ge.encode(t);
  if (r.length !== je)
    throw t.fill(0), new Error("Transfer secret encoding has an unexpected length");
  const i = await xr(t), n = new Nt(t);
  return t.fill(0), { code: $i(`${r}${i}`), secret: n };
}
async function En(e) {
  if (typeof e != "string" || !/^[0-9A-Za-z -]+$/.test(e))
    throw new Error("Transfer code is invalid");
  const t = Ni(e.replace(/[ -]/g, ""));
  if (t.length !== je + Ui)
    throw new Error("Transfer code is invalid");
  const r = t.slice(0, je);
  let i;
  try {
    i = Ge.decode(r);
  } catch {
    throw new Error("Transfer code is invalid");
  }
  if (i.length !== wt || Ge.encode(i) !== r || t.slice(je) !== await xr(i))
    throw i.fill(0), new Error("Transfer code is invalid");
  return new Nt(i);
}
function Rr(e) {
  if (e.kind !== "contact-transfer")
    throw new Error("Contact transfer requires a contact-transfer context");
}
async function Pr(e, t) {
  const r = ci(e);
  try {
    return await _(r, t.bytes(), At);
  } finally {
    r.fill(0);
  }
}
async function In(e, t, r) {
  Rr(r);
  const i = await Pr(t, r);
  try {
    return await $(i, e, r);
  } finally {
    i.fill(0);
  }
}
async function kn(e, t, r) {
  Rr(r);
  const i = await Pr(t, r);
  try {
    return await G(i, e, r);
  } finally {
    i.fill(0);
  }
}
function bt(e) {
  if (e.kind !== "contact-root")
    throw new Error("Recovery contact packet requires a contact-root context");
}
function Yi(e) {
  return oe(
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
    t = JSON.parse(Ot(e));
  } catch {
    throw new Error("Protected contact packet is malformed");
  }
  if (!t || typeof t != "object" || Array.isArray(t))
    throw new Error("Protected contact packet is malformed");
  const r = t;
  if (u(r, ["v", "alg", "nonce_b64u", "ciphertext_b64u"], "Protected contact packet"), r.v !== 2 || r.alg !== "xchacha20poly1305-ietf" || typeof r.nonce_b64u != "string" || typeof r.ciphertext_b64u != "string")
    throw new Error("Protected contact packet is malformed");
  return r;
}
async function Kn(e, t, r) {
  bt(r), await p.ready;
  const i = p.randombytes_buf(32), n = Y(e);
  let a;
  try {
    a = await _(i, r.bytes(), St);
    const s = await $(a, n, r), l = await ut(
      Yi(s),
      t,
      r
    );
    return {
      v: 2,
      service_complement_b64u: d(i),
      sealed_packet: l
    };
  } finally {
    i.fill(0), n.fill(0), a?.fill(0);
  }
}
async function vn(e, t, r, i) {
  bt(i);
  const n = await ar(
    e,
    t,
    r,
    i
  );
  return Gi(n);
}
async function _n(e, t, r) {
  bt(r);
  const i = y(t, 32);
  let n, a;
  try {
    return n = await _(i, r.bytes(), St), a = await G(n, e, r), new fe(a);
  } finally {
    i.fill(0), n?.fill(0), a?.fill(0);
  }
}
function x(e, t = 0) {
  return Uint8Array.from({ length: e }, (r, i) => i + t & 255);
}
function de(e) {
  return d(new Uint8Array(32).fill(e));
}
async function xn() {
  const e = {
    deploymentId: "atlaset-vector",
    ownerId: "123e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 4
  }, t = x(32, 64), r = jt(t), i = x(64), n = Qr(e, 7), a = zr(e, 7), s = await _(
    i,
    n.bytes(),
    We
  ), l = await ee(
    s,
    t,
    n,
    x(24, 31)
  ), I = "a23e4567-e89b-42d3-a456-426614174000", A = x(32, 101), j = ot(e, I), T = await _(
    t,
    j.bytes(),
    ze
  ), J = await ee(
    T,
    A,
    j,
    x(24, 103)
  ), V = x(16, 11), O = Zr(e, 3), U = await _(
    V,
    O.bytes(),
    Qe
  ), w = await ee(
    U,
    t,
    O,
    x(24, 55)
  ), R = rt(V, he), q = {
    operationId: "723e4567-e89b-42d3-a456-426614174000",
    nonceB64u: de(1),
    expiresAt: 2e9,
    expectedSecurityEpoch: 8,
    expectedRelationshipEpoch: 3,
    newCredentialGeneration: 12,
    newOpaqueRegistrationDigestB64u: de(2),
    newPasswordEnvelopeDigestB64u: de(3),
    factorResetPolicy: "replace-all",
    replacementKeyManifestDigestB64u: de(4)
  }, o = await Hi(r, e, q), f = await Di(r, e), h = x(16, 91), g = await jr(h), c = ti(e, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    helperId: "423e4567-e89b-42d3-a456-426614174000",
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 2,
    requestId: "623e4567-e89b-42d3-a456-426614174000",
    requestEpoch: 1,
    requestingDeviceKeyDigestB64u: de(8),
    expiresAt: 2e9
  }), b = await _(
    h,
    c.bytes(),
    At
  ), m = oe("synthetic protected contact packet"), E = await ee(
    b,
    m,
    c,
    x(24, 79)
  ), v = ri(e, {
    recipientId: "823e4567-e89b-42d3-a456-426614174000",
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    objectId: I,
    objectVersion: 4,
    scopeEpoch: 2,
    grantEpoch: 8
  }), M = await Fe(x(32, 17)), F = {
    deploymentId: e.deploymentId,
    ownerId: "423e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 6
  }, X = x(32, 181), D = Jr(F, {
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    ownerId: e.ownerId,
    helperId: F.ownerId,
    helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
    helperPublicKeyB64u: M.publicKeyB64u,
    relationshipEpoch: 2
  }), H = await _(
    X,
    D.bytes(),
    Pt
  ), N = y(M.privateKeyB64u, 32), Ie = await ee(
    H,
    N,
    D,
    x(24, 127)
  ), ke = d(H), Z = {
    deploymentId: e.deploymentId,
    ownerId: "823e4567-e89b-42d3-a456-426614174000",
    rootEpoch: 7
  }, De = x(32, 211), Br = jt(De), W = await Fe(x(32, 37)), He = Xr(
    Z,
    {
      ownerId: e.ownerId,
      recipientId: Z.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: W.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance"
    }
  ), mt = await _(
    De,
    He.bytes(),
    Bt
  ), Et = y(
    W.privateKeyB64u,
    32
  ), Sr = await ee(
    mt,
    Et,
    He,
    x(24, 139)
  ), Ar = await Ne(
    A,
    W.publicKeyB64u,
    v,
    x(32, 73)
  ), Te = {
    manifestDigestB64u: de(10),
    objectId: I,
    objectVersion: 4,
    recipientId: Z.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: W.publicKeyB64u,
    relationshipId: "323e4567-e89b-42d3-a456-426614174000",
    relationshipEpoch: 3,
    scopeEpoch: 2,
    grantEpoch: 8,
    purpose: "inheritance"
  }, It = await Vi(
    r,
    e,
    Te
  ), Or = await Ne(
    A,
    M.publicKeyB64u,
    v,
    x(32, 49)
  ), ce = {
    schema: Ce,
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
  ce.digestHex = await pr(ce);
  const Ke = {
    operationId: ce.operationId,
    sourceRootEpoch: ce.sourceRootEpoch,
    targetRootEpoch: ce.targetRootEpoch,
    manifestDigestHex: ce.digestHex,
    purpose: et
  }, Ve = pe(e, {
    ...Ke,
    secretKind: "metadata-lookup-key",
    family: "profile_key",
    objectId: e.ownerId,
    objectVersion: 1
  }), kt = await _(
    t,
    Ve.bytes(),
    Je
  ), Mr = await ee(
    kt,
    x(32, 151),
    Ve,
    x(24, 173)
  ), Ue = await Fe(x(32, 57)), Le = pe(e, {
    ...Ke,
    secretKind: "sharing-private-key",
    family: "sharing_private_key",
    objectId: e.ownerId,
    objectVersion: 1,
    publicKeyB64u: Ue.publicKeyB64u
  }), Kt = await _(
    t,
    Le.bytes(),
    Je
  ), vt = y(Ue.privateKeyB64u, 32), Cr = await ee(
    Kt,
    vt,
    Le,
    x(24, 197)
  ), _t = pt(e, {
    ...Ke,
    family: "content_item",
    objectId: I,
    objectVersion: 4,
    recipientId: Z.ownerId,
    recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
    recipientPublicKeyB64u: W.publicKeyB64u
  }), Dr = await Ne(
    A,
    W.publicKeyB64u,
    _t,
    x(32, 93)
  ), Hr = {
    opaqueCredentialB64u: d(a.bytes()),
    passwordRootB64u: d(n.bytes()),
    objectKeyB64u: d(j.bytes()),
    wordRootB64u: d(O.bytes()),
    recoveryProofKeyB64u: d(Vt(e).bytes()),
    recoveryProofB64u: d(st(e, q).bytes()),
    contactTransferB64u: d(c.bytes()),
    contactRecipientKeyB64u: d(D.bytes()),
    inheritanceRecipientKeyB64u: d(He.bytes()),
    inheritanceGrantB64u: d(v.bytes()),
    inheritanceManifestKeyB64u: d(Ut(e).bytes()),
    inheritanceManifestB64u: d(
      ct(e, Te).bytes()
    ),
    migrationMetadataKeyB64u: d(Ve.bytes()),
    migrationSharingPrivateKeyB64u: d(Le.bytes()),
    migrationRecipientGrantB64u: d(_t.bytes())
  };
  return r.dispose(), g.secret.dispose(), s.fill(0), U.fill(0), b.fill(0), T.fill(0), H.fill(0), N.fill(0), Br.dispose(), mt.fill(0), Et.fill(0), kt.fill(0), Kt.fill(0), vt.fill(0), {
    schema: "atlaset-recovery-v2-candidate-v1",
    status: "candidate-requires-owner-review",
    syntheticPublicInputsOnly: !0,
    profile: Se,
    account: e,
    inputs: {
      rootB64u: d(t),
      opaqueExportKeyB64u: d(i),
      recoveryEntropyB64u: d(V),
      transferSecretB64u: d(h),
      transferPayloadB64u: d(m),
      objectOekB64u: d(A),
      helperRootB64u: d(X),
      recipientPrivateKeyB64u: M.privateKeyB64u,
      recipientPublicKeyB64u: M.publicKeyB64u,
      inheritanceRecipientRootB64u: d(De),
      inheritanceRecipientPrivateKeyB64u: W.privateKeyB64u,
      inheritanceRecipientPublicKeyB64u: W.publicKeyB64u
    },
    contexts: Hr,
    opaque: {
      identifiers: yt(a),
      exportKeyDecodedBytes: 64,
      transportContainsExportKey: !1
    },
    passwordRoot: {
      credentialGeneration: 7,
      wrappingKeyB64u: d(
        await _(i, n.bytes(), We)
      ),
      envelope: l
    },
    objectKey: {
      objectId: I,
      wrappingKeyB64u: d(
        await _(t, j.bytes(), ze)
      ),
      envelope: J
    },
    recoveryKit: {
      kitEpoch: 3,
      phrase: R,
      wrappingKeyB64u: d(
        await _(V, O.bytes(), Qe)
      ),
      envelope: w
    },
    recoveryProof: { challenge: q, publicKeyB64u: f, proof: o },
    contactTransfer: { code: g.code, envelope: E },
    contactRecipientKey: {
      helperAccount: F,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      ownerId: e.ownerId,
      helperId: F.ownerId,
      helperKeyId: "523e4567-e89b-42d3-a456-426614174000",
      helperPublicKeyB64u: M.publicKeyB64u,
      relationshipEpoch: 2,
      wrappingKeyB64u: ke,
      envelope: Ie
    },
    inheritanceRecipientKey: {
      recipientAccount: Z,
      ownerId: e.ownerId,
      recipientId: Z.ownerId,
      relationshipId: "323e4567-e89b-42d3-a456-426614174000",
      recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
      recipientPublicKeyB64u: W.publicKeyB64u,
      relationshipEpoch: 3,
      purpose: "inheritance",
      envelope: Sr,
      grant: Ar
    },
    inheritanceManifestProof: {
      challenge: Te,
      publicKeyB64u: It.publicKeyB64u,
      proof: It.proof
    },
    migration: {
      catalogue: ce,
      binding: Ke,
      metadataLookupKeyEnvelope: Mr,
      sharingHierarchy: {
        publicKeyB64u: Ue.publicKeyB64u,
        privateKeyEnvelope: Cr
      },
      recipientGrant: {
        recipientId: Z.ownerId,
        recipientKeyId: "923e4567-e89b-42d3-a456-426614174000",
        recipientPublicKeyB64u: W.publicKeyB64u,
        objectId: I,
        objectVersion: 4,
        sealed: Dr
      }
    },
    inheritanceGrant: { context: v.kind, sealed: Or },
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
  Ce as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA,
  we as ACCOUNT_MIGRATION_CATALOGUE_SCHEMA_V2,
  et as ACCOUNT_MIGRATION_PURPOSE,
  fe as AccountRootHandle,
  _r as INHERITANCE_MANIFEST_PROOF_ALGORITHM,
  Xe as MAX_PROTOCOL_PLAINTEXT_BYTES,
  Se as OPAQUE_CANDIDATE_PROFILE,
  it as OPAQUE_CANDIDATE_PROFILE_ID,
  oi as OpaqueExportKeyHandle,
  pi as OpaqueLoginHandle,
  si as OpaqueRegistrationHandle,
  Wt as PROTOCOL_ENVELOPE_ALGORITHM,
  Wr as ProtocolContext,
  Kr as RECOVERY_PROOF_ALGORITHM,
  Ur as RECOVERY_PROTOCOL_VERSION,
  Ee as RecipientPrivateKeyHandle,
  Me as SEALED_GRANT_ALGORITHM,
  Nt as TransferSecretHandle,
  di as createAccountRoot,
  Kn as createContactPacket,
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
  pe as createMigrationSecretContext,
  ot as createObjectKeyContext,
  zr as createOpaqueCredentialContext,
  li as createPasswordEnvelope,
  Qr as createPasswordRootContext,
  hn as createRecoveryKit,
  Hi as createRecoveryProof,
  st as createRecoveryProofContext,
  Vt as createRecoveryProofKeyContext,
  mn as createTransferCode,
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
  _n as openContactPacket,
  yn as openContactRecipientPrivateKeyEnvelope,
  kn as openContactTransfer,
  ar as openContextBoundGrant,
  cn as openInheritanceGrant,
  fn as openInheritanceRecipientPrivateKeyEnvelope,
  nr as openMetadataLookupKey,
  Bi as openMigratedAccountRootEnvelope,
  Pi as openMigratedSharingPrivateKeyEnvelope,
  fi as openObjectKeyEnvelope,
  yi as openPasswordEnvelope,
  G as openProtocolEnvelope,
  gn as openRecoveryKit,
  En as parseTransferCode,
  pn as reconcileStagedAccountKeyHierarchy,
  rn as rewrapAccountRoot,
  dn as rotateAccountKeyHierarchy,
  ut as sealContextBoundGrant,
  $ as sealProtocolEnvelope,
  en as startOpaqueLogin,
  Zi as startOpaqueRegistration,
  bn as verifyInheritanceManifestProof,
  wn as verifyRecoveryProof,
  ln as wrapContactRecipientPrivateKey,
  un as wrapInheritanceRecipientPrivateKey,
  ui as wrapObjectKey
};
//# sourceMappingURL=index.js.map
