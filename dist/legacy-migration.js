import i from "libsodium-wrappers-sumo";
import { d as J, e as X } from "./dataEncryption-9noXaor7.js";
import { split as A, combine as C } from "shamir-secret-sharing";
async function H(r, e) {
  await i.ready;
  const t = i;
  return t.crypto_pwhash(
    32,
    // 256 bits
    t.from_string(r),
    e,
    t.crypto_pwhash_OPSLIMIT_INTERACTIVE,
    t.crypto_pwhash_MEMLIMIT_INTERACTIVE,
    t.crypto_pwhash_ALG_DEFAULT
  );
}
function f(r) {
  return new Uint8Array(r);
}
function h(r) {
  r?.fill(0);
}
class R {
  mek = null;
  oekCache = /* @__PURE__ */ new Map();
  setMEK(e) {
    h(this.mek), this.mek = f(e);
  }
  getMEK() {
    return this.mek ? f(this.mek) : null;
  }
  async generateOEK() {
    return await i.ready, i.crypto_secretbox_keygen();
  }
  async encryptBytesWithMEK(e) {
    if (!this.mek) throw new Error("MEK not set");
    await i.ready;
    const t = i, o = t.randombytes_buf(t.crypto_secretbox_NONCEBYTES), n = t.crypto_secretbox_easy(e, o, this.mek), a = new Uint8Array([...o, ...n]);
    return t.to_base64(a);
  }
  async decryptBytesWithMEK(e) {
    if (!this.mek) throw new Error("MEK not set");
    await i.ready;
    const t = i, o = t.from_base64(e), n = o.slice(0, t.crypto_secretbox_NONCEBYTES), a = o.slice(t.crypto_secretbox_NONCEBYTES), s = t.crypto_secretbox_open_easy(a, n, this.mek);
    if (!s) throw new Error("MEK decryption failed");
    return s;
  }
  async encryptOEKWithMEK(e) {
    return this.encryptBytesWithMEK(e);
  }
  async decryptOEKWithMEK(e) {
    return this.decryptBytesWithMEK(e);
  }
  cacheOEK(e, t) {
    h(this.oekCache.get(e)), this.oekCache.set(e, f(t));
  }
  getCachedOEK(e) {
    const t = this.oekCache.get(e);
    return t ? f(t) : null;
  }
  clearAll() {
    h(this.mek);
    for (const e of this.oekCache.values())
      h(e);
    this.mek = null, this.oekCache.clear();
  }
  clearOEK(e) {
    h(this.oekCache.get(e)), this.oekCache.delete(e);
  }
}
const $ = new R(), d = "atlaset-sss-v1:", w = "atlaset-sss-v1", E = "hmac-sha256", k = "atlaset-crypto-client:mek-recovery:v1", g = 32, m = 2, _ = 255;
function p(r) {
  return Array.from(r).map((e) => e.toString(16).padStart(2, "0")).join("");
}
function b(r) {
  if (r.length % 2 !== 0)
    throw new Error("Invalid hex string length");
  if (!/^[0-9a-fA-F]*$/.test(r))
    throw new Error("Invalid hex string");
  const e = new Uint8Array(r.length / 2);
  for (let t = 0; t < r.length; t += 2)
    e[t / 2] = parseInt(r.slice(t, t + 2), 16);
  return e;
}
function O(r) {
  const e = new TextEncoder().encode(r);
  let t = "";
  for (const o of e)
    t += String.fromCharCode(o);
  return btoa(t).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function x(r) {
  const e = r.replace(/-/g, "+").replace(/_/g, "/"), t = e + "=".repeat((4 - e.length % 4) % 4), o = atob(t), n = new Uint8Array(o.length);
  for (let a = 0; a < o.length; a += 1)
    n[a] = o.charCodeAt(a);
  return new TextDecoder().decode(n);
}
function l(r, e) {
  if (!Number.isInteger(r) || r < m || r > _)
    throw new Error(`${e} must be an integer between ${m} and ${_}`);
}
function v(r) {
  if (r.length !== g)
    throw new Error(`MEK must be ${g} bytes`);
}
function S(r) {
  if (!/^[0-9a-fA-F]{64}$/.test(r))
    throw new Error("Invalid MEK verification tag");
  return r.toLowerCase();
}
function I(r, e) {
  const t = r.toLowerCase(), o = e.toLowerCase();
  let n = t.length ^ o.length;
  const a = Math.max(t.length, o.length);
  for (let s = 0; s < a; s += 1)
    n |= (t.charCodeAt(s) || 0) ^ (o.charCodeAt(s) || 0);
  return n === 0;
}
async function K(r) {
  const e = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(r),
    { name: "HMAC", hash: "SHA-256" },
    !1,
    ["sign"]
  ), t = await crypto.subtle.sign(
    "HMAC",
    e,
    new TextEncoder().encode(k)
  );
  return p(new Uint8Array(t));
}
function N(r) {
  return `${d}${O(JSON.stringify(r))}`;
}
function B(r) {
  if (!r.startsWith(d))
    throw new Error("Unsupported recovery share format");
  const e = JSON.parse(x(r.slice(d.length)));
  if (e.format !== w)
    throw new Error("Unsupported recovery share format");
  if (typeof e.share != "string")
    throw new Error("Recovery share payload is missing share data");
  if (typeof e.threshold != "number")
    throw new Error("Recovery share payload is missing threshold");
  if (typeof e.totalShares != "number")
    throw new Error("Recovery share payload is missing totalShares");
  if (!e.verification || e.verification.algorithm !== E || typeof e.verification.tag != "string")
    throw new Error("Recovery share payload is missing MEK verification metadata");
  if (l(e.threshold, "threshold"), l(e.totalShares, "totalShares"), e.threshold > e.totalShares)
    throw new Error("threshold must be between 2 and totalShares");
  return {
    format: w,
    share: e.share,
    threshold: e.threshold,
    totalShares: e.totalShares,
    verification: {
      algorithm: E,
      tag: S(e.verification.tag)
    }
  };
}
function U(r) {
  if (r.share.startsWith(d)) {
    const e = B(r.share), t = b(e.share);
    if (t.length <= 1)
      throw new Error("Recovery share payload is malformed");
    return {
      shareBytes: t,
      threshold: e.threshold,
      totalShares: e.totalShares,
      verificationTag: e.verification.tag,
      legacy: !1
    };
  }
  return {
    shareBytes: b(r.share),
    threshold: null,
    totalShares: null,
    verificationTag: null,
    legacy: !0
  };
}
async function W(r, e, t) {
  if (v(r), l(e, "totalShares"), l(t, "threshold"), t > e)
    throw new Error("threshold must be between 2 and totalShares");
  const o = await A(r, e, t), n = await K(r);
  return o.map((a) => ({
    id: crypto.randomUUID(),
    share: N({
      format: w,
      share: p(a),
      threshold: t,
      totalShares: e,
      verification: {
        algorithm: E,
        tag: n
      }
    })
  }));
}
async function Y(r, e = {}) {
  if (r.length === 0)
    throw new Error("At least one share is required to reconstruct MEK");
  const t = r.map(U), o = t.some((c) => c.legacy), n = t.some((c) => !c.legacy);
  if (o && n)
    throw new Error("Cannot mix legacy and versioned recovery shares");
  let a = e.threshold ?? null, s = e.verificationTag ? S(e.verificationTag) : null;
  if (n) {
    const c = t[0];
    a = c.threshold, s = c.verificationTag;
    for (const u of t)
      if (u.threshold !== a || u.totalShares !== c.totalShares || u.verificationTag !== s)
        throw new Error("Recovery shares do not belong to the same recovery set");
  } else if (!e.allowUnverifiedLegacyShares && !s)
    throw new Error("Legacy recovery shares require verification metadata");
  if (a !== null && (l(a, "threshold"), r.length < a))
    throw new Error("Not enough recovery shares to reconstruct MEK");
  if (new Set(t.map((c) => p(c.shareBytes))).size !== t.length)
    throw new Error("Duplicate recovery shares are not allowed");
  const M = t.map((c) => c.shareBytes), T = await C(M), y = new Uint8Array(T);
  if (v(y), s) {
    const c = await K(y);
    if (!I(c, s))
      throw y.fill(0), new Error("MEK reconstruction failed verification");
  }
  return y;
}
async function D() {
  await i.ready;
  const r = i, { publicKey: e, privateKey: t } = r.crypto_box_keypair();
  return {
    publicKey: e,
    privateKey: t,
    publicKeyBase64: r.to_base64(e)
  };
}
async function q(r, e) {
  await i.ready;
  const t = i, o = t.from_base64(e), n = t.crypto_box_seal(r, o);
  return t.to_base64(n);
}
async function z(r, e, t) {
  await i.ready;
  const o = i, n = o.from_base64(r), a = o.from_base64(e), s = o.crypto_box_seal_open(n, a, t);
  if (!s) throw new Error("Failed to unwrap OEK for recipient");
  return s;
}
export {
  R as OEKManager,
  W as createRecoveryShares,
  J as decryptData,
  H as deriveMEKFromPassword,
  X as encryptData,
  D as generateSharingKeypair,
  $ as oekManager,
  Y as reconstructMEK,
  z as unwrapOEKForRecipient,
  q as wrapOEKForRecipient
};
//# sourceMappingURL=legacy-migration.js.map
