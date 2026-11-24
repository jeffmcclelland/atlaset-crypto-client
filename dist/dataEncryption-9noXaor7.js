import i from "libsodium-wrappers-sumo";
const s = "xsalsa20-poly1305";
function a(r, t) {
  if (r.length !== t)
    throw new Error(`OEK must be ${t} bytes`);
}
function p(r) {
  const t = r;
  if (!t || typeof t != "object")
    throw new Error("Encrypted envelope must be an object");
  if (t.algorithm !== s)
    throw new Error("Unsupported encrypted envelope algorithm");
  if (typeof t.ciphertext != "string" || typeof t.nonce != "string")
    throw new Error("Encrypted envelope is missing ciphertext or nonce");
}
async function E(r, t) {
  await i.ready;
  const e = i;
  a(t, e.crypto_secretbox_KEYBYTES);
  const n = e.from_string(JSON.stringify(r)), o = e.randombytes_buf(e.crypto_secretbox_NONCEBYTES), c = e.crypto_secretbox_easy(n, o, t);
  return {
    ciphertext: e.to_base64(c),
    nonce: e.to_base64(o),
    algorithm: s
  };
}
async function d(r, t) {
  await i.ready;
  const e = i;
  p(r), a(t, e.crypto_secretbox_KEYBYTES);
  let n, o;
  try {
    n = e.from_base64(r.ciphertext), o = e.from_base64(r.nonce);
  } catch {
    throw new Error("Encrypted envelope contains invalid base64");
  }
  if (o.length !== e.crypto_secretbox_NONCEBYTES)
    throw new Error("Encrypted envelope nonce has invalid length");
  const c = e.crypto_secretbox_open_easy(n, o, t);
  if (!c)
    throw new Error("Decryption failed: invalid ciphertext or key");
  return JSON.parse(e.to_string(c));
}
export {
  d,
  E as e
};
//# sourceMappingURL=dataEncryption-9noXaor7.js.map
