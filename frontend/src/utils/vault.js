// frontend/src/utils/vault.js
export async function encryptAndStoreKey(privateKeyBase64, passphrase) {
  // 🛠️ FIX: Enforce high entropy passphrase instead of 6-digit PIN
  if (!passphrase || passphrase.length < 12) {
      throw new Error("Security Policy Violation: Passphrase must be at least 12 characters to prevent offline dictionary attacks.");
  }

  const enc = new TextEncoder();
  
  const keyMaterial = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveBits", "deriveKey"]
  );

  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  
  const key = await window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 250000, // 🛠️ FIX: Bumped PBKDF2 iterations to current OWASP standards
      hash: "SHA-256"
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  
  const encryptedContent = await window.crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: iv
    },
    key,
    enc.encode(privateKeyBase64)
  );

  const encryptedObj = {
    salt: btoa(String.fromCharCode(...salt)),
    iv: btoa(String.fromCharCode(...iv)),
    data: btoa(String.fromCharCode(...new Uint8Array(encryptedContent)))
  };

  localStorage.setItem('sc_vault', JSON.stringify(encryptedObj));
  return true;
}

export async function decryptKey(passphrase) {
  const vaultString = localStorage.getItem('sc_vault');
  if (!vaultString) throw new Error("Local Vault not found. Device revoked.");

  const vault = JSON.parse(vaultString);
  const salt = Uint8Array.from(atob(vault.salt), c => c.charCodeAt(0));
  const iv = Uint8Array.from(atob(vault.iv), c => c.charCodeAt(0));
  const encryptedData = Uint8Array.from(atob(vault.data), c => c.charCodeAt(0));

  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveBits", "deriveKey"]
  );

  const key = await window.crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 250000, 
      hash: "SHA-256"
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  try {
    const decryptedContent = await window.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv
      },
      key,
      encryptedData
    );

    const dec = new TextDecoder();
    return dec.decode(decryptedContent);
  } catch (err) {
    throw new Error("Cryptographic Vault Decryption Failed. Invalid Passphrase.");
  }
}