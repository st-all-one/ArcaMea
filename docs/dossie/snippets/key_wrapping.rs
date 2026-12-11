// ArcaMea — esqueleto de key wrapping múltiplo da VMK.
// Inspirado em:
//   _ref/age/internal/format/format.go:106-171 (BSD) — vários recipients para
//      a mesma chave de ficheiro, cada stanza autenticada no header;
//   _ref/cryptomator/src/main/java/org/cryptomator/common/recovery/MasterkeyService.java:37-43 (GPL-3) —
//      masterkey embrulhada por senha e recoverable por recovery key.
// Esqueleto original, adaptado ao modelo ArcaMea, não compilado aqui.

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const VMK_LEN: usize = 32;

/// WrappedKey = AEAD_XChaCha20Poly1305(key=KEK, nonce random, plaintext=VMK,
///               aad = "arcamea/wrap/v1" | label | device_pub | vault_id)
/// O AAD impede que um blob de um dispositivo seja colado noutro.
pub fn wrap_vmk(kek: &[u8; 32], vmk: &[u8; 32], label: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce = random_24_bytes(); // CSPRNG do Core, nunca do JS
    let mut out = Vec::with_capacity(24 + VMK_LEN + 16);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&aead_xchacha20poly1305_encrypt(kek, &nonce, vmk, aad));
    out
}

/// Cada dispositivo enrolado tem uma chave X25519 no keystore do SO.
/// O shared secret é derivado com a pública do cofre (`vault_pub`).
pub fn device_wrap(vmk: &[u8; 32], vault_sk: &StaticSecret, device_pub: &PublicKey) -> Vec<u8> {
    let shared = Zeroizing::new(vault_sk.diffie_hellman(device_pub).to_bytes());
    let kek = Zeroizing::new(hkdf_sha256(&shared, b"arcamea/device-wrap/v1", device_pub.as_bytes()));
    wrap_vmk(&kek, vmk, b"device", device_pub.as_bytes())
}

/// Rotação: trocar frase-mestre re-embrulha só `wrapped_vmk_password`.
/// Suspeita de compromisso exige NOVA VMK + novas RK_i + re-cifrar registos:
/// re-embrulhar a VMK antiga não remove o que um atacante já descriptografou.
pub fn rotate_password(old_kek: &[u8; 32], new_kek: &[u8; 32], old_wrap: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
    let vmk = Zeroizing::new(aead_xchacha20poly1305_decrypt(old_kek, old_wrap, aad)?);
    let arr: [u8; 32] = vmk.as_slice().try_into().ok()?;
    Some(wrap_vmk(new_kek, &arr, b"password", aad))
}

// Stubs deliberados — preencher com libsodium/RustCrypto no Core Rust:
fn random_24_bytes() -> [u8; 24] { unimplemented!() }
fn aead_xchacha20poly1305_encrypt(_k: &[u8; 32], _n: &[u8; 24], _p: &[u8], _aad: &[u8]) -> Vec<u8> { unimplemented!() }
fn aead_xchacha20poly1305_decrypt(_k: &[u8; 32], _c: &[u8], _aad: &[u8]) -> Option<Vec<u8>> { unimplemented!() }
fn hkdf_sha256(_ikm: &[u8], _label: &[u8], _info: &[u8]) -> [u8; 32] { unimplemented!() }
