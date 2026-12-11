// ArcaMea — esqueleto original de HOTP/TOTP para inspiração.
// Fundamentado em: RFC 4226 §5.4, RFC 6238, e em:
//   _ref/pquerna-otp/hotp/hotp.go:76-145 (Apache-2.0) — truncamento dinâmico
//   _ref/pquerna-otp/totp/totp.go:83-131 (Apache-2.0) — janela de skew
// Não é código copiado. Não compilado nem testado neste dossiê.
//
// Dependências: hmac, sha2, subtle, data_encoding (Base32 rigoroso).

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Copy)]
pub struct OtpParams {
    pub digits: u8,   // 6 ou 8
    pub period: u64,  // 30 s
    pub skew: u8,     // janelas passadas/futuras aceites (ex.: 1)
}

pub fn hotp(secret: &[u8], counter: u64, digits: u8) -> u32 {
    debug_assert!((1..=9).contains(&digits));
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC aceita qualquer chave");
    mac.update(&counter.to_be_bytes());
    let sum = mac.finalize().into_bytes();

    // RFC 4226: offset = último nibble; extrair 31 bits big-endian.
    let off = (sum[sum.len() - 1] & 0x0f) as usize;
    let value = u32::from_be_bytes([sum[off] & 0x7f, sum[off + 1], sum[off + 2], sum[off + 3]]);
    value % 10u32.pow(digits as u32)
}

pub fn totp(secret: &[u8], unix_secs: u64, p: OtpParams) -> u32 {
    hotp(secret, unix_secs / p.period, p.digits)
}

/// Valida sem sair cedo: acumula XOR de todos os códigos da janela e compara
/// em tempo constante. `unix_secs` vem do relógio local; o servidor é hostil.
pub fn verify_totp(code: u32, secret: &[u8], unix_secs: u64, p: OtpParams) -> bool {
    let counter = unix_secs / p.period;
    let mut diff = u32::MAX;
    for delta in 0..=p.skew {
        let future = counter.saturating_add(delta as u64);
        let past = counter.saturating_sub(delta as u64);
        diff &= hotp(secret, future, p.digits) ^ code;
        diff &= hotp(secret, past, p.digits) ^ code;
    }
    diff.ct_eq(&0u32).into()
}

pub fn format_code(code: u32, digits: u8) -> String {
    format!("{:0width$}", code, width = digits as usize)
}

// Notas de implementação:
// - Base32: usar RFC 4648 estrito; pquerna normaliza minúsculas e reinserta
//   padding (hotp.go:83-95). No ArcaMea guardamos o segredo como bytes no
//   cofre cifrado: Base32 só na importação/exportação legível.
// - HOTP exige persistência atómica do contador; ver dossiê 03-2fa.md.
// - Nunca usar o tempo do servidor como âncora; guardar desvio local.
