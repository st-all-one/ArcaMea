// ArcaMea — esqueleto de parâmetros Argon2id e calibração.
// Inspirado em:
//   _ref/keepassxc/src/crypto/kdf/Argon2Kdf.cpp:96-162 (GPL-2/3) —
//      parâmetros versionados gravados/ lidos do cabeçalho;
//   _ref/keepassxc/src/crypto/kdf/Argon2Kdf.cpp:193-205 — benchmark que
//      escala iterações para um alvo temporal.
// Esqueleto original, não copiado, não compilado aqui.

use argon2::{password_hash::SaltString, Algorithm, Argon2, Params, Version};

#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    pub suite: u32,        // 1 = Argon2id v1.3
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// Limites mínimos: rejeitar parâmetros fracos vindos de um cofre
    /// modificado por um servidor/hostil. Nunca aceitar suite desconhecida.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.suite != 1 { return Err("suite KDF desconhecida"); }
        if !(64 * 1024..=1024 * 1024).contains(&self.memory_kib) { return Err("memória fora do intervalo"); }
        if !(2..=10).contains(&self.iterations) { return Err("iterações fora do intervalo"); }
        if !(1..=8).contains(&self.parallelism) { return Err("paralelismo fora do intervalo"); }
        Ok(())
    }

    /// Argon2id(pwd, salt) devolve 32 bytes; HKDF-SHA256 com `label` cria
    /// domain separation entre senha, backup e autenticação OPAQUE.
    pub fn derive_kek(&self, password: &[u8], salt: &[u8], label: &str) -> Result<[u8; 32], &'static str> {
        self.validate()?;
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, Some(32))
            .map_err(|_| "parâmetros inválidos")?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut raw = [0u8; 32];
        argon2.hash_password_into(password, salt, &mut raw).map_err(|_| "Argon2 falhou")?;
        // Aqui: hkdf_sha256(&raw, label.as_bytes(), salt) -> [u8; 32]
        Ok(raw) // substituir pelo resultado HKDF antes de usar como KEK
    }

    /// Calibração no enrollment: medir uma derivação real e escalar iterações.
    /// A memória é fixada pela classe do dispositivo; só `t` é ajustado.
    pub fn calibrate(mut self, target_ms: u128, measured_ms: u128) -> Self {
        if measured_ms > 0 {
            let scaled = self.iterations as u128 * target_ms / measured_ms;
            self.iterations = scaled.clamp(2, 10) as u32;
        }
        self
    }
}

// Notas:
// - Guardar os parâmetros no VaultHeader (vault.proto) e migrar no unlock.
// - `SaltString` serve apenas para trails de teste; o salt real vem do cofre.
// - Backups exigem parâmetros mais caros: a senha de backup é offline-atacável.
