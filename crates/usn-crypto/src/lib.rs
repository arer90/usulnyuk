//! Adaptive Cryptography Suite for Usulnyuk (`usn-crypto`)
//!
//! Covers the full security-vs-overhead spectrum:
//! - **Tier 1 (Ultra-Light)**: `ASCON-128a` (NIST Lightweight Standard), `XChaCha20-Poly1305`, `BLAKE3`
//! - **Tier 2 (Balanced Server)**: `AES-256-GCM` (AES-NI / ARMv8 Crypto) + `Argon2id`
//! - **Tier 3 (Post-Quantum Hybrid, NIST FIPS 203/204/205)**:
//!   - Key Encapsulation: Hybrid `X25519 + ML-KEM-768` (FIPS 203)
//!   - Digital Signature: Hybrid `Ed25519 + ML-DSA-65` (FIPS 204)
//!   - Long-Term Archival Signature: `SLH-DSA-SHAKE-128f` (FIPS 205)
//! - **Hardware Quantum Extensibility**: `EntropyProvider` trait for plugging external QRNG / QKD devices.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesNonce,
};
use argon2::Argon2;
// ascon-aead is held at 0.4: 0.5+ removed `Ascon128a` (replaced by the NIST SP 800-232
// `AsconAead128`, a different cipher), which would break existing Tier-1 ciphertexts.
use ascon_aead::aead::{Aead as AsconAead, KeyInit as AsconKeyInit, Payload as AsconPayload};
use ascon_aead::{Ascon128a, Key as AsconKey, Nonce as AsconNonce};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, Verifier, VerifyingKey};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as DsaSerDes, Signer as PqSigner, Verifier as PqVerifier};
use fips205::slh_dsa_shake_128f;
use fips205::traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("AEAD encryption failed")]
    EncryptFailed,
    #[error("AEAD decryption or authentication tag verification failed")]
    DecryptFailed,
    #[error("Invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("Invalid ciphertext or envelope format: {0}")]
    InvalidFormat(String),
    #[error("Post-quantum operation failed: {0}")]
    PostQuantumError(String),
    #[error("Key derivation failed: {0}")]
    KdfError(String),
    #[error("Signature verification failed")]
    SignatureInvalid,
}

/// Pluggable entropy source — default uses OS CSPRNG, extensible for hardware QRNG / QKD modules.
pub trait EntropyProvider: Send + Sync {
    fn fill_bytes(&self, dest: &mut [u8]);
    fn provider_name(&self) -> &'static str;
}

/// Default OS-backed cryptographic RNG.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsEntropyProvider;

impl EntropyProvider for OsEntropyProvider {
    fn fill_bytes(&self, dest: &mut [u8]) {
        UnwrapErr(SysRng).fill_bytes(dest);
    }

    fn provider_name(&self) -> &'static str {
        "os-csprng"
    }
}

/// Adaptive cryptographic tier chosen based on workload (Game/ML vs Server vs PQC Vault).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CryptoTier {
    /// Tier 1A: NIST Lightweight Cryptography Standard (ASCON-128a) — minimal footprint for mobile/IoT/idle-safe ops.
    LightAscon,
    /// Tier 1B: Ultra-fast software AEAD (XChaCha20-Poly1305) — zero hardware-accel dependency, safe 192-bit nonce.
    LightChaCha,
    /// Tier 2: Balanced server standard (AES-256-GCM with AES-NI / ARMv8 hardware acceleration).
    StandardAes,
    /// Tier 3: Post-Quantum Hybrid envelope (X25519 + ML-KEM-768 + AES-256-GCM / BLAKE3).
    PostQuantumHybrid,
}

impl CryptoTier {
    pub fn label(&self) -> &'static str {
        match self {
            CryptoTier::LightAscon => "Tier-1 Light (ASCON-128a + BLAKE3)",
            CryptoTier::LightChaCha => "Tier-1 Light (XChaCha20-Poly1305 + BLAKE3)",
            CryptoTier::StandardAes => "Tier-2 Standard (AES-256-GCM + BLAKE3)",
            CryptoTier::PostQuantumHybrid => {
                "Tier-3 Post-Quantum Hybrid (X25519+ML-KEM-768 + AES-256-GCM)"
            }
        }
    }
}

/// Serialized symmetric sealed payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedBox {
    pub tier: CryptoTier,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub blake3_mac: [u8; 32],
}

/// Fast SIMD-accelerated BLAKE3 hash (256-bit, 128-bit quantum security against Grover).
pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

pub fn blake3_hex(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Derive a 32-byte key from a passphrase + salt using Argon2id.
pub fn derive_key_argon2id(password: &[u8], salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if salt.len() < 8 {
        return Err(CryptoError::KdfError("salt must be at least 8 bytes".into()));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|e| CryptoError::KdfError(e.to_string()))?;
    Ok(out)
}

/// Seal plaintext using the requested symmetric tier with Associated Data (AAD).
pub fn seal_symmetric(
    tier: CryptoTier,
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedBox, CryptoError> {
    let entropy = OsEntropyProvider;
    seal_symmetric_with_entropy(tier, key, plaintext, aad, &entropy)
}

pub fn seal_symmetric_with_entropy(
    tier: CryptoTier,
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    entropy: &dyn EntropyProvider,
) -> Result<SealedBox, CryptoError> {
    let (nonce, ciphertext) = match tier {
        CryptoTier::LightAscon => {
            // ASCON-128a uses a 128-bit key derived cleanly via BLAKE3 keyed KDF + 128-bit nonce
            let subkey = blake3::derive_key("usulnyuk-ascon128a-subkey-v1", key);
            let mut n = [0u8; 16];
            entropy.fill_bytes(&mut n);
            let cipher = Ascon128a::new(AsconKey::<Ascon128a>::from_slice(&subkey[..16]));
            let ct = cipher
                .encrypt(AsconNonce::<Ascon128a>::from_slice(&n), AsconPayload { msg: plaintext, aad })
                .map_err(|_| CryptoError::EncryptFailed)?;
            (n.to_vec(), ct)
        }
        CryptoTier::LightChaCha => {
            let mut n = [0u8; 24];
            entropy.fill_bytes(&mut n);
            let cipher = XChaCha20Poly1305::new(key.into());
            let ct = cipher
                .encrypt(&XNonce::from(n), Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::EncryptFailed)?;
            (n.to_vec(), ct)
        }
        CryptoTier::StandardAes | CryptoTier::PostQuantumHybrid => {
            let mut n = [0u8; 12];
            entropy.fill_bytes(&mut n);
            let cipher = Aes256Gcm::new(key.into());
            let ct = cipher
                .encrypt(&AesNonce::from(n), Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::EncryptFailed)?;
            (n.to_vec(), ct)
        }
    };

    let mut mac_hasher = blake3::Hasher::new_keyed(key);
    mac_hasher.update(&nonce);
    mac_hasher.update(aad);
    mac_hasher.update(&ciphertext);
    let blake3_mac = *mac_hasher.finalize().as_bytes();

    Ok(SealedBox {
        tier,
        nonce,
        ciphertext,
        blake3_mac,
    })
}

/// Open and authenticate a `SealedBox`.
pub fn open_symmetric(
    sealed: &SealedBox,
    key: &[u8; 32],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let mut mac_hasher = blake3::Hasher::new_keyed(key);
    mac_hasher.update(&sealed.nonce);
    mac_hasher.update(aad);
    mac_hasher.update(&sealed.ciphertext);
    let expected_mac = mac_hasher.finalize();
    // blake3::Hash compares in constant time; comparing the byte arrays would not.
    if expected_mac != blake3::Hash::from(sealed.blake3_mac) {
        return Err(CryptoError::DecryptFailed);
    }

    let pt = match sealed.tier {
        CryptoTier::LightAscon => {
            if sealed.nonce.len() != 16 {
                return Err(CryptoError::InvalidFormat("ASCON nonce must be 16 bytes".into()));
            }
            let subkey = blake3::derive_key("usulnyuk-ascon128a-subkey-v1", key);
            let cipher = Ascon128a::new(AsconKey::<Ascon128a>::from_slice(&subkey[..16]));
            cipher
                .decrypt(
                    AsconNonce::<Ascon128a>::from_slice(&sealed.nonce),
                    AsconPayload {
                        msg: &sealed.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptFailed)?
        }
        CryptoTier::LightChaCha => {
            if sealed.nonce.len() != 24 {
                return Err(CryptoError::InvalidFormat("XChaCha20 nonce must be 24 bytes".into()));
            }
            let cipher = XChaCha20Poly1305::new(key.into());
            cipher
                .decrypt(
                    &XNonce::try_from(sealed.nonce.as_slice())
                        .map_err(|_| CryptoError::InvalidFormat("XChaCha20 nonce".into()))?,
                    Payload {
                        msg: &sealed.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptFailed)?
        }
        CryptoTier::StandardAes | CryptoTier::PostQuantumHybrid => {
            if sealed.nonce.len() != 12 {
                return Err(CryptoError::InvalidFormat("AES-GCM nonce must be 12 bytes".into()));
            }
            let cipher = Aes256Gcm::new(key.into());
            cipher
                .decrypt(
                    &AesNonce::try_from(sealed.nonce.as_slice())
                        .map_err(|_| CryptoError::InvalidFormat("AES-GCM nonce".into()))?,
                    Payload {
                        msg: &sealed.ciphertext,
                        aad,
                    },
                )
                .map_err(|_| CryptoError::DecryptFailed)?
        }
    };

    Ok(Zeroizing::new(pt))
}

// ============================================================================
// Tier 3A: Post-Quantum Hybrid Key Encapsulation (X25519 + ML-KEM-768 / FIPS 203)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub x25519_pk: [u8; 32],
    pub ml_kem_768_ek: Vec<u8>,
}

pub struct HybridKemKeypair {
    pub public: HybridKemPublicKey,
    x25519_sk: X25519Secret,
    ml_kem_768_dk: ml_kem_768::DecapsKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    pub ephemeral_x25519_pk: [u8; 32],
    pub ml_kem_768_ct: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqHybridEnvelope {
    pub kem_ct: HybridKemCiphertext,
    pub sealed: SealedBox,
}

impl HybridKemKeypair {
    /// Generate a fresh Hybrid Classical (X25519) + Post-Quantum (ML-KEM-768, FIPS 203) keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let x25519_sk = X25519Secret::random_from_rng(&mut UnwrapErr(SysRng));
        let x25519_pk = X25519Public::from(&x25519_sk).to_bytes();

        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-KEM-768 keygen: {e}")))?;

        Ok(Self {
            public: HybridKemPublicKey {
                x25519_pk,
                ml_kem_768_ek: ek.into_bytes().to_vec(),
            },
            x25519_sk,
            ml_kem_768_dk: dk,
        })
    }

    /// Decapsulate hybrid shared secret (survives if EITHER X25519 or ML-KEM-768 remains secure).
    pub fn decapsulate(
        &self,
        ct: &HybridKemCiphertext,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let eph_pk = X25519Public::from(ct.ephemeral_x25519_pk);
        let mut x25519_ss = self.x25519_sk.diffie_hellman(&eph_pk).to_bytes();

        let ct_arr: [u8; ml_kem_768::CT_LEN] = ct
            .ml_kem_768_ct
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("invalid ML-KEM-768 ciphertext length".into()))?;
        let pq_ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-KEM-768 ct decode: {e}")))?;
        let mut pq_ss = self
            .ml_kem_768_dk
            .try_decaps(&pq_ct)
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-KEM-768 decaps: {e}")))?
            .into_bytes();

        let combined = combine_hybrid_secrets(&x25519_ss, &pq_ss, &ct.ephemeral_x25519_pk, &self.public.x25519_pk);
        x25519_ss.zeroize();
        pq_ss.zeroize();
        Ok(combined)
    }

    /// Open a full Post-Quantum Hybrid envelope.
    pub fn open_envelope(
        &self,
        envelope: &PqHybridEnvelope,
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let shared_key = self.decapsulate(&envelope.kem_ct)?;
        open_symmetric(&envelope.sealed, &shared_key, aad)
    }
}

impl HybridKemPublicKey {
    /// Encapsulate a fresh shared secret to this hybrid public key.
    pub fn encapsulate(&self) -> Result<(HybridKemCiphertext, Zeroizing<[u8; 32]>), CryptoError> {
        let eph_sk = X25519Secret::random_from_rng(&mut UnwrapErr(SysRng));
        let eph_pk = X25519Public::from(&eph_sk).to_bytes();
        let peer_pk = X25519Public::from(self.x25519_pk);
        let mut x25519_ss = eph_sk.diffie_hellman(&peer_pk).to_bytes();

        let ek_arr: [u8; ml_kem_768::EK_LEN] = self
            .ml_kem_768_ek
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("invalid ML-KEM-768 public key length".into()))?;
        let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-KEM-768 ek decode: {e}")))?;
        let (pq_ss_obj, pq_ct) = ek
            .try_encaps()
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-KEM-768 encaps: {e}")))?;
        let mut pq_ss = pq_ss_obj.into_bytes();

        let combined = combine_hybrid_secrets(&x25519_ss, &pq_ss, &eph_pk, &self.x25519_pk);
        x25519_ss.zeroize();
        pq_ss.zeroize();

        Ok((
            HybridKemCiphertext {
                ephemeral_x25519_pk: eph_pk,
                ml_kem_768_ct: pq_ct.into_bytes().to_vec(),
            },
            combined,
        ))
    }

    /// Encrypt arbitrary plaintext into a Post-Quantum Hybrid envelope (resistant to Harvest-Now-Decrypt-Later).
    pub fn seal_envelope(&self, plaintext: &[u8], aad: &[u8]) -> Result<PqHybridEnvelope, CryptoError> {
        let (kem_ct, shared_key) = self.encapsulate()?;
        let sealed = seal_symmetric(CryptoTier::PostQuantumHybrid, &shared_key, plaintext, aad)?;
        Ok(PqHybridEnvelope { kem_ct, sealed })
    }
}

fn combine_hybrid_secrets(
    x25519_ss: &[u8; 32],
    ml_kem_ss: &[u8; 32],
    eph_pk: &[u8; 32],
    recipient_pk: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("usulnyuk-hybrid-kem-x25519-mlkem768-v1");
    h.update(x25519_ss);
    h.update(ml_kem_ss);
    h.update(eph_pk);
    h.update(recipient_pk);
    Zeroizing::new(*h.finalize().as_bytes())
}

// ============================================================================
// Tier 3B: Post-Quantum Hybrid Signatures (Ed25519 + ML-DSA-65 / FIPS 204)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridVerifyKey {
    pub ed25519_vk: [u8; 32],
    pub ml_dsa_65_pk: Vec<u8>,
}

pub struct HybridSigningKeypair {
    pub public: HybridVerifyKey,
    ed_sk: SigningKey,
    pq_sk: ml_dsa_65::PrivateKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519_sig: Vec<u8>,
    pub ml_dsa_65_sig: Vec<u8>,
}

/// Hardware-extensible Root-of-Trust signing interface.
/// Implemented by software `HybridSigningKeypair` (`Ed25519 + ML-DSA-65`) and directly extensible
/// to hardware TPM 2.0 / PKCS#11 HSM slots where private keys never leave silicon.
pub trait RootKeyProvider: Send + Sync {
    fn verify_key(&self) -> HybridVerifyKey;
    fn sign_bytes(&self, message: &[u8]) -> Result<HybridSignature, CryptoError>;
    fn backend_name(&self) -> &'static str;
}

impl RootKeyProvider for HybridSigningKeypair {
    fn verify_key(&self) -> HybridVerifyKey {
        self.public.clone()
    }

    fn sign_bytes(&self, message: &[u8]) -> Result<HybridSignature, CryptoError> {
        self.sign(message)
    }

    fn backend_name(&self) -> &'static str {
        "software-pqc-ed25519-mldsa65"
    }
}

/// Encrypted on-disk container for a persistent Post-Quantum Hybrid (`Ed25519 + ML-DSA-65`) root signing key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedSigningKeyFile {
    pub version: u32,
    pub algorithm: String,
    pub salt: [u8; 32],
    pub public: HybridVerifyKey,
    pub sealed_secrets: SealedBox,
}

impl HybridSigningKeypair {
    /// Generate a Hybrid Classical (Ed25519) + Post-Quantum (ML-DSA-65, FIPS 204) signing keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let ed_sk = SigningKey::generate(&mut UnwrapErr(SysRng));
        let ed_vk = ed_sk.verifying_key().to_bytes();
        let (pq_pk, pq_sk) = ml_dsa_65::try_keygen()
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-DSA-65 keygen: {e}")))?;

        Ok(Self {
            public: HybridVerifyKey {
                ed25519_vk: ed_vk,
                ml_dsa_65_pk: pq_pk.into_bytes().to_vec(),
            },
            ed_sk,
            pq_sk,
        })
    }

    /// Persist this PQC hybrid signing keypair encrypted with Argon2id + AES-256-GCM (`0600` perms on Unix),
    /// and write its standalone pinned public key to `pub_path`.
    pub fn save_encrypted(
        &self,
        key_path: &std::path::Path,
        pub_path: &std::path::Path,
        passphrase: &[u8],
    ) -> Result<(), CryptoError> {
        let mut salt = [0u8; 32];
        UnwrapErr(SysRng).fill_bytes(&mut salt);
        let kek = derive_key_argon2id(passphrase, &salt)?;

        let ed_bytes = self.ed_sk.to_bytes();
        let pq_bytes = self.pq_sk.clone().into_bytes();
        let mut raw_secrets = Zeroizing::new(Vec::with_capacity(32 + pq_bytes.len()));
        raw_secrets.extend_from_slice(&ed_bytes);
        raw_secrets.extend_from_slice(&pq_bytes);

        let sealed_secrets = seal_symmetric(
            CryptoTier::StandardAes,
            &kek,
            &raw_secrets,
            b"usulnyuk-pqc-root-key-v1",
        )?;

        let file_obj = EncryptedSigningKeyFile {
            version: 1,
            algorithm: "Ed25519+ML-DSA-65".into(),
            salt,
            public: self.public.clone(),
            sealed_secrets,
        };

        if let Some(p) = key_path.parent() {
            if !p.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(p);
            }
        }
        let encoded = serde_json::to_vec_pretty(&file_obj)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
        std::fs::write(key_path, encoded)
            .map_err(|e| CryptoError::InvalidFormat(format!("write key failed: {e}")))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600));
        }

        self.public.save_to_file(pub_path)?;
        Ok(())
    }

    /// Decrypt and load a persistent PQC hybrid signing keypair from disk.
    pub fn load_encrypted(
        key_path: &std::path::Path,
        passphrase: &[u8],
    ) -> Result<Self, CryptoError> {
        let raw = std::fs::read(key_path)
            .map_err(|e| CryptoError::InvalidFormat(format!("read key failed: {e}")))?;
        let file_obj: EncryptedSigningKeyFile = serde_json::from_slice(&raw)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;

        let kek = derive_key_argon2id(passphrase, &file_obj.salt)?;
        let pt = open_symmetric(&file_obj.sealed_secrets, &kek, b"usulnyuk-pqc-root-key-v1")?;
        if pt.len() != 32 + ml_dsa_65::SK_LEN {
            return Err(CryptoError::InvalidFormat("corrupted PQC secret key length".into()));
        }

        let ed_arr: [u8; 32] = pt[..32]
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("ed25519 sk decode".into()))?;
        let ed_sk = SigningKey::from_bytes(&ed_arr);

        let pq_arr: [u8; ml_dsa_65::SK_LEN] = pt[32..]
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat("ml-dsa-65 sk decode".into()))?;
        let pq_sk = ml_dsa_65::PrivateKey::try_from_bytes(pq_arr)
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-DSA-65 sk decode: {e}")))?;

        Ok(Self {
            public: file_obj.public,
            ed_sk,
            pq_sk,
        })
    }

    /// Produce dual signatures over `message` (for rule bundles, quarantine manifests, MCP provenance).
    pub fn sign(&self, message: &[u8]) -> Result<HybridSignature, CryptoError> {
        let ed_sig = self.ed_sk.sign(message).to_bytes().to_vec();
        let pq_sig = self
            .pq_sk
            .try_sign(message, b"usulnyuk-v1")
            .map_err(|e| CryptoError::PostQuantumError(format!("ML-DSA-65 sign: {e}")))?
            .to_vec();
        Ok(HybridSignature {
            ed25519_sig: ed_sig,
            ml_dsa_65_sig: pq_sig,
        })
    }
}

/// Both Ed25519 AND ML-DSA-65 signatures MUST pass verification.
impl HybridVerifyKey {
    /// Strict key-pinning equality check (prevents key-substitution attacks where an attacker
    /// embeds their own public key inside a forged bundle/manifest).
    pub fn matches_pinned(&self, trusted_pinned: &HybridVerifyKey) -> bool {
        self.ed25519_vk == trusted_pinned.ed25519_vk
            && self.ml_dsa_65_pk == trusted_pinned.ml_dsa_65_pk
    }

    pub fn save_to_file(&self, pub_path: &std::path::Path) -> Result<(), CryptoError> {
        if let Some(p) = pub_path.parent() {
            if !p.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(p);
            }
        }
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
        std::fs::write(pub_path, encoded)
            .map_err(|e| CryptoError::InvalidFormat(format!("write pubkey failed: {e}")))
    }

    pub fn load_from_file(pub_path: &std::path::Path) -> Result<Self, CryptoError> {
        let raw = std::fs::read(pub_path)
            .map_err(|e| CryptoError::InvalidFormat(format!("read pubkey failed: {e}")))?;
        serde_json::from_slice(&raw).map_err(|e| CryptoError::InvalidFormat(e.to_string()))
    }

    pub fn verify(&self, message: &[u8], sig: &HybridSignature) -> Result<(), CryptoError> {
        let ed_vk = VerifyingKey::from_bytes(&self.ed25519_vk)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let ed_sig_bytes: [u8; 64] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let ed_sig = EdSignature::from_bytes(&ed_sig_bytes);
        ed_vk
            .verify(message, &ed_sig)
            .map_err(|_| CryptoError::SignatureInvalid)?;

        let pq_pk_arr: [u8; ml_dsa_65::PK_LEN] = self
            .ml_dsa_65_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let pq_pk = ml_dsa_65::PublicKey::try_from_bytes(pq_pk_arr)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let pq_sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig
            .ml_dsa_65_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        if !pq_pk.verify(message, &pq_sig_arr, b"usulnyuk-v1") {
            return Err(CryptoError::SignatureInvalid);
        }
        Ok(())
    }
}

// ============================================================================
// Tier 3C: Stateless Hash-Based Archival Signature (SLH-DSA-SHAKE-128f / FIPS 205)
// ============================================================================

pub struct ArchivalSlhKeypair {
    pub public_bytes: Vec<u8>,
    sk: slh_dsa_shake_128f::PrivateKey,
}

impl ArchivalSlhKeypair {
    /// Generate a purely hash-based post-quantum keypair (no lattice assumptions).
    pub fn generate() -> Result<Self, CryptoError> {
        let (pk, sk) = slh_dsa_shake_128f::try_keygen()
            .map_err(|e| CryptoError::PostQuantumError(format!("SLH-DSA keygen: {e}")))?;
        Ok(Self {
            public_bytes: pk.into_bytes().to_vec(),
            sk,
        })
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let sig = self
            .sk
            .try_sign(message, b"usulnyuk-archival-v1", true)
            .map_err(|e| CryptoError::PostQuantumError(format!("SLH-DSA sign: {e}")))?;
        Ok(sig.to_vec())
    }

    pub fn verify(public_bytes: &[u8], message: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let pk_arr: [u8; slh_dsa_shake_128f::PK_LEN] = public_bytes
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let pk = slh_dsa_shake_128f::PublicKey::try_from_bytes(pk_arr)
            .map_err(|_| CryptoError::SignatureInvalid)?;
        let sig_arr: [u8; slh_dsa_shake_128f::SIG_LEN] = sig
            .try_into()
            .map_err(|_| CryptoError::SignatureInvalid)?;
        if !pk.verify(message, &sig_arr, b"usulnyuk-archival-v1") {
            return Err(CryptoError::SignatureInvalid);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_all_tiers_roundtrip_and_tamper_detect() {
        let key = [0x42u8; 32];
        let msg = b"Usulnyuk SBK/HWN secret payload";
        let aad = b"usulnyuk-aad-v1";

        for tier in [
            CryptoTier::LightAscon,
            CryptoTier::LightChaCha,
            CryptoTier::StandardAes,
        ] {
            let mut sealed = seal_symmetric(tier, &key, msg, aad).unwrap();
            let opened = open_symmetric(&sealed, &key, aad).unwrap();
            assert_eq!(opened.as_slice(), msg);

            // Tampering the MAC (even its last byte) must fail
            sealed.blake3_mac[31] ^= 0x01;
            assert!(open_symmetric(&sealed, &key, aad).is_err());
            sealed.blake3_mac[31] ^= 0x01;

            // Tampering ciphertext must fail
            sealed.ciphertext[0] ^= 0xFF;
            assert!(open_symmetric(&sealed, &key, aad).is_err());
        }
    }

    #[test]
    fn post_quantum_hybrid_kem_and_envelope() {
        let kp = HybridKemKeypair::generate().unwrap();
        let secret_data = b"Protected against Harvest-Now-Decrypt-Later quantum adversaries";
        let aad = b"vault-record-001";

        let envelope = kp.public.seal_envelope(secret_data, aad).unwrap();
        let opened = kp.open_envelope(&envelope, aad).unwrap();
        assert_eq!(opened.as_slice(), secret_data);
    }

    #[test]
    fn post_quantum_hybrid_signature_and_slh_archival() {
        let kp = HybridSigningKeypair::generate().unwrap();
        let bundle = b"signed-rule-bundle-2026";
        let sig = kp.sign(bundle).unwrap();
        kp.public.verify(bundle, &sig).unwrap();
        assert!(kp.public.verify(b"tampered-bundle", &sig).is_err());

        let slh = ArchivalSlhKeypair::generate().unwrap();
        let slh_sig = slh.sign(bundle).unwrap();
        ArchivalSlhKeypair::verify(&slh.public_bytes, bundle, &slh_sig).unwrap();
        assert!(ArchivalSlhKeypair::verify(&slh.public_bytes, b"tampered", &slh_sig).is_err());
    }

    #[test]
    fn argon2id_kdf_deterministic() {
        let k1 = derive_key_argon2id(b"correct-horse", b"usulnyuk-salt-1234").unwrap();
        let k2 = derive_key_argon2id(b"correct-horse", b"usulnyuk-salt-1234").unwrap();
        assert_eq!(k1.as_slice(), k2.as_slice());
    }

    #[test]
    fn persistent_pqc_root_keypair_save_load_and_wrong_passphrase_rejected() {
        let dir = std::env::temp_dir().join(format!("usn_pqc_key_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key_path = dir.join("root.key.json");
        let pub_path = dir.join("root.pub.json");

        let kp = HybridSigningKeypair::generate().unwrap();
        kp.save_encrypted(&key_path, &pub_path, b"StrongRootKeyPass#2026")
            .unwrap();

        // Wrong passphrase must fail decryption
        assert!(HybridSigningKeypair::load_encrypted(&key_path, b"WrongPass").is_err());

        // Correct passphrase reloads full Ed25519 + ML-DSA-65 keypair and verifies against standalone pubkey
        let reloaded =
            HybridSigningKeypair::load_encrypted(&key_path, b"StrongRootKeyPass#2026").unwrap();
        let pinned_pub = HybridVerifyKey::load_from_file(&pub_path).unwrap();
        assert!(reloaded.public.matches_pinned(&pinned_pub));

        let sig = reloaded.sign(b"pinned-root-test-payload").unwrap();
        pinned_pub.verify(b"pinned-root-test-payload", &sig).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
