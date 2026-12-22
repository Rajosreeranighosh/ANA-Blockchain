//! Versioned post-quantum cryptography boundary for ANA.
//!
//! This module deliberately does not implement lattice cryptography. It defines
//! consensus-facing suite identifiers, strict FIPS-sized envelopes,
//! domain-separated signing transcripts, and backend contracts. A reviewed,
//! FIPS 204/203-conformant implementation must be supplied before activation.
//!
//! The included test backend is a test double only and MUST NOT protect funds.

use anyhow::{bail, ensure, Result};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const SUITE_ML_DSA_65: u16 = 0x0101;
pub const SUITE_ML_KEM_768: u16 = 0x0201;
pub const SIGNING_DOMAIN: &[u8] = b"ANA-PQC-TRANSACTION-SIGNATURE-v1";
pub const MAX_SIGNED_PAYLOAD: usize = 1_048_576;

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;
pub const ML_DSA_65_SECRET_KEY_LEN: usize = 4_032;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3_309;
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1_184;
pub const ML_KEM_768_DECAPSULATION_KEY_LEN: usize = 2_400;
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1_088;
pub const ML_KEM_SHARED_SECRET_LEN: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u16)]
pub enum PqcSuite {
    MlDsa65 = SUITE_ML_DSA_65,
    MlKem768 = SUITE_ML_KEM_768,
}

impl TryFrom<u16> for PqcSuite {
    type Error = anyhow::Error;

    fn try_from(value: u16) -> Result<Self> {
        match value {
            SUITE_ML_DSA_65 => Ok(Self::MlDsa65),
            SUITE_ML_KEM_768 => Ok(Self::MlKem768),
            _ => bail!("unsupported ANA cryptographic suite: {value:#06x}"),
        }
    }
}

/// Canonical signing preimage. The caller supplies canonical transaction bytes.
pub fn signing_message(network_id: &[u8; 32], canonical_payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        !canonical_payload.is_empty() && canonical_payload.len() <= MAX_SIGNED_PAYLOAD,
        "signed payload length is invalid"
    );
    let payload_len = u32::try_from(canonical_payload.len())?;
    let mut message = Vec::with_capacity(
        SIGNING_DOMAIN.len() + 1 + network_id.len() + 4 + canonical_payload.len(),
    );
    message.extend_from_slice(SIGNING_DOMAIN);
    message.push(0);
    message.extend_from_slice(network_id);
    message.extend_from_slice(&payload_len.to_be_bytes());
    message.extend_from_slice(canonical_payload);
    Ok(message)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlDsa65Envelope {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl MlDsa65Envelope {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.public_key.len() == ML_DSA_65_PUBLIC_KEY_LEN,
            "invalid ML-DSA-65 public-key length"
        );
        ensure!(
            self.signature.len() == ML_DSA_65_SIGNATURE_LEN,
            "invalid ML-DSA-65 signature length"
        );
        Ok(())
    }
}

/// Adapter contract for a reviewed FIPS 204 ML-DSA-65 implementation.
pub trait MlDsa65Backend {
    fn sign(secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>>;
    fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool>;
}

pub fn sign_ml_dsa_65<B: MlDsa65Backend>(
    secret_key: &[u8],
    public_key: &[u8],
    network_id: &[u8; 32],
    canonical_payload: &[u8],
) -> Result<MlDsa65Envelope> {
    ensure!(
        secret_key.len() == ML_DSA_65_SECRET_KEY_LEN,
        "invalid ML-DSA-65 secret-key length"
    );
    ensure!(
        public_key.len() == ML_DSA_65_PUBLIC_KEY_LEN,
        "invalid ML-DSA-65 public-key length"
    );
    let message = signing_message(network_id, canonical_payload)?;
    let envelope = MlDsa65Envelope {
        public_key: public_key.to_vec(),
        signature: B::sign(secret_key, &message)?,
    };
    envelope.validate()?;
    Ok(envelope)
}

pub fn verify_ml_dsa_65<B: MlDsa65Backend>(
    envelope: &MlDsa65Envelope,
    network_id: &[u8; 32],
    canonical_payload: &[u8],
) -> Result<()> {
    envelope.validate()?;
    let message = signing_message(network_id, canonical_payload)?;
    ensure!(
        B::verify(&envelope.public_key, &message, &envelope.signature)?,
        "ML-DSA-65 signature verification failed"
    );
    Ok(())
}

/// Adapter contract for FIPS 203 ML-KEM-768. A KEM does not authenticate peers.
pub trait MlKem768Backend {
    fn encapsulate(
        encapsulation_key: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>)>;

    fn decapsulate(
        decapsulation_key: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>>;
}

pub fn encapsulate_ml_kem_768<B: MlKem768Backend>(
    encapsulation_key: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>)> {
    ensure!(
        encapsulation_key.len() == ML_KEM_768_ENCAPSULATION_KEY_LEN,
        "invalid ML-KEM-768 encapsulation-key length"
    );
    let (ciphertext, shared_secret) = B::encapsulate(encapsulation_key)?;
    ensure!(
        ciphertext.len() == ML_KEM_768_CIPHERTEXT_LEN,
        "invalid ML-KEM-768 ciphertext length"
    );
    Ok((ciphertext, shared_secret))
}

pub fn decapsulate_ml_kem_768<B: MlKem768Backend>(
    decapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>> {
    ensure!(
        decapsulation_key.len() == ML_KEM_768_DECAPSULATION_KEY_LEN,
        "invalid ML-KEM-768 decapsulation-key length"
    );
    ensure!(
        ciphertext.len() == ML_KEM_768_CIPHERTEXT_LEN,
        "invalid ML-KEM-768 ciphertext length"
    );
    B::decapsulate(decapsulation_key, ciphertext)
}

/// Non-secret transcript identifier helper; not a signature, KDF, or tx ID.
pub fn transcript_sha256(message: &[u8]) -> [u8; 32] {
    Sha256::digest(message).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestOnlyBackend;

    impl MlDsa65Backend for TestOnlyBackend {
        fn sign(_secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
            let mut h = Sha256::new();
            h.update(b"ANA-TEST-ONLY-NOT-CRYPTO-v1");
            h.update(message);
            let digest = h.finalize();
            let mut signature = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
            for (index, byte) in signature.iter_mut().enumerate() {
                *byte = digest[index % digest.len()];
            }
            Ok(signature)
        }

        fn verify(_public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool> {
            // Deliberately insecure test double; not a public-key signature.
            let mut h = Sha256::new();
            h.update(b"ANA-TEST-ONLY-NOT-CRYPTO-v1");
            h.update(message);
            let digest = h.finalize();
            Ok(signature.len() == ML_DSA_65_SIGNATURE_LEN
                && signature
                    .iter()
                    .enumerate()
                    .all(|(i, b)| *b == digest[i % digest.len()]))
        }
    }

    #[test]
    fn suite_ids_are_stable_and_unknown_ids_are_rejected() {
        assert_eq!(
            PqcSuite::try_from(SUITE_ML_DSA_65).unwrap(),
            PqcSuite::MlDsa65
        );
        assert_eq!(
            PqcSuite::try_from(SUITE_ML_KEM_768).unwrap(),
            PqcSuite::MlKem768
        );
        assert!(PqcSuite::try_from(0).is_err());
        assert!(PqcSuite::try_from(0x0001).is_err());
    }

    #[test]
    fn signing_transcript_binds_network_domain_and_payload() {
        let network_a = [1u8; 32];
        let network_b = [2u8; 32];
        let a = signing_message(&network_a, b"canonical-tx").unwrap();
        assert_ne!(a, signing_message(&network_b, b"canonical-tx").unwrap());
        assert_ne!(a, signing_message(&network_a, b"other-tx").unwrap());
        assert!(a.starts_with(SIGNING_DOMAIN));
    }

    #[test]
    fn signing_transcript_rejects_empty_and_oversized_payloads() {
        let network = [7u8; 32];
        assert!(signing_message(&network, b"").is_err());
        assert!(signing_message(&network, &vec![0; MAX_SIGNED_PAYLOAD + 1]).is_err());
    }

    #[test]
    fn envelope_rejects_wrong_public_key_and_signature_lengths() {
        let mut envelope = MlDsa65Envelope {
            public_key: vec![0; ML_DSA_65_PUBLIC_KEY_LEN],
            signature: vec![0; ML_DSA_65_SIGNATURE_LEN],
        };
        assert!(envelope.validate().is_ok());
        envelope.signature.pop();
        assert!(envelope.validate().is_err());
        envelope.signature.push(0);
        envelope.public_key.pop();
        assert!(envelope.validate().is_err());
    }

    #[test]
    fn adapter_boundary_binds_signature_to_network_and_payload() {
        let network = [9u8; 32];
        let public_key = vec![0x42; ML_DSA_65_PUBLIC_KEY_LEN];
        let secret_key = vec![0x24; ML_DSA_65_SECRET_KEY_LEN];
        let envelope = sign_ml_dsa_65::<TestOnlyBackend>(
            &secret_key, &public_key, &network, b"canonical-transaction",
        ).unwrap();
        assert!(verify_ml_dsa_65::<TestOnlyBackend>(
            &envelope, &network, b"canonical-transaction",
        ).is_ok());
        assert!(verify_ml_dsa_65::<TestOnlyBackend>(
            &envelope, &[8u8; 32], b"canonical-transaction",
        ).is_err());
        assert!(verify_ml_dsa_65::<TestOnlyBackend>(
            &envelope, &network, b"tampered-transaction",
        ).is_err());
    }

    struct TestOnlyKemBackend;

    impl MlKem768Backend for TestOnlyKemBackend {
        fn encapsulate(
            _encapsulation_key: &[u8],
        ) -> Result<(Vec<u8>, Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>)> {
            Ok((
                vec![0xA5; ML_KEM_768_CIPHERTEXT_LEN],
                Zeroizing::new([0x5A; ML_KEM_SHARED_SECRET_LEN]),
            ))
        }

        fn decapsulate(
            _decapsulation_key: &[u8],
            _ciphertext: &[u8],
        ) -> Result<Zeroizing<[u8; ML_KEM_SHARED_SECRET_LEN]>> {
            Ok(Zeroizing::new([0x5A; ML_KEM_SHARED_SECRET_LEN]))
        }
    }

    #[test]
    fn ml_kem_adapter_checks_lengths_and_returns_matching_secret() {
        assert!(encapsulate_ml_kem_768::<TestOnlyKemBackend>(&[]).is_err());
        assert!(decapsulate_ml_kem_768::<TestOnlyKemBackend>(&[], &[]).is_err());

        let ek = vec![0x11; ML_KEM_768_ENCAPSULATION_KEY_LEN];
        let dk = vec![0x22; ML_KEM_768_DECAPSULATION_KEY_LEN];
        let (ciphertext, sender_secret) =
            encapsulate_ml_kem_768::<TestOnlyKemBackend>(&ek).unwrap();
        let receiver_secret =
            decapsulate_ml_kem_768::<TestOnlyKemBackend>(&dk, &ciphertext).unwrap();

        assert_eq!(ciphertext.len(), ML_KEM_768_CIPHERTEXT_LEN);
        assert_eq!(*sender_secret, *receiver_secret);
    }

    #[test]
    fn transcript_hash_is_fixed_width() {
        assert_eq!(transcript_sha256(b"ANA").len(), 32);
    }
}
