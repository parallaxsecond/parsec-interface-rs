// Copyright 2019 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0
//! # Rust representation of operations
//!
//! Rust native representation of the language neutral operations described in the
//! [Operations](https://parallaxsecond.github.io/parsec-book/parsec_client/operations/index.html)
//! page in the book.
//! Some of the doc comments have directly been taken from the PSA Crypto API document version
//! 1.0.0. Please check that
//! [document](https://developer.arm.com/architectures/security-architectures/platform-security-architecture/documentation)
//! and the book for more details.
pub mod ping;
#[cfg(feature = "psa-crypto")]
pub mod psa_generate_key;
#[cfg(feature = "psa-crypto")]
pub mod psa_import_key;
#[cfg(feature = "psa-crypto")]
pub mod psa_export_public_key;
#[cfg(feature = "psa-crypto")]
pub mod psa_export_key;
#[cfg(feature = "psa-crypto")]
pub mod psa_destroy_key;
#[cfg(feature = "psa-crypto")]
pub mod psa_sign_hash;
#[cfg(feature = "psa-crypto")]
pub mod psa_verify_hash;
#[cfg(feature = "psa-crypto")]
pub mod psa_hash_compute;
#[cfg(feature = "psa-crypto")]
pub mod psa_hash_compare;
#[cfg(feature = "psa-crypto")]
pub mod psa_asymmetric_encrypt;
#[cfg(feature = "psa-crypto")]
pub mod psa_asymmetric_decrypt;
#[cfg(feature = "psa-crypto")]
pub mod psa_aead_encrypt;
#[cfg(feature = "psa-crypto")]
pub mod psa_aead_decrypt;
#[cfg(feature = "psa-crypto")]
pub mod psa_cipher_encrypt;
#[cfg(feature = "psa-crypto")]
pub mod psa_cipher_decrypt;
#[cfg(feature = "psa-crypto")]
pub mod psa_sign_message;
#[cfg(feature = "psa-crypto")]
pub mod psa_verify_message;
pub mod list_opcodes;
pub mod list_providers;
pub mod list_authenticators;
#[cfg(feature = "psa-crypto")]
pub mod list_keys;
pub mod delete_client;
pub mod list_clients;
#[cfg(feature = "psa-crypto")]
pub mod psa_generate_random;
#[cfg(feature = "psa-crypto")]
pub mod psa_raw_key_agreement;
#[cfg(feature = "psa-crypto")]
pub mod can_do_crypto;
#[cfg(feature = "psa-crypto")]
pub mod attest_key;
#[cfg(feature = "psa-crypto")]
pub mod prepare_key_attestation;
#[cfg(feature = "psa-crypto")]
pub mod utils_deprecated_primitives;

#[cfg(feature = "psa-crypto")]
pub use psa_crypto::types::algorithm as psa_algorithm;
#[cfg(feature = "psa-crypto")]
pub use psa_crypto::types::key as psa_key_attributes;

use crate::requests::{request::RequestBody, response::ResponseBody, BodyType, Opcode, Result};

/// Container type for operation conversion values, holding a native operation object
/// to be passed in/out of a converter.
#[derive(Debug)]
pub enum NativeOperation {
    /// ListProviders operation
    ListProviders(list_providers::Operation),
    /// ListOpcodes operation
    ListOpcodes(list_opcodes::Operation),
    /// ListAuthenticators operation
    ListAuthenticators(list_authenticators::Operation),
    #[cfg(feature = "psa-crypto")]
    /// ListKeys operation
    ListKeys(list_keys::Operation),
    /// ListClients operation
    ListClients(list_clients::Operation),
    /// DeleteClient operation
    DeleteClient(delete_client::Operation),
    /// Ping operation
    Ping(ping::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaGenerateKey operation
    PsaGenerateKey(psa_generate_key::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaImportKey operation
    PsaImportKey(psa_import_key::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaExportPublicKey operation
    PsaExportPublicKey(psa_export_public_key::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaExportKey operation
    PsaExportKey(psa_export_key::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaDestroyKey operation
    PsaDestroyKey(psa_destroy_key::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaSignHash operation
    PsaSignHash(psa_sign_hash::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaVerifyHash operation
    PsaVerifyHash(psa_verify_hash::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaHashCompute operation
    PsaHashCompute(psa_hash_compute::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaHashCompare operation
    PsaHashCompare(psa_hash_compare::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaAsymmetricEncrypt operation
    PsaAsymmetricEncrypt(psa_asymmetric_encrypt::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaAsymmetricDecrypt operation
    PsaAsymmetricDecrypt(psa_asymmetric_decrypt::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaAeadEncrypt operation
    PsaAeadEncrypt(psa_aead_encrypt::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaAeadDecrypt operation
    PsaAeadDecrypt(psa_aead_decrypt::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaCipherEncrypt operation
    PsaCipherEncrypt(psa_cipher_encrypt::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaCipherDecrypt operation
    PsaCipherDecrypt(psa_cipher_decrypt::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaGenerateRandom operation
    PsaGenerateRandom(psa_generate_random::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaRawKeyAgreement operation
    PsaRawKeyAgreement(psa_raw_key_agreement::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaSignMessage operation
    PsaSignMessage(psa_sign_message::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PsaVerifyMessage operation
    PsaVerifyMessage(psa_verify_message::Operation),
    #[cfg(feature = "psa-crypto")]
    /// CanDoCrypto operation
    CanDoCrypto(can_do_crypto::Operation),
    #[cfg(feature = "psa-crypto")]
    /// AttestKey operation
    AttestKey(attest_key::Operation),
    #[cfg(feature = "psa-crypto")]
    /// PrepareKeyAttestation operation
    PrepareKeyAttestation(prepare_key_attestation::Operation),
}

impl NativeOperation {
    /// Return the opcode of the operation associated.
    pub fn opcode(&self) -> Opcode {
        match self {
            NativeOperation::Ping(_) => Opcode::Ping,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaGenerateKey(_) => Opcode::PsaGenerateKey,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaDestroyKey(_) => Opcode::PsaDestroyKey,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaSignHash(_) => Opcode::PsaSignHash,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaVerifyHash(_) => Opcode::PsaVerifyHash,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaHashCompute(_) => Opcode::PsaHashCompute,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaHashCompare(_) => Opcode::PsaHashCompare,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaImportKey(_) => Opcode::PsaImportKey,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaExportPublicKey(_) => Opcode::PsaExportPublicKey,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaExportKey(_) => Opcode::PsaExportKey,
            NativeOperation::ListOpcodes(_) => Opcode::ListOpcodes,
            NativeOperation::ListProviders(_) => Opcode::ListProviders,
            NativeOperation::ListAuthenticators(_) => Opcode::ListAuthenticators,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::ListKeys(_) => Opcode::ListKeys,
            NativeOperation::ListClients(_) => Opcode::ListClients,
            NativeOperation::DeleteClient(_) => Opcode::DeleteClient,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAsymmetricEncrypt(_) => Opcode::PsaAsymmetricEncrypt,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAsymmetricDecrypt(_) => Opcode::PsaAsymmetricDecrypt,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAeadEncrypt(_) => Opcode::PsaAeadEncrypt,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAeadDecrypt(_) => Opcode::PsaAeadDecrypt,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaCipherEncrypt(_) => Opcode::PsaCipherEncrypt,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaCipherDecrypt(_) => Opcode::PsaCipherDecrypt,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaGenerateRandom(_) => Opcode::PsaGenerateRandom,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaRawKeyAgreement(_) => Opcode::PsaRawKeyAgreement,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaSignMessage(_) => Opcode::PsaSignMessage,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaVerifyMessage(_) => Opcode::PsaVerifyMessage,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::CanDoCrypto(_) => Opcode::CanDoCrypto,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::AttestKey(_) => Opcode::AttestKey,
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PrepareKeyAttestation(_) => Opcode::PrepareKeyAttestation,
        }
    }
}

/// Container type for result conversion values, holding a native result object to be
/// passed in/out of the converter.
#[derive(Debug)]
pub enum NativeResult {
    /// ListProviders result
    ListProviders(list_providers::Result),
    /// ListOpcodes result
    ListOpcodes(list_opcodes::Result),
    /// ListAuthenticators result
    ListAuthenticators(list_authenticators::Result),
    #[cfg(feature = "psa-crypto")]
    /// ListKeys result
    ListKeys(list_keys::Result),
    /// ListClients result
    ListClients(list_clients::Result),
    /// DeleteClient result
    DeleteClient(delete_client::Result),
    /// Ping result
    Ping(ping::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaGenerateKey result
    PsaGenerateKey(psa_generate_key::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaImportKey result
    PsaImportKey(psa_import_key::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaExportPublicKey result
    PsaExportPublicKey(psa_export_public_key::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaExportKey result
    PsaExportKey(psa_export_key::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaDestroyKey result
    PsaDestroyKey(psa_destroy_key::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaSignHash result
    PsaSignHash(psa_sign_hash::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaHashCompute result
    PsaHashCompute(psa_hash_compute::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaHashCompare result
    PsaHashCompare(psa_hash_compare::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaVerifyHash result
    PsaVerifyHash(psa_verify_hash::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaAsymmetricEncrypt result
    PsaAsymmetricEncrypt(psa_asymmetric_encrypt::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaAsymmetricDecrypt result
    PsaAsymmetricDecrypt(psa_asymmetric_decrypt::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaAeadEncrypt result
    PsaAeadEncrypt(psa_aead_encrypt::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaAeadDecrypt result
    PsaAeadDecrypt(psa_aead_decrypt::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaCipherEncrypt result
    PsaCipherEncrypt(psa_cipher_encrypt::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaCipherDecrypt result
    PsaCipherDecrypt(psa_cipher_decrypt::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaGenerateRandom result
    PsaGenerateRandom(psa_generate_random::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaRawKeyAgreement result
    PsaRawKeyAgreement(psa_raw_key_agreement::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaSignMessage result
    PsaSignMessage(psa_sign_message::Result),
    #[cfg(feature = "psa-crypto")]
    /// PsaVerifyMessage result
    PsaVerifyMessage(psa_verify_message::Result),
    #[cfg(feature = "psa-crypto")]
    /// CanDoCrypto result
    CanDoCrypto(can_do_crypto::Result),
    #[cfg(feature = "psa-crypto")]
    /// AttestKey result
    AttestKey(attest_key::Result),
    #[cfg(feature = "psa-crypto")]
    /// AttestKey result
    PrepareKeyAttestation(prepare_key_attestation::Result),
}

impl NativeResult {
    /// Return the opcode of the operation associated.
    pub fn opcode(&self) -> Opcode {
        match self {
            NativeResult::Ping(_) => Opcode::Ping,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaGenerateKey(_) => Opcode::PsaGenerateKey,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaDestroyKey(_) => Opcode::PsaDestroyKey,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaSignHash(_) => Opcode::PsaSignHash,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaVerifyHash(_) => Opcode::PsaVerifyHash,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaImportKey(_) => Opcode::PsaImportKey,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaHashCompute(_) => Opcode::PsaHashCompute,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaHashCompare(_) => Opcode::PsaHashCompare,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaExportPublicKey(_) => Opcode::PsaExportPublicKey,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaExportKey(_) => Opcode::PsaExportKey,
            NativeResult::ListOpcodes(_) => Opcode::ListOpcodes,
            NativeResult::ListProviders(_) => Opcode::ListProviders,
            NativeResult::ListAuthenticators(_) => Opcode::ListAuthenticators,
            #[cfg(feature = "psa-crypto")]
            NativeResult::ListKeys(_) => Opcode::ListKeys,
            NativeResult::ListClients(_) => Opcode::ListClients,
            NativeResult::DeleteClient(_) => Opcode::DeleteClient,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAsymmetricEncrypt(_) => Opcode::PsaAsymmetricEncrypt,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAsymmetricDecrypt(_) => Opcode::PsaAsymmetricDecrypt,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAeadEncrypt(_) => Opcode::PsaAeadEncrypt,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAeadDecrypt(_) => Opcode::PsaAeadDecrypt,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaCipherEncrypt(_) => Opcode::PsaCipherEncrypt,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaCipherDecrypt(_) => Opcode::PsaCipherDecrypt,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaGenerateRandom(_) => Opcode::PsaGenerateRandom,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaRawKeyAgreement(_) => Opcode::PsaRawKeyAgreement,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaSignMessage(_) => Opcode::PsaSignMessage,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaVerifyMessage(_) => Opcode::PsaVerifyMessage,
            #[cfg(feature = "psa-crypto")]
            NativeResult::CanDoCrypto(_) => Opcode::CanDoCrypto,
            #[cfg(feature = "psa-crypto")]
            NativeResult::AttestKey(_) => Opcode::AttestKey,
            #[cfg(feature = "psa-crypto")]
            NativeResult::PrepareKeyAttestation(_) => Opcode::PrepareKeyAttestation,
        }
    }
}

/// Definition of the operations converters must implement to allow usage of a specific
/// `BodyType`.
pub trait Convert {
    /// Get the `BodyType` associated with this converter.
    fn body_type(&self) -> BodyType;

    /// Create a native operation object from a request body.
    ///
    /// # Errors
    /// - if deserialization fails, `ResponseStatus::DeserializingBodyFailed` is returned
    fn body_to_operation(&self, body: RequestBody, opcode: Opcode) -> Result<NativeOperation>;

    /// Create a request body from a native operation object.
    ///
    /// # Errors
    /// - if serialization fails, `ResponseStatus::SerializingBodyFailed` is returned
    fn operation_to_body(&self, operation: NativeOperation) -> Result<RequestBody>;

    /// Create a native result object from a response body.
    ///
    /// # Errors
    /// - if deserialization fails, `ResponseStatus::DeserializingBodyFailed` is returned
    fn body_to_result(&self, body: ResponseBody, opcode: Opcode) -> Result<NativeResult>;

    /// Create a response body from a native result object.
    ///
    /// # Errors
    /// - if serialization fails, `ResponseStatus::SerializingBodyFailed` is returned
    fn result_to_body(&self, result: NativeResult) -> Result<ResponseBody>;
}

impl From<list_providers::Operation> for NativeOperation {
    fn from(op: list_providers::Operation) -> Self {
        NativeOperation::ListProviders(op)
    }
}

impl From<list_opcodes::Operation> for NativeOperation {
    fn from(op: list_opcodes::Operation) -> Self {
        NativeOperation::ListOpcodes(op)
    }
}

impl From<list_authenticators::Operation> for NativeOperation {
    fn from(op: list_authenticators::Operation) -> Self {
        NativeOperation::ListAuthenticators(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<list_keys::Operation> for NativeOperation {
    fn from(op: list_keys::Operation) -> Self {
        NativeOperation::ListKeys(op)
    }
}

impl From<list_clients::Operation> for NativeOperation {
    fn from(op: list_clients::Operation) -> Self {
        NativeOperation::ListClients(op)
    }
}

impl From<delete_client::Operation> for NativeOperation {
    fn from(op: delete_client::Operation) -> Self {
        NativeOperation::DeleteClient(op)
    }
}

impl From<ping::Operation> for NativeOperation {
    fn from(op: ping::Operation) -> Self {
        NativeOperation::Ping(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_generate_key::Operation> for NativeOperation {
    fn from(op: psa_generate_key::Operation) -> Self {
        NativeOperation::PsaGenerateKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_import_key::Operation> for NativeOperation {
    fn from(op: psa_import_key::Operation) -> Self {
        NativeOperation::PsaImportKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_export_public_key::Operation> for NativeOperation {
    fn from(op: psa_export_public_key::Operation) -> Self {
        NativeOperation::PsaExportPublicKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_export_key::Operation> for NativeOperation {
    fn from(op: psa_export_key::Operation) -> Self {
        NativeOperation::PsaExportKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_destroy_key::Operation> for NativeOperation {
    fn from(op: psa_destroy_key::Operation) -> Self {
        NativeOperation::PsaDestroyKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_sign_hash::Operation> for NativeOperation {
    fn from(op: psa_sign_hash::Operation) -> Self {
        NativeOperation::PsaSignHash(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_verify_hash::Operation> for NativeOperation {
    fn from(op: psa_verify_hash::Operation) -> Self {
        NativeOperation::PsaVerifyHash(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_asymmetric_encrypt::Operation> for NativeOperation {
    fn from(op: psa_asymmetric_encrypt::Operation) -> Self {
        NativeOperation::PsaAsymmetricEncrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_asymmetric_decrypt::Operation> for NativeOperation {
    fn from(op: psa_asymmetric_decrypt::Operation) -> Self {
        NativeOperation::PsaAsymmetricDecrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_aead_encrypt::Operation> for NativeOperation {
    fn from(op: psa_aead_encrypt::Operation) -> Self {
        NativeOperation::PsaAeadEncrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_aead_decrypt::Operation> for NativeOperation {
    fn from(op: psa_aead_decrypt::Operation) -> Self {
        NativeOperation::PsaAeadDecrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_cipher_encrypt::Operation> for NativeOperation {
    fn from(op: psa_cipher_encrypt::Operation) -> Self {
        NativeOperation::PsaCipherEncrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_cipher_decrypt::Operation> for NativeOperation {
    fn from(op: psa_cipher_decrypt::Operation) -> Self {
        NativeOperation::PsaCipherDecrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_generate_random::Operation> for NativeOperation {
    fn from(op: psa_generate_random::Operation) -> Self {
        NativeOperation::PsaGenerateRandom(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_hash_compute::Operation> for NativeOperation {
    fn from(op: psa_hash_compute::Operation) -> Self {
        NativeOperation::PsaHashCompute(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_hash_compare::Operation> for NativeOperation {
    fn from(op: psa_hash_compare::Operation) -> Self {
        NativeOperation::PsaHashCompare(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_raw_key_agreement::Operation> for NativeOperation {
    fn from(op: psa_raw_key_agreement::Operation) -> Self {
        NativeOperation::PsaRawKeyAgreement(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_sign_message::Operation> for NativeOperation {
    fn from(op: psa_sign_message::Operation) -> Self {
        NativeOperation::PsaSignMessage(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_verify_message::Operation> for NativeOperation {
    fn from(op: psa_verify_message::Operation) -> Self {
        NativeOperation::PsaVerifyMessage(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<can_do_crypto::Operation> for NativeOperation {
    fn from(op: can_do_crypto::Operation) -> Self {
        NativeOperation::CanDoCrypto(op)
    }
}
#[cfg(feature = "psa-crypto")]
impl From<attest_key::Operation> for NativeOperation {
    fn from(op: attest_key::Operation) -> Self {
        NativeOperation::AttestKey(op)
    }
}
#[cfg(feature = "psa-crypto")]
impl From<prepare_key_attestation::Operation> for NativeOperation {
    fn from(op: prepare_key_attestation::Operation) -> Self {
        NativeOperation::PrepareKeyAttestation(op)
    }
}

impl From<list_providers::Result> for NativeResult {
    fn from(op: list_providers::Result) -> Self {
        NativeResult::ListProviders(op)
    }
}

impl From<list_opcodes::Result> for NativeResult {
    fn from(op: list_opcodes::Result) -> Self {
        NativeResult::ListOpcodes(op)
    }
}

impl From<list_authenticators::Result> for NativeResult {
    fn from(op: list_authenticators::Result) -> Self {
        NativeResult::ListAuthenticators(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<list_keys::Result> for NativeResult {
    fn from(op: list_keys::Result) -> Self {
        NativeResult::ListKeys(op)
    }
}

impl From<list_clients::Result> for NativeResult {
    fn from(op: list_clients::Result) -> Self {
        NativeResult::ListClients(op)
    }
}

impl From<delete_client::Result> for NativeResult {
    fn from(op: delete_client::Result) -> Self {
        NativeResult::DeleteClient(op)
    }
}

impl From<ping::Result> for NativeResult {
    fn from(op: ping::Result) -> Self {
        NativeResult::Ping(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_generate_key::Result> for NativeResult {
    fn from(op: psa_generate_key::Result) -> Self {
        NativeResult::PsaGenerateKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_import_key::Result> for NativeResult {
    fn from(op: psa_import_key::Result) -> Self {
        NativeResult::PsaImportKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_export_public_key::Result> for NativeResult {
    fn from(op: psa_export_public_key::Result) -> Self {
        NativeResult::PsaExportPublicKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_export_key::Result> for NativeResult {
    fn from(op: psa_export_key::Result) -> Self {
        NativeResult::PsaExportKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_destroy_key::Result> for NativeResult {
    fn from(op: psa_destroy_key::Result) -> Self {
        NativeResult::PsaDestroyKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_sign_hash::Result> for NativeResult {
    fn from(op: psa_sign_hash::Result) -> Self {
        NativeResult::PsaSignHash(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_verify_hash::Result> for NativeResult {
    fn from(op: psa_verify_hash::Result) -> Self {
        NativeResult::PsaVerifyHash(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_hash_compute::Result> for NativeResult {
    fn from(op: psa_hash_compute::Result) -> Self {
        NativeResult::PsaHashCompute(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_hash_compare::Result> for NativeResult {
    fn from(op: psa_hash_compare::Result) -> Self {
        NativeResult::PsaHashCompare(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_asymmetric_encrypt::Result> for NativeResult {
    fn from(op: psa_asymmetric_encrypt::Result) -> Self {
        NativeResult::PsaAsymmetricEncrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_asymmetric_decrypt::Result> for NativeResult {
    fn from(op: psa_asymmetric_decrypt::Result) -> Self {
        NativeResult::PsaAsymmetricDecrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_aead_encrypt::Result> for NativeResult {
    fn from(op: psa_aead_encrypt::Result) -> Self {
        NativeResult::PsaAeadEncrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_aead_decrypt::Result> for NativeResult {
    fn from(op: psa_aead_decrypt::Result) -> Self {
        NativeResult::PsaAeadDecrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_cipher_encrypt::Result> for NativeResult {
    fn from(op: psa_cipher_encrypt::Result) -> Self {
        NativeResult::PsaCipherEncrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_cipher_decrypt::Result> for NativeResult {
    fn from(op: psa_cipher_decrypt::Result) -> Self {
        NativeResult::PsaCipherDecrypt(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_generate_random::Result> for NativeResult {
    fn from(op: psa_generate_random::Result) -> Self {
        NativeResult::PsaGenerateRandom(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_raw_key_agreement::Result> for NativeResult {
    fn from(op: psa_raw_key_agreement::Result) -> Self {
        NativeResult::PsaRawKeyAgreement(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_sign_message::Result> for NativeResult {
    fn from(op: psa_sign_message::Result) -> Self {
        NativeResult::PsaSignMessage(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<psa_verify_message::Result> for NativeResult {
    fn from(op: psa_verify_message::Result) -> Self {
        NativeResult::PsaVerifyMessage(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<can_do_crypto::Result> for NativeResult {
    fn from(op: can_do_crypto::Result) -> Self {
        NativeResult::CanDoCrypto(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<attest_key::Result> for NativeResult {
    fn from(op: attest_key::Result) -> Self {
        NativeResult::AttestKey(op)
    }
}

#[cfg(feature = "psa-crypto")]
impl From<prepare_key_attestation::Result> for NativeResult {
    fn from(op: prepare_key_attestation::Result) -> Self {
        NativeResult::PrepareKeyAttestation(op)
    }
}
