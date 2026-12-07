// Copyright 2019 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0
//! # Protobuf converter
//!
//! This module exposes the `ProtobufConverter` struct that implements the `Convert` trait.
#[cfg(feature = "psa-crypto")]
mod convert_psa_algorithm;
mod convert_ping;
#[cfg(feature = "psa-crypto")]
mod convert_psa_generate_key;
#[cfg(feature = "psa-crypto")]
mod convert_psa_key_attributes;
#[cfg(feature = "psa-crypto")]
mod convert_psa_import_key;
#[cfg(feature = "psa-crypto")]
mod convert_psa_export_public_key;
#[cfg(feature = "psa-crypto")]
mod convert_psa_export_key;
#[cfg(feature = "psa-crypto")]
mod convert_psa_destroy_key;
#[cfg(feature = "psa-crypto")]
mod convert_psa_sign_hash;
#[cfg(feature = "psa-crypto")]
mod convert_psa_verify_hash;
#[cfg(feature = "psa-crypto")]
mod convert_psa_sign_message;
#[cfg(feature = "psa-crypto")]
mod convert_psa_verify_message;
#[cfg(feature = "psa-crypto")]
mod convert_psa_hash_compute;
#[cfg(feature = "psa-crypto")]
mod convert_psa_hash_compare;
mod convert_list_providers;
mod convert_list_opcodes;
mod convert_list_authenticators;
#[cfg(feature = "psa-crypto")]
mod convert_list_keys;
mod convert_list_clients;
mod convert_delete_client;
#[cfg(feature = "psa-crypto")]
mod convert_psa_asymmetric_encrypt;
#[cfg(feature = "psa-crypto")]
mod convert_psa_asymmetric_decrypt;
#[cfg(feature = "psa-crypto")]
mod convert_psa_aead_encrypt;
#[cfg(feature = "psa-crypto")]
mod convert_psa_aead_decrypt;
#[cfg(feature = "psa-crypto")]
mod convert_psa_cipher_encrypt;
#[cfg(feature = "psa-crypto")]
mod convert_psa_cipher_decrypt;
#[cfg(feature = "psa-crypto")]
mod convert_psa_generate_random;
#[cfg(feature = "psa-crypto")]
mod convert_psa_raw_key_agreement;
#[cfg(feature = "psa-crypto")]
mod convert_can_do_crypto;
#[cfg(feature = "psa-crypto")]
mod convert_attest_key;
#[cfg(feature = "psa-crypto")]
mod convert_prepare_key_attestation;

#[rustfmt::skip]
#[allow(unused_qualifications, missing_copy_implementations, clippy::pedantic, clippy::module_inception, clippy::upper_case_acronyms, clippy::enum_variant_names)]
mod generated_ops;

use crate::operations::{Convert, NativeOperation, NativeResult};
use crate::requests::{
    request::RequestBody, response::ResponseBody, BodyType, Opcode, ResponseStatus, Result,
};
#[cfg(feature = "psa-crypto")]
use generated_ops::attest_key as attest_key_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::can_do_crypto as can_do_crypto_proto;
use generated_ops::delete_client as delete_client_proto;
use generated_ops::list_authenticators as list_authenticators_proto;
use generated_ops::list_clients as list_clients_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::list_keys as list_keys_proto;
use generated_ops::list_opcodes as list_opcodes_proto;
use generated_ops::list_providers as list_providers_proto;
use generated_ops::ping as ping_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::prepare_key_attestation as prepare_key_attestation_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_aead_decrypt as psa_aead_decrypt_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_aead_encrypt as psa_aead_encrypt_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_asymmetric_decrypt as psa_asymmetric_decrypt_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_asymmetric_encrypt as psa_asymmetric_encrypt_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_cipher_decrypt as psa_cipher_decrypt_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_cipher_encrypt as psa_cipher_encrypt_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_destroy_key as psa_destroy_key_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_export_key as psa_export_key_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_export_public_key as psa_export_public_key_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_generate_key as psa_generate_key_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_generate_random as psa_generate_random_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_hash_compare as psa_hash_compare_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_hash_compute as psa_hash_compute_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_import_key as psa_import_key_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_raw_key_agreement as psa_raw_key_agreement_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_sign_hash as psa_sign_hash_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_sign_message as psa_sign_message_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_verify_hash as psa_verify_hash_proto;
#[cfg(feature = "psa-crypto")]
use generated_ops::psa_verify_message as psa_verify_message_proto;
use generated_ops::ClearProtoMessage;
use prost::Message;
use std::convert::TryInto;

macro_rules! wire_to_native {
    ($body:expr, $proto_type:ty) => {{
        let mut proto: $proto_type = Default::default();
        if proto.merge($body).is_err() {
            return Err(ResponseStatus::DeserializingBodyFailed);
        }
        proto.try_into()?
    }};
}

macro_rules! native_to_wire {
    ($native_msg:expr, $proto_type:ty) => {{
        let mut proto: $proto_type = $native_msg.try_into()?;
        let mut bytes = Vec::new();
        if proto.encode(&mut bytes).is_err() {
            proto.clear_message();
            return Err(ResponseStatus::SerializingBodyFailed);
        }
        proto.clear_message();
        bytes
    }};
}

/// Implementation for a converter between protobuf-encoded bodies and native
/// objects.
#[derive(Copy, Clone, Debug)]
pub struct ProtobufConverter;

impl Convert for ProtobufConverter {
    fn body_type(&self) -> BodyType {
        BodyType::Protobuf
    }

    fn body_to_operation(&self, body: RequestBody, opcode: Opcode) -> Result<NativeOperation> {
        match opcode {
            #[cfg(not(feature = "psa-crypto"))]
            Opcode::PsaGenerateKey
            | Opcode::PsaDestroyKey
            | Opcode::PsaSignHash
            | Opcode::PsaVerifyHash
            | Opcode::PsaImportKey
            | Opcode::PsaExportPublicKey
            | Opcode::PsaAsymmetricEncrypt
            | Opcode::PsaAsymmetricDecrypt
            | Opcode::PsaExportKey
            | Opcode::PsaGenerateRandom
            | Opcode::PsaHashCompute
            | Opcode::PsaHashCompare
            | Opcode::PsaAeadEncrypt
            | Opcode::PsaAeadDecrypt
            | Opcode::PsaRawKeyAgreement
            | Opcode::PsaCipherEncrypt
            | Opcode::PsaCipherDecrypt
            | Opcode::PsaSignMessage
            | Opcode::PsaVerifyMessage
            | Opcode::ListKeys
            | Opcode::AttestKey
            | Opcode::PrepareKeyAttestation
            | Opcode::CanDoCrypto => Err(ResponseStatus::OpcodeDoesNotExist),
            Opcode::ListProviders => Ok(NativeOperation::ListProviders(wire_to_native!(
                body.bytes(),
                list_providers_proto::Operation
            ))),
            Opcode::ListOpcodes => Ok(NativeOperation::ListOpcodes(wire_to_native!(
                body.bytes(),
                list_opcodes_proto::Operation
            ))),
            Opcode::ListAuthenticators => Ok(NativeOperation::ListAuthenticators(wire_to_native!(
                body.bytes(),
                list_authenticators_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::ListKeys => Ok(NativeOperation::ListKeys(wire_to_native!(
                body.bytes(),
                list_keys_proto::Operation
            ))),
            Opcode::ListClients => Ok(NativeOperation::ListClients(wire_to_native!(
                body.bytes(),
                list_clients_proto::Operation
            ))),
            Opcode::DeleteClient => Ok(NativeOperation::DeleteClient(wire_to_native!(
                body.bytes(),
                delete_client_proto::Operation
            ))),
            Opcode::Ping => Ok(NativeOperation::Ping(wire_to_native!(
                body.bytes(),
                ping_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaGenerateKey => Ok(NativeOperation::PsaGenerateKey(wire_to_native!(
                body.bytes(),
                psa_generate_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaImportKey => Ok(NativeOperation::PsaImportKey(wire_to_native!(
                body.bytes(),
                psa_import_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaExportPublicKey => Ok(NativeOperation::PsaExportPublicKey(wire_to_native!(
                body.bytes(),
                psa_export_public_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaExportKey => Ok(NativeOperation::PsaExportKey(wire_to_native!(
                body.bytes(),
                psa_export_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaDestroyKey => Ok(NativeOperation::PsaDestroyKey(wire_to_native!(
                body.bytes(),
                psa_destroy_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaSignHash => Ok(NativeOperation::PsaSignHash(wire_to_native!(
                body.bytes(),
                psa_sign_hash_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaVerifyHash => Ok(NativeOperation::PsaVerifyHash(wire_to_native!(
                body.bytes(),
                psa_verify_hash_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaSignMessage => Ok(NativeOperation::PsaSignMessage(wire_to_native!(
                body.bytes(),
                psa_sign_message_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaVerifyMessage => Ok(NativeOperation::PsaVerifyMessage(wire_to_native!(
                body.bytes(),
                psa_verify_message_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAsymmetricEncrypt => Ok(NativeOperation::PsaAsymmetricEncrypt(
                wire_to_native!(body.bytes(), psa_asymmetric_encrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAsymmetricDecrypt => Ok(NativeOperation::PsaAsymmetricDecrypt(
                wire_to_native!(body.bytes(), psa_asymmetric_decrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAeadEncrypt => Ok(NativeOperation::PsaAeadEncrypt(wire_to_native!(
                body.bytes(),
                psa_aead_encrypt_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAeadDecrypt => Ok(NativeOperation::PsaAeadDecrypt(wire_to_native!(
                body.bytes(),
                psa_aead_decrypt_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaCipherEncrypt => Ok(NativeOperation::PsaCipherEncrypt(wire_to_native!(
                body.bytes(),
                psa_cipher_encrypt_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaCipherDecrypt => Ok(NativeOperation::PsaCipherDecrypt(wire_to_native!(
                body.bytes(),
                psa_cipher_decrypt_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaGenerateRandom => Ok(NativeOperation::PsaGenerateRandom(wire_to_native!(
                body.bytes(),
                psa_generate_random_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaHashCompare => Ok(NativeOperation::PsaHashCompare(wire_to_native!(
                body.bytes(),
                psa_hash_compare_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaHashCompute => Ok(NativeOperation::PsaHashCompute(wire_to_native!(
                body.bytes(),
                psa_hash_compute_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaRawKeyAgreement => Ok(NativeOperation::PsaRawKeyAgreement(wire_to_native!(
                body.bytes(),
                psa_raw_key_agreement_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::CanDoCrypto => Ok(NativeOperation::CanDoCrypto(wire_to_native!(
                body.bytes(),
                can_do_crypto_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::AttestKey => Ok(NativeOperation::AttestKey(wire_to_native!(
                body.bytes(),
                attest_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PrepareKeyAttestation => Ok(NativeOperation::PrepareKeyAttestation(
                wire_to_native!(body.bytes(), prepare_key_attestation_proto::Operation),
            )),
        }
    }

    fn operation_to_body(&self, operation: NativeOperation) -> Result<RequestBody> {
        match operation {
            NativeOperation::ListProviders(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, list_providers_proto::Operation),
            )),
            NativeOperation::ListOpcodes(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, list_opcodes_proto::Operation),
            )),
            NativeOperation::ListAuthenticators(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, list_authenticators_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::ListKeys(operation) => Ok(RequestBody::from_bytes(native_to_wire!(
                operation,
                list_keys_proto::Operation
            ))),
            NativeOperation::ListClients(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, list_clients_proto::Operation),
            )),
            NativeOperation::DeleteClient(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, delete_client_proto::Operation),
            )),
            NativeOperation::Ping(operation) => Ok(RequestBody::from_bytes(native_to_wire!(
                operation,
                ping_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaGenerateKey(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_generate_key_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaImportKey(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_import_key_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaExportPublicKey(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_export_public_key_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaExportKey(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_export_key_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaDestroyKey(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_destroy_key_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaSignHash(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_sign_hash_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaVerifyHash(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_verify_hash_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaSignMessage(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_sign_message_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaVerifyMessage(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_verify_message_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAsymmetricEncrypt(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_asymmetric_encrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAsymmetricDecrypt(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_asymmetric_decrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAeadEncrypt(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_aead_encrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaAeadDecrypt(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_aead_decrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaCipherEncrypt(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_cipher_encrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaCipherDecrypt(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_cipher_decrypt_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaGenerateRandom(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_generate_random_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaHashCompare(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_hash_compare_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaHashCompute(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_hash_compute_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PsaRawKeyAgreement(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, psa_raw_key_agreement_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::CanDoCrypto(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, can_do_crypto_proto::Operation),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::AttestKey(operation) => Ok(RequestBody::from_bytes(native_to_wire!(
                operation,
                attest_key_proto::Operation
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeOperation::PrepareKeyAttestation(operation) => Ok(RequestBody::from_bytes(
                native_to_wire!(operation, prepare_key_attestation_proto::Operation),
            )),
        }
    }

    fn body_to_result(&self, body: ResponseBody, opcode: Opcode) -> Result<NativeResult> {
        match opcode {
            #[cfg(not(feature = "psa-crypto"))]
            Opcode::PsaGenerateKey
            | Opcode::PsaDestroyKey
            | Opcode::PsaSignHash
            | Opcode::PsaVerifyHash
            | Opcode::PsaImportKey
            | Opcode::PsaExportPublicKey
            | Opcode::PsaAsymmetricEncrypt
            | Opcode::PsaAsymmetricDecrypt
            | Opcode::PsaExportKey
            | Opcode::PsaGenerateRandom
            | Opcode::PsaHashCompute
            | Opcode::PsaHashCompare
            | Opcode::PsaAeadEncrypt
            | Opcode::PsaAeadDecrypt
            | Opcode::PsaRawKeyAgreement
            | Opcode::PsaCipherEncrypt
            | Opcode::PsaCipherDecrypt
            | Opcode::PsaSignMessage
            | Opcode::PsaVerifyMessage
            | Opcode::ListKeys
            | Opcode::AttestKey
            | Opcode::PrepareKeyAttestation
            | Opcode::CanDoCrypto => Err(ResponseStatus::OpcodeDoesNotExist),
            Opcode::ListProviders => Ok(NativeResult::ListProviders(wire_to_native!(
                body.bytes(),
                list_providers_proto::Result
            ))),
            Opcode::ListOpcodes => Ok(NativeResult::ListOpcodes(wire_to_native!(
                body.bytes(),
                list_opcodes_proto::Result
            ))),
            Opcode::ListAuthenticators => Ok(NativeResult::ListAuthenticators(wire_to_native!(
                body.bytes(),
                list_authenticators_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::ListKeys => Ok(NativeResult::ListKeys(wire_to_native!(
                body.bytes(),
                list_keys_proto::Result
            ))),
            Opcode::ListClients => Ok(NativeResult::ListClients(wire_to_native!(
                body.bytes(),
                list_clients_proto::Result
            ))),
            Opcode::DeleteClient => Ok(NativeResult::DeleteClient(wire_to_native!(
                body.bytes(),
                delete_client_proto::Result
            ))),
            Opcode::Ping => Ok(NativeResult::Ping(wire_to_native!(
                body.bytes(),
                ping_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaGenerateKey => Ok(NativeResult::PsaGenerateKey(wire_to_native!(
                body.bytes(),
                psa_generate_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaImportKey => Ok(NativeResult::PsaImportKey(wire_to_native!(
                body.bytes(),
                psa_import_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaExportPublicKey => Ok(NativeResult::PsaExportPublicKey(wire_to_native!(
                body.bytes(),
                psa_export_public_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaExportKey => Ok(NativeResult::PsaExportKey(wire_to_native!(
                body.bytes(),
                psa_export_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaDestroyKey => Ok(NativeResult::PsaDestroyKey(wire_to_native!(
                body.bytes(),
                psa_destroy_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaSignHash => Ok(NativeResult::PsaSignHash(wire_to_native!(
                body.bytes(),
                psa_sign_hash_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaVerifyHash => Ok(NativeResult::PsaVerifyHash(wire_to_native!(
                body.bytes(),
                psa_verify_hash_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaSignMessage => Ok(NativeResult::PsaSignMessage(wire_to_native!(
                body.bytes(),
                psa_sign_message_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaVerifyMessage => Ok(NativeResult::PsaVerifyMessage(wire_to_native!(
                body.bytes(),
                psa_verify_message_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAsymmetricEncrypt => Ok(NativeResult::PsaAsymmetricEncrypt(
                wire_to_native!(body.bytes(), psa_asymmetric_encrypt_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAsymmetricDecrypt => Ok(NativeResult::PsaAsymmetricDecrypt(
                wire_to_native!(body.bytes(), psa_asymmetric_decrypt_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAeadEncrypt => Ok(NativeResult::PsaAeadEncrypt(wire_to_native!(
                body.bytes(),
                psa_aead_encrypt_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaAeadDecrypt => Ok(NativeResult::PsaAeadDecrypt(wire_to_native!(
                body.bytes(),
                psa_aead_decrypt_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaCipherEncrypt => Ok(NativeResult::PsaCipherEncrypt(wire_to_native!(
                body.bytes(),
                psa_cipher_encrypt_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaCipherDecrypt => Ok(NativeResult::PsaCipherDecrypt(wire_to_native!(
                body.bytes(),
                psa_cipher_decrypt_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaGenerateRandom => Ok(NativeResult::PsaGenerateRandom(wire_to_native!(
                body.bytes(),
                psa_generate_random_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaHashCompare => Ok(NativeResult::PsaHashCompare(wire_to_native!(
                body.bytes(),
                psa_hash_compare_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaHashCompute => Ok(NativeResult::PsaHashCompute(wire_to_native!(
                body.bytes(),
                psa_hash_compute_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PsaRawKeyAgreement => Ok(NativeResult::PsaRawKeyAgreement(wire_to_native!(
                body.bytes(),
                psa_raw_key_agreement_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::CanDoCrypto => Ok(NativeResult::CanDoCrypto(wire_to_native!(
                body.bytes(),
                can_do_crypto_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::AttestKey => Ok(NativeResult::AttestKey(wire_to_native!(
                body.bytes(),
                attest_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            Opcode::PrepareKeyAttestation => Ok(NativeResult::PrepareKeyAttestation(
                wire_to_native!(body.bytes(), prepare_key_attestation_proto::Result),
            )),
        }
    }

    fn result_to_body(&self, result: NativeResult) -> Result<ResponseBody> {
        match result {
            NativeResult::ListProviders(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                list_providers_proto::Result
            ))),
            NativeResult::ListOpcodes(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                list_opcodes_proto::Result
            ))),
            NativeResult::ListAuthenticators(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, list_authenticators_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::ListKeys(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                list_keys_proto::Result
            ))),
            NativeResult::ListClients(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                list_clients_proto::Result
            ))),
            NativeResult::DeleteClient(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                delete_client_proto::Result
            ))),
            NativeResult::Ping(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                ping_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaGenerateKey(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_generate_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaImportKey(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_import_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaExportPublicKey(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_export_public_key_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaExportKey(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_export_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaDestroyKey(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_destroy_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaSignHash(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_sign_hash_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaVerifyHash(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_verify_hash_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaSignMessage(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_sign_message_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaVerifyMessage(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_verify_message_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAsymmetricEncrypt(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_asymmetric_encrypt_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAsymmetricDecrypt(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_asymmetric_decrypt_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAeadEncrypt(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_aead_encrypt_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaAeadDecrypt(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_aead_decrypt_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaCipherEncrypt(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_cipher_encrypt_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaCipherDecrypt(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_cipher_decrypt_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaGenerateRandom(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_generate_random_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaHashCompare(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_hash_compare_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaHashCompute(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                psa_hash_compute_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PsaRawKeyAgreement(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, psa_raw_key_agreement_proto::Result),
            )),
            #[cfg(feature = "psa-crypto")]
            NativeResult::CanDoCrypto(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                can_do_crypto_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::AttestKey(result) => Ok(ResponseBody::from_bytes(native_to_wire!(
                result,
                attest_key_proto::Result
            ))),
            #[cfg(feature = "psa-crypto")]
            NativeResult::PrepareKeyAttestation(result) => Ok(ResponseBody::from_bytes(
                native_to_wire!(result, prepare_key_attestation_proto::Result),
            )),
        }
    }
}
