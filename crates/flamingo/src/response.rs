//! The Verifier response (WIP-201 §4.5.1).
//!
//! Each response is a deterministic CBOR map carrying one of three variants, padded to
//! [`PADDED_RESPONSE_BYTES`] before encryption so the ciphertext reveals neither the outcome nor
//! the `debug_report` size.

use std::fmt;

use world_id_primitives::cbor::{self, CborError, Fields, Value};

use crate::{FlamingoToken, MAX_DEBUG_REPORT, TokenError, VerifierErrorCode};

/// Fixed byte length of a padded response plaintext (`MAX_DEBUG_REPORT` + 16 KiB headroom).
pub const PADDED_RESPONSE_BYTES: usize = MAX_DEBUG_REPORT + 16_384;

/// Byte length of the big-endian `uint32` length prefix in a padded response.
const LENGTH_PREFIX_BYTES: usize = size_of::<u32>();

/// Why a response could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResponseError {
    /// The bytes are not the canonical encoding of a response or its padding.
    #[error("malformed response")]
    Malformed,
    /// A field or the encoded response exceeds WIP-201's bounds.
    #[error("{0} out of bounds")]
    OutOfBounds(&'static str),
    /// The Flamingo Token could not be encoded or decoded.
    #[error(transparent)]
    Token(#[from] TokenError),
}

/// The response the Verifier seals to the Authenticator's `response_key` (WIP-201 §4.5.1).
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// The Engine returned `Pass`.
    Success {
        /// The signed Flamingo Token.
        token: Box<FlamingoToken>,
        /// The latest Nitro `COSE_Sign1` attestation of the token signing key.
        signing_key_attestation: Vec<u8>,
        /// Optional Engine-defined debugging bytes; omitted on the wire when `None`.
        debug_report: Option<Vec<u8>>,
    },
    /// The Verifier refused the request before calling the Engine.
    VerifierError(VerifierErrorCode),
    /// The Engine ran and did not pass.
    EngineError {
        /// A code listed in the release manifest's `errors`, or [`crate::ENGINE_TIMEOUT`] /
        /// [`crate::UNLISTED_ERROR`].
        code: u16,
        /// Optional Engine-defined debugging bytes; omitted on the wire when `None`.
        debug_report: Option<Vec<u8>>,
    },
}

/// Omits `debug_report` bytes, which may describe the user's biometrics.
impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success {
                token,
                signing_key_attestation,
                debug_report,
            } => f
                .debug_struct("Success")
                .field("token", token)
                .field(
                    "signing_key_attestation_len",
                    &signing_key_attestation.len(),
                )
                .field("has_debug_report", &debug_report.is_some())
                .finish(),
            Self::VerifierError(code) => f.debug_tuple("VerifierError").field(code).finish(),
            Self::EngineError { code, debug_report } => f
                .debug_struct("EngineError")
                .field("code", code)
                .field("has_debug_report", &debug_report.is_some())
                .finish(),
        }
    }
}

impl Response {
    /// The canonical CBOR encoding, after checking the bounds.
    ///
    /// # Errors
    /// Fails if `debug_report` exceeds [`MAX_DEBUG_REPORT`] or the token fails to encode.
    pub fn encode(&self) -> Result<Vec<u8>, ResponseError> {
        self.validate()?;
        Ok(cbor::encode(&self.to_value()?))
    }

    /// Decodes a canonical CBOR response and checks its bounds.
    ///
    /// # Errors
    /// Fails for any non-canonical encoding, unknown variant or field, invalid token, or
    /// `debug_report` exceeding [`MAX_DEBUG_REPORT`].
    pub fn decode(bytes: &[u8]) -> Result<Self, ResponseError> {
        let mut fields = Fields::of(cbor::decode(bytes, "response")?, "response")?;
        let response = Self::decode_fields(&mut fields)?;
        fields.finish()?;
        if cbor::encode(&response.to_value()?) != bytes {
            return Err(ResponseError::Malformed);
        }
        response.validate()?;
        Ok(response)
    }

    /// Encodes and pads the response to [`PADDED_RESPONSE_BYTES`] as
    /// `u32_be(len) || response || 0x00…` (WIP-201 §4.5.1).
    ///
    /// # Errors
    /// Fails if encoding fails or `4 + encoded.len()` exceeds [`PADDED_RESPONSE_BYTES`].
    pub fn encode_padded(&self) -> Result<Vec<u8>, ResponseError> {
        let encoded = self.encode()?;
        let len =
            u32::try_from(encoded.len()).map_err(|_| ResponseError::OutOfBounds("response"))?;
        if LENGTH_PREFIX_BYTES + encoded.len() > PADDED_RESPONSE_BYTES {
            return Err(ResponseError::OutOfBounds("response"));
        }
        let mut padded = vec![0u8; PADDED_RESPONSE_BYTES];
        padded[..LENGTH_PREFIX_BYTES].copy_from_slice(&len.to_be_bytes());
        padded[LENGTH_PREFIX_BYTES..LENGTH_PREFIX_BYTES + encoded.len()].copy_from_slice(&encoded);
        Ok(padded)
    }

    /// Unpads a [`PADDED_RESPONSE_BYTES`] plaintext and decodes the response.
    ///
    /// # Errors
    /// Fails if the slice is not [`PADDED_RESPONSE_BYTES`] bytes long, the length prefix is out
    /// of range, any padding byte is nonzero, or the inner CBOR response is invalid.
    pub fn decode_padded(bytes: &[u8]) -> Result<Self, ResponseError> {
        if bytes.len() != PADDED_RESPONSE_BYTES {
            return Err(ResponseError::Malformed);
        }
        let Some((prefix, rest)) = bytes.split_first_chunk::<LENGTH_PREFIX_BYTES>() else {
            return Err(ResponseError::Malformed);
        };
        let len =
            usize::try_from(u32::from_be_bytes(*prefix)).map_err(|_| ResponseError::Malformed)?;
        let (encoded, padding) = rest.split_at_checked(len).ok_or(ResponseError::Malformed)?;
        if padding.iter().any(|&b| b != 0) {
            return Err(ResponseError::Malformed);
        }
        Self::decode(encoded)
    }

    fn decode_fields(fields: &mut Fields) -> Result<Self, ResponseError> {
        if let Some(token) = fields.optional("token") {
            let token_bytes = token.into_bytes().map_err(|_| ResponseError::Malformed)?;
            let token = Box::new(FlamingoToken::from_cwt(&token_bytes)?);
            let debug_report = optional_bytes(fields, "debug_report")?;
            let signing_key_attestation = fields.byte_string("signing_key_attestation")?;
            Ok(Self::Success {
                token,
                signing_key_attestation,
                debug_report,
            })
        } else if let Some(code) = fields.optional("verifier_error") {
            let code = code
                .as_integer()
                .and_then(|i| u16::try_from(i).ok())
                .and_then(VerifierErrorCode::from_code)
                .ok_or(ResponseError::Malformed)?;
            Ok(Self::VerifierError(code))
        } else {
            let debug_report = optional_bytes(fields, "debug_report")?;
            let code = fields.uint("engine_error")?;
            Ok(Self::EngineError { code, debug_report })
        }
    }

    fn to_value(&self) -> Result<Value, ResponseError> {
        let entries = match self {
            Self::Success {
                token,
                signing_key_attestation,
                debug_report,
            } => {
                let mut fields = vec![
                    ("token", Value::Bytes(token.to_cwt()?)),
                    (
                        "signing_key_attestation",
                        Value::Bytes(signing_key_attestation.clone()),
                    ),
                ];
                if let Some(report) = debug_report {
                    fields.push(("debug_report", Value::Bytes(report.clone())));
                }
                fields
            }
            Self::VerifierError(code) => {
                vec![("verifier_error", Value::Integer(code.code().into()))]
            }
            Self::EngineError { code, debug_report } => {
                let mut fields = vec![("engine_error", Value::Integer((*code).into()))];
                if let Some(report) = debug_report {
                    fields.push(("debug_report", Value::Bytes(report.clone())));
                }
                fields
            }
        };
        Ok(map(entries))
    }

    const fn validate(&self) -> Result<(), ResponseError> {
        let debug_report = match self {
            Self::Success { debug_report, .. } | Self::EngineError { debug_report, .. } => {
                debug_report.as_ref()
            }
            Self::VerifierError(_) => None,
        };
        if let Some(report) = debug_report
            && report.len() > MAX_DEBUG_REPORT
        {
            return Err(ResponseError::OutOfBounds("debug_report"));
        }
        Ok(())
    }
}

fn optional_bytes(fields: &mut Fields, key: &str) -> Result<Option<Vec<u8>>, ResponseError> {
    fields
        .optional(key)
        .map(|value| value.into_bytes().map_err(|_| ResponseError::Malformed))
        .transpose()
}

/// A deterministic CBOR map with text keys.
fn map(entries: Vec<(&str, Value)>) -> Value {
    cbor::map(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

impl From<CborError> for ResponseError {
    fn from(_: CborError) -> Self {
        Self::Malformed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ENGINE_TIMEOUT, UNLISTED_ERROR};

    // WIP-201 Appendix A1, "With an AAT".
    const CWT_WITH_AAT: &str = "84582aa2013a00010000045820f2d46cc6aa89d38add66256beb34e089ebd1e33951c5085b3c228ed5dd8f1c12a05901d1af190109782168747470733a2f2f776f726c642e6f72672f6561742f666c616d696e676f2f76313a00015f8f582024fd129204ff263484224657d234fd2eb3438b02900efdc8d1afb07a81064b033a00015f905820010cff8544f0007179c076ddb49de551bd5743797bfe05cb3b26f55c696f507b3a00015f91582000000000000000000000000000000000000000000000000000000000000000003a00015f92582000000000000000000000000000000000000000000000000000000000000000003a00015f93582000000000000000000000000000000000000000000000000000000000001d6bb63a00015f945820000000000000000000000000000000000000000000000000000000000000002a3a00015f95582014b904063236db16ecda3a3fa9aaa42b3f605706baa2fdb25afeab8df8f252d83a00015f961b00a30000000001023a00015f97013a00015f981a6a4d39f03a00015f9958202b49b93c935ad8a73f73791c5dd98c685131d306ec61d7903fc046a5745bd4483a00015f9a58201ed281544d1f50f69387ef3f3d6d24f0001f0a42f8740b5f5e86a70e4b2198a83a00015f9b582000000000000000000000000000000000000000000000000000000000000000003a00015f9c02584076482b623b173e4a77281ac55e3677c6710d725cb3c33b4f113f824402816d8587d6502663fddf8c58bdd0c3f6e360849bb8bf2529b01e0095a5709339c7da05";

    // WIP-201 Appendix A1, "Response".
    const VERIFIER_ERROR: &str = "a16e76657269666965725f6572726f7202";
    const ENGINE_ERROR: &str =
        "a26c64656275675f7265706f7274476e6f20666163656c656e67696e655f6572726f7201";
    const SUCCESS: &str = concat!(
        "a265746f6b656e590244",
        "84582aa2013a00010000045820f2d46cc6aa89d38add66256beb34e089ebd1e33951c5085b3c228ed5dd8f1c12a05901d1af190109782168747470733a2f2f776f726c642e6f72672f6561742f666c616d696e676f2f76313a00015f8f582024fd129204ff263484224657d234fd2eb3438b02900efdc8d1afb07a81064b033a00015f905820010cff8544f0007179c076ddb49de551bd5743797bfe05cb3b26f55c696f507b3a00015f91582000000000000000000000000000000000000000000000000000000000000000003a00015f92582000000000000000000000000000000000000000000000000000000000000000003a00015f93582000000000000000000000000000000000000000000000000000000000001d6bb63a00015f945820000000000000000000000000000000000000000000000000000000000000002a3a00015f95582014b904063236db16ecda3a3fa9aaa42b3f605706baa2fdb25afeab8df8f252d83a00015f961b00a30000000001023a00015f97013a00015f981a6a4d39f03a00015f9958202b49b93c935ad8a73f73791c5dd98c685131d306ec61d7903fc046a5745bd4483a00015f9a58201ed281544d1f50f69387ef3f3d6d24f0001f0a42f8740b5f5e86a70e4b2198a83a00015f9b582000000000000000000000000000000000000000000000000000000000000000003a00015f9c02584076482b623b173e4a77281ac55e3677c6710d725cb3c33b4f113f824402816d8587d6502663fddf8c58bdd0c3f6e360849bb8bf2529b01e0095a5709339c7da05",
        "777369676e696e675f6b65795f6174746573746174696f6e4401020304"
    );

    fn token() -> FlamingoToken {
        FlamingoToken::from_cwt(&hex::decode(CWT_WITH_AAT).unwrap()).unwrap()
    }

    fn success(debug_report: Option<Vec<u8>>) -> Response {
        Response::Success {
            token: Box::new(token()),
            signing_key_attestation: vec![0x01, 0x02, 0x03, 0x04],
            debug_report,
        }
    }

    #[test]
    fn responses_match_the_vectors() {
        for (response, expected) in [
            (success(None), SUCCESS),
            (
                Response::VerifierError(VerifierErrorCode::Expired),
                VERIFIER_ERROR,
            ),
            (
                Response::EngineError {
                    code: 0x0001,
                    debug_report: Some(b"no face".to_vec()),
                },
                ENGINE_ERROR,
            ),
        ] {
            let encoded = response.encode().unwrap();
            assert_eq!(hex::encode(&encoded), expected);
            assert_eq!(Response::decode(&encoded), Ok(response));
        }
    }

    #[test]
    fn vectors_match_the_spec() {
        let spec = include_str!("../../../docs/WIPs/wip-201.md");
        for vector in [
            format!("success        = {SUCCESS}"),
            format!("verifier_error = {VERIFIER_ERROR}"),
            format!("engine_error   = {ENGINE_ERROR}"),
        ] {
            assert!(
                spec.contains(&vector),
                "WIP-201 Appendix A1 lacks `{vector}`"
            );
        }
    }

    #[test]
    fn responses_round_trip() {
        let cases = [
            success(None),
            success(Some(b"ok".to_vec())),
            success(Some(vec![0xaa; MAX_DEBUG_REPORT])),
            Response::VerifierError(VerifierErrorCode::MalformedRequest),
            Response::VerifierError(VerifierErrorCode::Expired),
            Response::VerifierError(VerifierErrorCode::Replay),
            Response::VerifierError(VerifierErrorCode::BillingNullifierRequired),
            Response::VerifierError(VerifierErrorCode::BillingUnregistered),
            Response::EngineError {
                code: ENGINE_TIMEOUT,
                debug_report: None,
            },
            Response::EngineError {
                code: 0x0001,
                debug_report: Some(b"no face".to_vec()),
            },
            Response::EngineError {
                code: UNLISTED_ERROR,
                debug_report: Some(vec![0xbb; MAX_DEBUG_REPORT]),
            },
        ];
        for response in cases {
            let encoded = response.encode().unwrap();
            assert_eq!(Response::decode(&encoded), Ok(response.clone()));

            let padded = response.encode_padded().unwrap();
            assert_eq!(padded.len(), PADDED_RESPONSE_BYTES);
            assert_eq!(Response::decode_padded(&padded), Ok(response));
        }
    }

    #[test]
    fn rejects_oversized_debug_report() {
        let oversized = vec![0x11; MAX_DEBUG_REPORT + 1];
        for response in [
            success(Some(oversized.clone())),
            Response::EngineError {
                code: 0x0001,
                debug_report: Some(oversized),
            },
        ] {
            assert_eq!(
                response.encode(),
                Err(ResponseError::OutOfBounds("debug_report"))
            );
            let raw = cbor::encode(&response.to_value().unwrap());
            assert_eq!(
                Response::decode(&raw),
                Err(ResponseError::OutOfBounds("debug_report"))
            );
        }
    }

    #[test]
    fn rejects_oversized_padded_response() {
        let huge = Response::Success {
            token: Box::new(token()),
            signing_key_attestation: vec![0x01; PADDED_RESPONSE_BYTES],
            debug_report: None,
        };
        assert_eq!(
            huge.encode_padded(),
            Err(ResponseError::OutOfBounds("response"))
        );
    }

    #[test]
    fn rejects_malformed_padding() {
        let valid = Response::VerifierError(VerifierErrorCode::Expired)
            .encode_padded()
            .unwrap();

        // Wrong total size.
        assert_eq!(
            Response::decode_padded(&valid[..PADDED_RESPONSE_BYTES - 1]),
            Err(ResponseError::Malformed)
        );
        let mut too_long = valid.clone();
        too_long.push(0);
        assert_eq!(
            Response::decode_padded(&too_long),
            Err(ResponseError::Malformed)
        );

        // Nonzero padding byte.
        let mut nonzero_pad = valid.clone();
        *nonzero_pad.last_mut().unwrap() = 1;
        assert_eq!(
            Response::decode_padded(&nonzero_pad),
            Err(ResponseError::Malformed)
        );

        // Length prefix beyond the buffer.
        let mut bad_len = valid.clone();
        bad_len[..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            Response::decode_padded(&bad_len),
            Err(ResponseError::Malformed)
        );

        // Length prefix shorter than the CBOR item.
        let mut truncated = valid;
        truncated[..4].copy_from_slice(&2u32.to_be_bytes());
        assert_eq!(
            Response::decode_padded(&truncated),
            Err(ResponseError::Malformed)
        );
    }

    /// Re-encodes a canonical map with its entries reversed.
    fn reversed(bytes: &[u8]) -> Vec<u8> {
        let mut value = cbor::decode(bytes, "test").unwrap();
        if let Value::Map(entries) = &mut value {
            entries.reverse();
        }
        cbor::encode(&value)
    }

    #[test]
    fn rejects_malformed_and_non_canonical_responses() {
        let ok = success(Some(b"ok".to_vec())).encode().unwrap();
        let engine = Response::EngineError {
            code: 0x0001,
            debug_report: Some(b"no face".to_vec()),
        }
        .encode()
        .unwrap();
        let mut trailing = Response::VerifierError(VerifierErrorCode::Expired)
            .encode()
            .unwrap();
        trailing.push(0x00);

        let malformed_cases = [
            // Empty map.
            cbor::encode(&Value::Map(vec![])),
            // Reversed key order.
            reversed(&ok),
            reversed(&engine),
            // Trailing bytes.
            trailing,
            // Unknown verifier_error codes.
            cbor::encode(&map(vec![("verifier_error", Value::Integer(0.into()))])),
            cbor::encode(&map(vec![("verifier_error", Value::Integer(6.into()))])),
            cbor::encode(&map(vec![(
                "verifier_error",
                Value::Integer(0xFFFF.into()),
            )])),
            // engine_error out of u16 range.
            cbor::encode(&map(vec![("engine_error", Value::Integer(65_536.into()))])),
            // Mixed variants.
            cbor::encode(&map(vec![
                ("verifier_error", Value::Integer(1.into())),
                ("engine_error", Value::Integer(1.into())),
            ])),
            cbor::encode(&map(vec![
                ("verifier_error", Value::Integer(1.into())),
                ("debug_report", Value::Bytes(b"not allowed".to_vec())),
            ])),
            // Null debug_report instead of omitted.
            cbor::encode(&map(vec![
                ("engine_error", Value::Integer(1.into())),
                ("debug_report", Value::Null),
            ])),
            // Extra field.
            cbor::encode(&map(vec![
                ("verifier_error", Value::Integer(1.into())),
                ("extra", Value::Integer(1.into())),
            ])),
            // Non-canonical integer (1 encoded with 1-byte argument instead of tiny uint).
            hex::decode("a16c656e67696e655f6572726f721801").unwrap(),
        ];
        for bytes in malformed_cases {
            assert_eq!(Response::decode(&bytes), Err(ResponseError::Malformed));
        }

        // Invalid token CWT inside Success surfaces as TokenError.
        let bad_token = cbor::encode(&map(vec![
            ("token", Value::Bytes(vec![0x01, 0x02])),
            ("signing_key_attestation", Value::Bytes(vec![0x01])),
        ]));
        assert!(matches!(
            Response::decode(&bad_token),
            Err(ResponseError::Token(_))
        ));
    }

    #[test]
    fn debug_omits_debug_report_bytes() {
        let secret = "sensitive-biometric-detail";
        for response in [
            success(Some(secret.as_bytes().to_vec())),
            Response::EngineError {
                code: 0x0001,
                debug_report: Some(secret.as_bytes().to_vec()),
            },
        ] {
            let formatted = format!("{response:?}");
            assert!(!formatted.contains(secret));
            assert!(formatted.contains("has_debug_report: true"));
        }
    }
}
