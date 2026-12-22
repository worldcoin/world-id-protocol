//! The RP-authorized OPRF query every RP route decodes its request into.

use alloy::primitives::Signature;
use taceo_oprf::types::{OprfKeyId, api::OprfRequest};
use world_id_primitives::{
    FieldElement, OprfPrefix, OprfPrefixedFieldElement as _,
    billing::BillingContext,
    oprf::{
        NullifierOprfRequestAuthV1, RpAuth, RpOprfRequestAuthV2, RpQuery, RpSignatureVerification,
        SessionSignedAction,
    },
    rp::RpId,
};

use crate::auth::{
    nonce_history::NonceScope,
    query_proof::{QueryProof, QueryPublicInputs},
    rp_module::{RpModuleError, RpModuleKind},
};

/// Decodes a V1 request sent to the `route` module.
pub(super) fn decode_v1(
    route: RpModuleKind,
    request: &OprfRequest<NullifierOprfRequestAuthV1>,
) -> Result<RpRequest<'_>, RpModuleError> {
    let auth = &request.auth;
    let action = FieldElement::from(auth.action);
    let kind = match route {
        RpModuleKind::Uniqueness => uniqueness_route_kind(action, auth.rp_signature_verification),
        RpModuleKind::Session => session_route_kind(action, auth.rp_signature_verification),
    }?;
    Ok(RpRequest {
        rp_id: auth.rp_id,
        action,
        nonce: FieldElement::from(auth.nonce),
        merkle_root: FieldElement::from(auth.merkle_root),
        created_at: auth.created_at,
        expires_at: auth.expires_at,
        kind,
        credentials: RpCredentials {
            signature: auth.signature,
            wip101_data: auth.wip101_data.as_deref(),
        },
        proof: QueryProof::Groth16(&auth.proof),
        blinded_query: request.blinded_query,
    })
}

/// The uniqueness module serves uniqueness queries and, marked by their verification data,
/// billing queries.
fn uniqueness_route_kind(
    action: FieldElement,
    verification: Option<RpSignatureVerification>,
) -> Result<RpQueryKind, RpModuleError> {
    match verification {
        None => uniqueness_kind(action),
        Some(RpSignatureVerification::Billing {
            action: signed_action,
            scope,
        }) => Ok(RpQueryKind::Billing {
            signed_action,
            scope,
        }),
        Some(_) => Err(RpModuleError::InvalidRpSignatureVerification {
            context: "only billing verification data is allowed on the uniqueness module",
        }),
    }
}

fn session_route_kind(
    action: FieldElement,
    verification: Option<RpSignatureVerification>,
) -> Result<RpQueryKind, RpModuleError> {
    if let Some(RpSignatureVerification::Billing { .. }) = verification
        && action.has_prefix(OprfPrefix::SessionOprfSeed)
    {
        return Err(RpModuleError::InvalidRpSignatureVerification {
            context: "billing verification data is only allowed on billing queries",
        });
    }
    session_kind(action, verification.map(SignedAction::from))
}

/// Decodes a V2 request, which says itself what it is for.
pub(super) fn decode_v2(
    request: &OprfRequest<RpOprfRequestAuthV2>,
) -> Result<RpRequest<'_>, RpModuleError> {
    let auth = &request.auth;
    let action = FieldElement::from(auth.action);
    let kind = match auth.query {
        RpQuery::Uniqueness => uniqueness_kind(action),
        RpQuery::Session { signed_action } => {
            session_kind(action, signed_action.map(SignedAction::from))
        }
        RpQuery::Billing {
            signed_action,
            scope,
        } => Ok(RpQueryKind::Billing {
            signed_action,
            scope,
        }),
    }?;
    Ok(RpRequest {
        rp_id: auth.rp_id,
        action,
        nonce: FieldElement::from(auth.nonce),
        merkle_root: FieldElement::from(auth.merkle_root),
        created_at: auth.created_at,
        expires_at: auth.expires_at,
        kind,
        credentials: RpCredentials::from(&auth.rp_auth),
        proof: QueryProof::ProveKit(&auth.proof),
        blinded_query: request.blinded_query,
    })
}

fn uniqueness_kind(action: FieldElement) -> Result<RpQueryKind, RpModuleError> {
    if action.has_prefix(OprfPrefix::Uniqueness) {
        Ok(RpQueryKind::Uniqueness)
    } else {
        Err(RpModuleError::InvalidActionUniqueness { action })
    }
}

/// The kind of a session query for `action`: a seed query (MSB `0x01`), which may carry the
/// action the RP signed, or a session action query (MSB `0x02`), which may not.
fn session_kind(
    action: FieldElement,
    signed_action: Option<SignedAction>,
) -> Result<RpQueryKind, RpModuleError> {
    if action.has_prefix(OprfPrefix::SessionOprfSeed) {
        match signed_action {
            Some(signed) if !signed.action.has_prefix(signed.required_prefix) => {
                Err(RpModuleError::InvalidRpSignatureVerification {
                    context: "signed action MSB does not match its kind (0x00 uniqueness, 0x03 embedding similarity)",
                })
            }
            signed_action => Ok(RpQueryKind::SessionSeed {
                signed_action: signed_action.map(|signed| signed.action),
            }),
        }
    } else if action.has_prefix(OprfPrefix::SessionAction) {
        if signed_action.is_some() {
            return Err(RpModuleError::InvalidRpSignatureVerification {
                context: "only allowed on session-seed queries",
            });
        }
        Ok(RpQueryKind::SessionAction)
    } else {
        Err(RpModuleError::InvalidActionSession { action })
    }
}

/// The action a session query says the RP signed, and the prefix an action of its declared kind
/// carries.
struct SignedAction {
    action: FieldElement,
    required_prefix: OprfPrefix,
}

impl From<RpSignatureVerification> for SignedAction {
    fn from(verification: RpSignatureVerification) -> Self {
        Self {
            action: verification.action(),
            required_prefix: verification.prefix(),
        }
    }
}

impl From<SessionSignedAction> for SignedAction {
    fn from(signed_action: SessionSignedAction) -> Self {
        let (action, required_prefix) = match signed_action {
            SessionSignedAction::Uniqueness(action) => (action, OprfPrefix::Uniqueness),
            SessionSignedAction::EmbeddingSimilarity(action) => {
                (action, OprfPrefix::EmbeddingSimilarity)
            }
        };
        Self {
            action,
            required_prefix,
        }
    }
}

/// One RP-authorized OPRF query, decoded and checked from the auth of any RP route.
pub(super) struct RpRequest<'a> {
    pub(super) rp_id: RpId,
    /// The OPRF action, a public input of the query proof, even when another action was signed.
    pub(super) action: FieldElement,
    pub(super) nonce: FieldElement,
    pub(super) merkle_root: FieldElement,
    pub(super) created_at: u64,
    pub(super) expires_at: u64,
    pub(super) kind: RpQueryKind,
    pub(super) credentials: RpCredentials<'a>,
    pub(super) proof: QueryProof<'a>,
    pub(super) blinded_query: ark_babyjubjub::EdwardsAffine,
}

impl RpRequest<'_> {
    /// The public inputs of the query proof, for a query to the RP's `oprf_key_id`.
    pub(super) fn public_inputs(&self, oprf_key_id: OprfKeyId) -> QueryPublicInputs {
        QueryPublicInputs {
            blinded_query: self.blinded_query,
            merkle_root: *self.merkle_root,
            oprf_key_id,
            action: *self.action,
            nonce: *self.nonce,
        }
    }

    /// The action the signature of an EOA-backed RP covers, if it covers one.
    pub(super) const fn eoa_signed_action(&self) -> Option<FieldElement> {
        match self.kind {
            RpQueryKind::Uniqueness => Some(self.action),
            kind => kind.signed_action(),
        }
    }
}

/// A query kind whose action prefixes are already checked. A billing query's are checked with
/// the rest of its billing data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RpQueryKind {
    /// The action carries MSB `0x00` and is the one the RP signed.
    Uniqueness,
    /// The action carries MSB `0x01`. `signed_action` is the uniqueness (MSB `0x00`) or embedding
    /// similarity (MSB `0x03`) action of the RP request the session is created with.
    SessionSeed { signed_action: Option<FieldElement> },
    /// The action carries MSB `0x02`. The RP signed no action.
    SessionAction,
    /// The action is the `billingAction` of `scope`, which the RP did not sign.
    Billing {
        signed_action: FieldElement,
        scope: BillingContext,
    },
}

impl RpQueryKind {
    /// The scope the query consumes its nonce in.
    pub(super) const fn nonce_scope(&self) -> NonceScope {
        match self {
            Self::Uniqueness => NonceScope::Uniqueness,
            Self::SessionSeed { .. } => NonceScope::SessionOprfSeed,
            Self::SessionAction => NonceScope::SessionAction,
            Self::Billing { .. } => NonceScope::Billing,
        }
    }

    /// The action the RP signed in place of the query's own. A WIP-101 contract is asked about
    /// the query's action, so it cannot authorize a query that has one.
    pub(super) const fn signed_action(&self) -> Option<FieldElement> {
        match *self {
            Self::Uniqueness | Self::SessionAction => None,
            Self::SessionSeed { signed_action } => signed_action,
            Self::Billing { signed_action, .. } => Some(signed_action),
        }
    }
}

/// What a request offers to prove its RP authorized it.
pub(super) struct RpCredentials<'a> {
    pub(super) signature: Option<Signature>,
    /// Present but empty differs from absent: only absent data is accepted for an EOA-backed RP.
    pub(super) wip101_data: Option<&'a [u8]>,
}

impl<'a> From<&'a RpAuth> for RpCredentials<'a> {
    fn from(rp_auth: &'a RpAuth) -> Self {
        match rp_auth {
            RpAuth::Eoa { signature } => Self {
                signature: Some(*signature),
                wip101_data: None,
            },
            RpAuth::Wip101 { data } => Self {
                signature: None,
                wip101_data: Some(data),
            },
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use alloy::signers::{SignerSync as _, local::LocalSigner};
    use ark_ff::PrimeField as _;
    use taceo_oprf::types::api::OprfRequest;
    use uuid::Uuid;
    use world_id_primitives::{
        FieldElement, OprfPrefix,
        billing::BillingContext,
        oprf::{
            NullifierOprfRequestAuthV1, RpAuth, RpOprfRequestAuthV2, RpQuery,
            RpSignatureVerification, SessionSignedAction, WorldIdRequestAuthError, error_codes,
        },
        rp::RpId,
    };

    use super::{RpQueryKind, decode_v1, decode_v2};
    use crate::auth::{
        nonce_history::NonceScope,
        query_proof::QueryProof,
        rp_module::{RpModuleError, RpModuleKind, wip101},
    };

    const UNIQUENESS: u8 = OprfPrefix::Uniqueness as u8;
    const SESSION_SEED: u8 = OprfPrefix::SessionOprfSeed as u8;
    const SESSION_ACTION: u8 = OprfPrefix::SessionAction as u8;
    const EMBEDDING_SIMILARITY: u8 = OprfPrefix::EmbeddingSimilarity as u8;

    /// What a decoder makes of a request: its kind, or the close code and the log context of its
    /// rejection.
    type Decoded = Result<RpQueryKind, (u16, &'static str)>;

    const NOT_A_UNIQUENESS_ACTION: Decoded = Err((
        error_codes::INVALID_ACTION_NULLIFIER,
        "Invalid action for uniqueness",
    ));
    const NOT_A_SESSION_ACTION: Decoded = Err((
        error_codes::INVALID_ACTION_SESSION,
        "Invalid action for session",
    ));

    const fn invalid_verification(context: &'static str) -> Decoded {
        Err((error_codes::INVALID_RP_SIGNATURE_VERIFICATION, context))
    }

    const ONLY_BILLING_DATA: &str =
        "only billing verification data is allowed on the uniqueness module";
    const BILLING_DATA_ON_SEED: &str =
        "billing verification data is only allowed on billing queries";
    const MISLABELED_SIGNED_ACTION: &str = "signed action MSB does not match its kind";
    const ONLY_ON_SEED: &str = "only allowed on session-seed queries";

    fn action(msb: u8) -> FieldElement {
        let mut bytes = [0x5a; 32];
        bytes[0] = msb;
        FieldElement::from(ark_babyjubjub::Fq::from_be_bytes_mod_order(&bytes))
    }

    fn uniqueness_data(msb: u8) -> RpSignatureVerification {
        RpSignatureVerification::UniquenessAction {
            action: action(msb),
        }
    }

    fn embedding_similarity_data(msb: u8) -> RpSignatureVerification {
        RpSignatureVerification::EmbeddingSimilarityAction {
            action: action(msb),
        }
    }

    fn billing_scope() -> BillingContext {
        BillingContext {
            chain_id: alloy::primitives::U256::from(480u64),
            billing_contract: alloy::primitives::Address::repeat_byte(0xb1),
            rp_id: RpId::new(7),
            period_start: 1_793_534_400,
        }
    }

    fn billing_data(msb: u8) -> RpSignatureVerification {
        RpSignatureVerification::Billing {
            action: action(msb),
            scope: billing_scope(),
        }
    }

    fn billing_kind(msb: u8) -> RpQueryKind {
        RpQueryKind::Billing {
            signed_action: action(msb),
            scope: billing_scope(),
        }
    }

    fn v1_request(
        action: FieldElement,
        verification: Option<RpSignatureVerification>,
    ) -> OprfRequest<NullifierOprfRequestAuthV1> {
        OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: rand::random(),
            auth: NullifierOprfRequestAuthV1 {
                action: *action,
                rp_signature_verification: verification,
                ..wip101::tests::dummy_auth()
            },
        }
    }

    /// A V2 request of dummy data, with the shared fields of [`wip101::tests::dummy_auth`].
    pub(crate) fn v2_request(
        action: FieldElement,
        rp_auth: RpAuth,
        query: RpQuery,
    ) -> OprfRequest<RpOprfRequestAuthV2> {
        let v1 = wip101::tests::dummy_auth();
        OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: rand::random(),
            auth: RpOprfRequestAuthV2 {
                proof: serde_json::from_value(serde_json::json!({
                    "narg_string": "",
                    "hints": "",
                }))
                .expect("valid dummy proof"),
                action: *action,
                nonce: v1.nonce,
                merkle_root: v1.merkle_root,
                created_at: v1.created_at,
                expires_at: v1.expires_at,
                rp_id: v1.rp_id,
                rp_auth,
                query,
            },
        }
    }

    /// An EOA auth with a signature of a random signer.
    pub(crate) fn dummy_eoa_auth() -> RpAuth {
        RpAuth::Eoa {
            signature: LocalSigner::random()
                .sign_message_sync(b"dummy")
                .expect("can sign"),
        }
    }

    fn outcome(result: Result<super::RpRequest<'_>, RpModuleError>) -> Result<RpQueryKind, String> {
        match result {
            Ok(request) => Ok(request.kind),
            Err(error) => Err(format!(
                "{} {error}",
                u16::from(WorldIdRequestAuthError::from(&error))
            )),
        }
    }

    fn assert_decodes_v1(
        route: RpModuleKind,
        action_msb: u8,
        verification: Option<RpSignatureVerification>,
        expected: &Decoded,
    ) {
        let request = v1_request(action(action_msb), verification);
        let decoded = outcome(decode_v1(route, &request));
        let case = format!("{route:?} route, action MSB {action_msb:#04x}, {verification:?}");
        assert_decoded(decoded, expected, &case);
    }

    fn assert_decoded(decoded: Result<RpQueryKind, String>, expected: &Decoded, case: &str) {
        match (decoded, expected) {
            (Ok(kind), Ok(expected)) => assert_eq!(kind, *expected, "{case}"),
            (Err(rejection), Err((close_code, context))) => assert!(
                rejection.starts_with(&close_code.to_string()) && rejection.contains(context),
                "{case}: rejected with `{rejection}`, expected {close_code} `{context}`"
            ),
            (decoded, expected) => panic!("{case}: got {decoded:?}, expected {expected:?}"),
        }
    }

    #[test]
    fn v1_uniqueness_route_decodes_uniqueness_and_billing_queries() {
        let cases = [
            (UNIQUENESS, None, Ok(RpQueryKind::Uniqueness)),
            (SESSION_SEED, None, NOT_A_UNIQUENESS_ACTION),
            (SESSION_ACTION, None, NOT_A_UNIQUENESS_ACTION),
            (EMBEDDING_SIMILARITY, None, NOT_A_UNIQUENESS_ACTION),
            // The billing check judges the actions of a billing query, not the decoder.
            (
                UNIQUENESS,
                Some(billing_data(EMBEDDING_SIMILARITY)),
                Ok(billing_kind(EMBEDDING_SIMILARITY)),
            ),
            (
                SESSION_SEED,
                Some(billing_data(UNIQUENESS)),
                Ok(billing_kind(UNIQUENESS)),
            ),
            (
                UNIQUENESS,
                Some(uniqueness_data(UNIQUENESS)),
                invalid_verification(ONLY_BILLING_DATA),
            ),
            (
                UNIQUENESS,
                Some(embedding_similarity_data(EMBEDDING_SIMILARITY)),
                invalid_verification(ONLY_BILLING_DATA),
            ),
            (
                SESSION_SEED,
                Some(uniqueness_data(UNIQUENESS)),
                invalid_verification(ONLY_BILLING_DATA),
            ),
        ];
        for (action_msb, verification, expected) in cases {
            assert_decodes_v1(
                RpModuleKind::Uniqueness,
                action_msb,
                verification,
                &expected,
            );
        }
    }

    #[test]
    fn v1_session_route_decodes_seed_and_session_action_queries() {
        let seed = |signed_action_msb: Option<u8>| {
            Ok(RpQueryKind::SessionSeed {
                signed_action: signed_action_msb.map(action),
            })
        };
        let cases = [
            (SESSION_SEED, None, seed(None)),
            (
                SESSION_SEED,
                Some(uniqueness_data(UNIQUENESS)),
                seed(Some(UNIQUENESS)),
            ),
            (
                SESSION_SEED,
                Some(embedding_similarity_data(EMBEDDING_SIMILARITY)),
                seed(Some(EMBEDDING_SIMILARITY)),
            ),
            (
                SESSION_SEED,
                Some(uniqueness_data(EMBEDDING_SIMILARITY)),
                invalid_verification(MISLABELED_SIGNED_ACTION),
            ),
            (
                SESSION_SEED,
                Some(uniqueness_data(SESSION_SEED)),
                invalid_verification(MISLABELED_SIGNED_ACTION),
            ),
            (
                SESSION_SEED,
                Some(embedding_similarity_data(UNIQUENESS)),
                invalid_verification(MISLABELED_SIGNED_ACTION),
            ),
            (
                SESSION_SEED,
                Some(billing_data(EMBEDDING_SIMILARITY)),
                invalid_verification(BILLING_DATA_ON_SEED),
            ),
            (SESSION_ACTION, None, Ok(RpQueryKind::SessionAction)),
            (
                SESSION_ACTION,
                Some(uniqueness_data(UNIQUENESS)),
                invalid_verification(ONLY_ON_SEED),
            ),
            (
                SESSION_ACTION,
                Some(embedding_similarity_data(EMBEDDING_SIMILARITY)),
                invalid_verification(ONLY_ON_SEED),
            ),
            (
                SESSION_ACTION,
                Some(billing_data(EMBEDDING_SIMILARITY)),
                invalid_verification(ONLY_ON_SEED),
            ),
            (UNIQUENESS, None, NOT_A_SESSION_ACTION),
            (EMBEDDING_SIMILARITY, None, NOT_A_SESSION_ACTION),
            (
                UNIQUENESS,
                Some(uniqueness_data(UNIQUENESS)),
                NOT_A_SESSION_ACTION,
            ),
            (
                EMBEDDING_SIMILARITY,
                Some(billing_data(EMBEDDING_SIMILARITY)),
                NOT_A_SESSION_ACTION,
            ),
        ];
        for (action_msb, verification, expected) in cases {
            assert_decodes_v1(RpModuleKind::Session, action_msb, verification, &expected);
        }
    }

    #[test]
    fn v1_decoding_borrows_the_request_as_it_is() {
        let signature = LocalSigner::random()
            .sign_message_sync(b"any message")
            .expect("can sign");
        let mut request = v1_request(action(UNIQUENESS), None);
        let decoded = decode_v1(RpModuleKind::Uniqueness, &request).expect("valid query");
        assert_eq!(decoded.rp_id, request.auth.rp_id);
        assert_eq!(*decoded.action, request.auth.action);
        assert_eq!(*decoded.nonce, request.auth.nonce);
        assert_eq!(*decoded.merkle_root, request.auth.merkle_root);
        assert_eq!(decoded.created_at, request.auth.created_at);
        assert_eq!(decoded.expires_at, request.auth.expires_at);
        assert_eq!(decoded.blinded_query, request.blinded_query);
        assert!(
            matches!(decoded.proof, QueryProof::Groth16(proof) if std::ptr::eq(proof, &raw const request.auth.proof))
        );
        assert_eq!(decoded.credentials.signature, None);
        assert_eq!(decoded.credentials.wip101_data, None);

        request.auth.signature = Some(signature);
        request.auth.wip101_data = Some(Vec::new());
        let decoded = decode_v1(RpModuleKind::Uniqueness, &request).expect("valid query");
        assert_eq!(decoded.credentials.signature, Some(signature));
        assert_eq!(decoded.credentials.wip101_data, Some(&[][..]));

        request.auth.wip101_data = Some(vec![0xab, 0xcd]);
        let decoded = decode_v1(RpModuleKind::Uniqueness, &request).expect("valid query");
        assert_eq!(decoded.credentials.wip101_data, Some(&[0xab, 0xcd][..]));
    }

    #[test]
    fn v2_route_decodes_every_query() {
        let session =
            |signed_action: Option<SessionSignedAction>| RpQuery::Session { signed_action };
        let signed_uniqueness = |msb| Some(SessionSignedAction::Uniqueness(action(msb)));
        let signed_embedding_similarity =
            |msb| Some(SessionSignedAction::EmbeddingSimilarity(action(msb)));
        let seed = |signed_action_msb: Option<u8>| {
            Ok(RpQueryKind::SessionSeed {
                signed_action: signed_action_msb.map(action),
            })
        };
        let billing = RpQuery::Billing {
            signed_action: action(UNIQUENESS),
            scope: billing_scope(),
        };
        let cases = [
            (RpQuery::Uniqueness, UNIQUENESS, Ok(RpQueryKind::Uniqueness)),
            (RpQuery::Uniqueness, SESSION_SEED, NOT_A_UNIQUENESS_ACTION),
            (RpQuery::Uniqueness, SESSION_ACTION, NOT_A_UNIQUENESS_ACTION),
            (
                RpQuery::Uniqueness,
                EMBEDDING_SIMILARITY,
                NOT_A_UNIQUENESS_ACTION,
            ),
            (session(None), SESSION_SEED, seed(None)),
            (
                session(None),
                SESSION_ACTION,
                Ok(RpQueryKind::SessionAction),
            ),
            (session(None), UNIQUENESS, NOT_A_SESSION_ACTION),
            (session(None), EMBEDDING_SIMILARITY, NOT_A_SESSION_ACTION),
            (
                session(signed_uniqueness(UNIQUENESS)),
                SESSION_SEED,
                seed(Some(UNIQUENESS)),
            ),
            (
                session(signed_embedding_similarity(EMBEDDING_SIMILARITY)),
                SESSION_SEED,
                seed(Some(EMBEDDING_SIMILARITY)),
            ),
            (
                session(signed_uniqueness(EMBEDDING_SIMILARITY)),
                SESSION_SEED,
                invalid_verification(MISLABELED_SIGNED_ACTION),
            ),
            (
                session(signed_uniqueness(SESSION_SEED)),
                SESSION_SEED,
                invalid_verification(MISLABELED_SIGNED_ACTION),
            ),
            (
                session(signed_embedding_similarity(UNIQUENESS)),
                SESSION_SEED,
                invalid_verification(MISLABELED_SIGNED_ACTION),
            ),
            (
                session(signed_uniqueness(UNIQUENESS)),
                SESSION_ACTION,
                invalid_verification(ONLY_ON_SEED),
            ),
            (
                session(signed_uniqueness(UNIQUENESS)),
                UNIQUENESS,
                NOT_A_SESSION_ACTION,
            ),
            // The billing check judges the actions of a billing query, not the decoder.
            (billing, SESSION_SEED, Ok(billing_kind(UNIQUENESS))),
        ];
        for (query, action_msb, expected) in cases {
            let request = v2_request(action(action_msb), dummy_eoa_auth(), query);
            let case = format!("{query:?}, action MSB {action_msb:#04x}");
            assert_decoded(outcome(decode_v2(&request)), &expected, &case);
        }
    }

    #[test]
    fn v2_decoding_borrows_the_request_and_maps_its_rp_auth() {
        let RpAuth::Eoa { signature } = dummy_eoa_auth() else {
            panic!("an EOA auth");
        };
        let mut request = v2_request(
            action(UNIQUENESS),
            RpAuth::Eoa { signature },
            RpQuery::Uniqueness,
        );
        let decoded = decode_v2(&request).expect("valid query");
        assert_eq!(decoded.rp_id, request.auth.rp_id);
        assert_eq!(*decoded.action, request.auth.action);
        assert_eq!(*decoded.nonce, request.auth.nonce);
        assert_eq!(*decoded.merkle_root, request.auth.merkle_root);
        assert_eq!(decoded.created_at, request.auth.created_at);
        assert_eq!(decoded.expires_at, request.auth.expires_at);
        assert_eq!(decoded.blinded_query, request.blinded_query);
        assert!(
            matches!(decoded.proof, QueryProof::ProveKit(proof) if std::ptr::eq(proof, &raw const request.auth.proof))
        );
        assert_eq!(decoded.credentials.signature, Some(signature));
        assert_eq!(decoded.credentials.wip101_data, None);

        for data in [&[][..], &[0xab, 0xcd][..]] {
            request.auth.rp_auth = RpAuth::Wip101 {
                data: alloy::primitives::Bytes::copy_from_slice(data),
            };
            let decoded = decode_v2(&request).expect("valid query");
            assert_eq!(decoded.credentials.signature, None);
            assert_eq!(decoded.credentials.wip101_data, Some(data));
        }
    }

    /// What each kind means for the RP's signature, a WIP-101 contract and the nonce.
    #[test]
    fn kind_decides_the_signed_action_and_the_nonce_scope() {
        let query_action = action(UNIQUENESS);
        let signed = action(EMBEDDING_SIMILARITY);
        // (kind, action an EOA signature covers, action a contract cannot verify, nonce scope)
        let kinds = [
            (
                RpQueryKind::Uniqueness,
                Some(query_action),
                None,
                NonceScope::Uniqueness,
            ),
            (
                RpQueryKind::SessionSeed {
                    signed_action: None,
                },
                None,
                None,
                NonceScope::SessionOprfSeed,
            ),
            (
                RpQueryKind::SessionSeed {
                    signed_action: Some(signed),
                },
                Some(signed),
                Some(signed),
                NonceScope::SessionOprfSeed,
            ),
            (
                RpQueryKind::SessionAction,
                None,
                None,
                NonceScope::SessionAction,
            ),
            (
                RpQueryKind::Billing {
                    signed_action: signed,
                    scope: billing_scope(),
                },
                Some(signed),
                Some(signed),
                NonceScope::Billing,
            ),
        ];
        for (kind, eoa_signed_action, signed_action, nonce_scope) in kinds {
            let request = v1_request(query_action, None);
            let request = super::RpRequest {
                kind,
                ..decode_v1(RpModuleKind::Uniqueness, &request).expect("valid query")
            };
            assert_eq!(request.eoa_signed_action(), eoa_signed_action, "{kind:?}");
            assert_eq!(kind.signed_action(), signed_action, "{kind:?}");
            assert_eq!(kind.nonce_scope(), nonce_scope, "{kind:?}");
        }
    }
}
