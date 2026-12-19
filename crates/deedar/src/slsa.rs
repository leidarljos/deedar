//! in-toto Statement v1 + SLSA Provenance v1 + DSSE v1 PAE signing and
//! k-of-n threshold verification.
//!
//! Standards:
//! - in-toto Attestation Framework v1 (`https://in-toto.io/Statement/v1`)
//! - SLSA Provenance v1 (`https://slsa.dev/provenance/v1`)
//! - Dead Simple Signing Envelope v1 (`DSSEv1` Pre-Authentication Encoding)

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::json;

use deed::{Deed, Error, Grant, Result, Source};

use crate::attest::{from_hex, to_hex, ED25519};
use crate::witness::{b64_decode, b64_encode};

/// Official in-toto Statement v1 type URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";

/// Official in-toto DSSE media type.
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Official SLSA Provenance v1 predicate type URI.
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

/// Deedar SLSA buildType URI.
pub const DEEDAR_BUILD_TYPE_V1: &str = "https://leidarljos.github.io/deedar/BuildType/v1";

/// A single signature entry in a DSSE v1 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignature {
    /// Key identifier, encoded as `ed25519:<64-hex>` by this crate.
    pub keyid: String,
    /// Standard base64-encoded 64-byte Ed25519 signature over `dsse_pae(...)`.
    pub sig: String,
}

/// DSSE v1 signing envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DsseEnvelope {
    pub payload_type: String,
    /// Standard base64-encoded payload bytes.
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// Subject entry in an in-toto v1 statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// Resource descriptor for `resolvedDependencies` in SLSA Provenance v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceDescriptor {
    pub uri: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub digest: BTreeMap<String, String>,
}

/// SLSA v1 `buildDefinition`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildDefinition {
    pub build_type: String,
    pub external_parameters: serde_json::Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_dependencies: Vec<ResourceDescriptor>,
}

/// SLSA v1 `builder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaBuilder {
    pub id: String,
}

/// SLSA v1 `metadata`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invocation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_on: Option<String>,
}

/// SLSA v1 `runDetails`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaRunDetails {
    pub builder: SlsaBuilder,
    pub metadata: SlsaBuildMetadata,
}

/// SLSA Provenance v1 predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceV1 {
    pub build_definition: SlsaBuildDefinition,
    pub run_details: SlsaRunDetails,
}

/// in-toto Statement v1 carrying a SLSA Provenance v1 predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    pub predicate_type: String,
    pub predicate: SlsaProvenanceV1,
}

impl InTotoStatement {
    /// Whether this statement is SLSA Provenance v1 for `deed_id` at `digest`.
    ///
    /// `digest` is `sha256:` plus 64 hex digits, or the 64 hex digits alone.
    /// A second subject with the same name is refused: two digests for one
    /// deed are not one claim.
    ///
    /// # Errors
    ///
    /// Fails when the type, the subject, or `externalParameters.deedId` does
    /// not name that deed and digest.
    pub fn binds_deed(&self, deed_id: &str, digest: &str) -> Result<()> {
        if self.statement_type != IN_TOTO_STATEMENT_V1 {
            return Err(Error::Evidence(
                "slsa: statement type is not in-toto v1".into(),
            ));
        }
        if self.predicate_type != SLSA_PROVENANCE_V1 {
            return Err(Error::Evidence(
                "slsa: predicate type is not SLSA provenance v1".into(),
            ));
        }
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
        if !crate::fs::is_sha256_hex(hex) {
            return Err(Error::Evidence(format!("slsa: digest {digest:?}")));
        }
        let mut found = false;
        for subject in &self.subject {
            if subject.name != deed_id {
                continue;
            }
            if found {
                return Err(Error::Evidence(format!(
                    "slsa: {deed_id} is named by more than one subject"
                )));
            }
            let got = subject.digest.get("sha256").map(String::as_str);
            if got != Some(hex) {
                return Err(Error::Evidence(format!(
                    "slsa: {deed_id} digest: expected {hex}, found {got:?}"
                )));
            }
            found = true;
        }
        if !found {
            return Err(Error::Evidence(format!("slsa: no subject named {deed_id}")));
        }
        if let Some(claimed) = self
            .predicate
            .build_definition
            .external_parameters
            .get("deedId")
            .and_then(|value| value.as_str())
        {
            if claimed != deed_id {
                return Err(Error::Evidence(format!(
                    "slsa: externalParameters.deedId is {claimed}, not {deed_id}"
                )));
            }
        }
        Ok(())
    }
}

/// Official DSSE v1 Pre-Authentication Encoding (PAE):
/// `"DSSEv1 " + len(payloadType) + " " + payloadType + " " + len(payload) + " " + payload`.
#[must_use]
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build an in-toto Statement v1 / SLSA Provenance v1 document describing `deed`.
#[must_use]
pub fn statement_for_deed(
    deed: &Deed,
    deed_sha256: &str,
    builder_id: &str,
    unix_time: u64,
) -> InTotoStatement {
    let hex_digest = deed_sha256
        .strip_prefix("sha256:")
        .unwrap_or(deed_sha256)
        .to_string();
    let mut subject_digest = BTreeMap::new();
    subject_digest.insert("sha256".to_string(), hex_digest);

    let resolved_dependencies = deed
        .sources
        .iter()
        .map(|src| match src {
            Source::Deed(id) => ResourceDescriptor {
                uri: format!("deedar://{id}"),
                digest: BTreeMap::new(),
            },
            Source::Path(p) => ResourceDescriptor {
                uri: format!("file://{}", p.display()),
                digest: BTreeMap::new(),
            },
            Source::Url(u) => ResourceDescriptor {
                uri: u.clone(),
                digest: BTreeMap::new(),
            },
        })
        .collect();

    let grants: Vec<String> = deed
        .grants
        .iter()
        .map(|g| match g {
            Grant::Host(h) => format!("host:{h}"),
            Grant::Path(p) => format!("path:{}", p.display()),
        })
        .collect();

    let external_parameters = json!({
        "deedId": deed.id.as_str(),
        "kind": deed.kind.token(),
        "name": deed.name,
        "agentId": deed.produced_by.agent_id,
        "activityId": deed.produced_by.activity_id,
        "grants": grants,
    });

    InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        subject: vec![InTotoSubject {
            name: deed.id.to_string(),
            digest: subject_digest,
        }],
        predicate_type: SLSA_PROVENANCE_V1.to_string(),
        predicate: SlsaProvenanceV1 {
            build_definition: SlsaBuildDefinition {
                build_type: DEEDAR_BUILD_TYPE_V1.to_string(),
                external_parameters,
                resolved_dependencies,
            },
            run_details: SlsaRunDetails {
                builder: SlsaBuilder {
                    id: builder_id.to_string(),
                },
                metadata: SlsaBuildMetadata {
                    invocation_id: deed.produced_by.activity_id.clone(),
                    started_on: Some(format!("unix:{unix_time}")),
                },
            },
        },
    }
}

/// Sign `payload` under `payload_type` into a DSSE v1 envelope with Ed25519.
#[must_use]
pub fn sign_dsse(payload_type: &str, payload: &[u8], key: &SigningKey) -> DsseEnvelope {
    let pae = dsse_pae(payload_type, payload);
    let sig = key.sign(&pae);
    let pubkey = key.verifying_key().to_bytes();
    DsseEnvelope {
        payload_type: payload_type.to_string(),
        payload: b64_encode(payload),
        signatures: vec![DsseSignature {
            keyid: format!("{ED25519}:{}", to_hex(&pubkey)),
            sig: b64_encode(&sig.to_bytes()),
        }],
    }
}

/// Append an additional Ed25519 signature to an existing DSSE v1 envelope for k-of-n quorum.
///
/// # Errors
///
/// Fails if the envelope's base64 payload cannot be decoded.
pub fn cosign_dsse(envelope: &mut DsseEnvelope, key: &SigningKey) -> Result<()> {
    let payload = b64_decode(&envelope.payload)
        .ok_or_else(|| Error::Evidence("dsse: invalid base64 payload".into()))?;
    let pae = dsse_pae(&envelope.payload_type, &payload);
    let sig = key.sign(&pae);
    let pubkey = key.verifying_key().to_bytes();
    envelope.signatures.push(DsseSignature {
        keyid: format!("{ED25519}:{}", to_hex(&pubkey)),
        sig: b64_encode(&sig.to_bytes()),
    });
    Ok(())
}

/// Verified DSSE v1 result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsseVerification {
    pub payload_type: String,
    pub payload: Vec<u8>,
    pub verified_signers: Vec<[u8; 32]>,
    pub total_signatures: usize,
}

/// Verify a DSSE v1 envelope against `accepted_keys` with a k-of-n `threshold`.
///
/// Each distinct accepted verifying key counts at most once, preventing
/// duplicate-signature quorum inflation.
///
/// # Errors
///
/// Fails when `threshold == 0`, the payload is invalid base64, or fewer than
/// `threshold` distinct keys from `accepted_keys` validly signed the PAE.
pub fn verify_dsse_threshold(
    envelope: &DsseEnvelope,
    accepted_keys: &BTreeSet<[u8; 32]>,
    threshold: usize,
) -> Result<DsseVerification> {
    if threshold == 0 {
        return Err(Error::Evidence("dsse: threshold must be at least 1".into()));
    }
    let payload = b64_decode(&envelope.payload)
        .ok_or_else(|| Error::Evidence("dsse: invalid base64 payload".into()))?;
    let pae = dsse_pae(&envelope.payload_type, &payload);

    let mut matched: BTreeSet<[u8; 32]> = BTreeSet::new();
    for entry in &envelope.signatures {
        let Some(sig_bytes) = b64_decode(&entry.sig) else {
            continue;
        };
        if sig_bytes.len() != 64 {
            continue;
        }
        let mut raw_sig = [0u8; 64];
        raw_sig.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&raw_sig);

        // If keyid names an explicit ed25519 key, check it directly; otherwise scan accepted keys.
        let hinted = entry
            .keyid
            .strip_prefix(&format!("{ED25519}:"))
            .and_then(from_hex);
        if let Some(k) = hinted {
            if accepted_keys.contains(&k) {
                if let Ok(vk) = VerifyingKey::from_bytes(&k) {
                    if vk.verify_strict(&pae, &sig).is_ok() {
                        matched.insert(k);
                    }
                }
            }
        } else {
            for &k in accepted_keys {
                if let Ok(vk) = VerifyingKey::from_bytes(&k) {
                    if vk.verify_strict(&pae, &sig).is_ok() {
                        matched.insert(k);
                        break;
                    }
                }
            }
        }
    }

    if matched.len() < threshold {
        return Err(Error::Evidence(format!(
            "dsse: threshold not met: verified {} distinct accepted signers, required {threshold}",
            matched.len()
        )));
    }

    Ok(DsseVerification {
        payload_type: envelope.payload_type.clone(),
        payload,
        verified_signers: matched.into_iter().collect(),
        total_signatures: envelope.signatures.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use deed::{Body, Draft, ProducedBy};

    #[test]
    fn dsse_pae_matches_official_spec_vector() {
        let pae = dsse_pae("http://example.com/HelloWorld", b"hello world");
        assert_eq!(
            pae,
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
    }

    #[test]
    fn slsa_statement_dsse_2_of_3_threshold_and_duplicate_rejection() {
        let k1 = SigningKey::from_bytes(&[10u8; 32]);
        let k2 = SigningKey::from_bytes(&[20u8; 32]);
        let k3 = SigningKey::from_bytes(&[30u8; 32]);
        let evil = SigningKey::from_bytes(&[99u8; 32]);

        let deed = Deed::from_draft(Draft {
            id: None,
            name: "slsa-artifact".into(),
            sources: vec![Source::url("https://example.org/input.tar.gz").unwrap()],
            produced_by: ProducedBy {
                agent_id: "seat-builder".into(),
                activity_id: Some("act-42".into()),
            },
            grants: vec![Grant::Host("builder.local".into())],
            body: Body::Quote {
                excerpt: "verified build".into(),
                edition: "v1".into(),
                start: 0,
                end: 14,
                urls: vec!["https://example.org/input.tar.gz".into()],
            },
        })
        .unwrap();

        let stmt = statement_for_deed(
            &deed,
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "https://leidarljos.github.io/deedar/builder/v1",
            1_757_000_000,
        );
        let payload = serde_json::to_vec(&stmt).unwrap();
        let mut env = sign_dsse(IN_TOTO_PAYLOAD_TYPE, &payload, &k1);

        let mut trusted = BTreeSet::new();
        trusted.insert(k1.verifying_key().to_bytes());
        trusted.insert(k2.verifying_key().to_bytes());
        trusted.insert(k3.verifying_key().to_bytes());

        // 1-of-3 passes, 2-of-3 fails.
        assert!(verify_dsse_threshold(&env, &trusted, 1).is_ok());
        assert!(verify_dsse_threshold(&env, &trusted, 2).is_err());

        // Duplicate signature by k1 + untrusted evil key must STILL fail 2-of-3.
        cosign_dsse(&mut env, &k1).unwrap();
        cosign_dsse(&mut env, &evil).unwrap();
        assert!(verify_dsse_threshold(&env, &trusted, 2).is_err());

        // Adding k2 satisfies 2-of-3.
        cosign_dsse(&mut env, &k2).unwrap();
        let verified = verify_dsse_threshold(&env, &trusted, 2).unwrap();
        assert_eq!(verified.verified_signers.len(), 2);
        let roundtrip: InTotoStatement = serde_json::from_slice(&verified.payload).unwrap();
        assert_eq!(roundtrip, stmt);
        roundtrip
            .binds_deed(
                deed.id.as_str(),
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .expect("statement binds the deed");
        let err = roundtrip
            .binds_deed(
                deed.id.as_str(),
                "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            )
            .expect_err("a different digest bound");
        assert!(format!("{err}").contains("digest"), "{err}");
    }
}
