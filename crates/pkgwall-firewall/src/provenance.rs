//! Cryptographic provenance verification for Sigstore, Cosign, npm, and PyPI PEP 740 bundles.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::pkcs8::DecodePublicKey as _;
use ed25519_dalek::Verifier as _;
use pkgwall_core::{Ecosystem, ProvenanceBundle, ProvenanceFormat, TrustedKeyConfig};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Shared scoped glob pattern matcher (`"<eco>:<glob>"` or `"<glob>"`).
pub(crate) fn matches_scoped_pattern(
    ecosystem: Ecosystem,
    package_name: &str,
    pattern: &str,
) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    if let Some((prefix, rest)) = pat.split_once(':') {
        if let Ok(scoped_eco) = prefix.trim().parse::<Ecosystem>() {
            return scoped_eco == ecosystem && glob_match::glob_match(rest.trim(), package_name);
        }
    }
    glob_match::glob_match(pat, package_name)
}

/// Computes the DSSE Pre-Authentication Encoding (PAE) bytes:
/// `DSSEv1 <payloadType.len()> <payloadType> <payload.len()> <payload>`
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ParsedVerifyingKey {
    P256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
}

impl ParsedVerifyingKey {
    fn from_pem_or_cert(pem_or_cert: &str, algorithm_hint: Option<&str>) -> Result<Self, String> {
        let trimmed = pem_or_cert.trim();
        if trimmed.contains("-----BEGIN CERTIFICATE-----") {
            let (_, pem) = x509_parser::pem::parse_x509_pem(trimmed.as_bytes())
                .map_err(|e| format!("invalid X.509 certificate PEM: {e}"))?;
            return Self::from_x509_der(&pem.contents, algorithm_hint);
        }

        let hint = algorithm_hint.unwrap_or("").trim().to_ascii_lowercase();

        match hint.as_str() {
            "p256" | "ecdsa" | "ecdsa-p256" | "es256" | "ecdsa_p256" => {
                p256::ecdsa::VerifyingKey::from_public_key_pem(trimmed)
                    .map(Self::P256)
                    .map_err(|e| format!("invalid P-256 public key PEM: {e}"))
            }
            "ed25519" | "eddsa" => ed25519_dalek::VerifyingKey::from_public_key_pem(trimmed)
                .map(Self::Ed25519)
                .map_err(|e| format!("invalid Ed25519 public key PEM: {e}")),
            _ => {
                if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_pem(trimmed) {
                    return Ok(Self::P256(k));
                }
                if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_pem(trimmed) {
                    return Ok(Self::Ed25519(k));
                }
                Err("unsupported or malformed public key PEM (expected ECDSA P-256 or Ed25519 SPKI PEM)".to_string())
            }
        }
    }

    fn from_x509_der(der: &[u8], algorithm_hint: Option<&str>) -> Result<Self, String> {
        let (_, cert) = x509_parser::parse_x509_certificate(der)
            .map_err(|e| format!("invalid X.509 certificate DER: {e}"))?;
        let spki = cert.tbs_certificate.subject_pki.raw;
        Self::from_spki_der(spki, algorithm_hint)
    }

    fn from_spki_der(spki_der: &[u8], algorithm_hint: Option<&str>) -> Result<Self, String> {
        let hint = algorithm_hint.unwrap_or("").trim().to_ascii_lowercase();

        match hint.as_str() {
            "p256" | "ecdsa" | "ecdsa-p256" | "es256" | "ecdsa_p256" => {
                p256::ecdsa::VerifyingKey::from_public_key_der(spki_der)
                    .map(Self::P256)
                    .map_err(|e| format!("invalid P-256 SPKI DER: {e}"))
            }
            "ed25519" | "eddsa" => ed25519_dalek::VerifyingKey::from_public_key_der(spki_der)
                .map(Self::Ed25519)
                .map_err(|e| format!("invalid Ed25519 SPKI DER: {e}")),
            _ => {
                if let Ok(k) = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der) {
                    return Ok(Self::P256(k));
                }
                if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_der(spki_der) {
                    return Ok(Self::Ed25519(k));
                }
                Err("unsupported X.509 SubjectPublicKeyInfo algorithm (expected ECDSA P-256 or Ed25519)".to_string())
            }
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), String> {
        match self {
            Self::P256(vk) => {
                let sig = p256::ecdsa::Signature::from_der(signature)
                    .or_else(|_| p256::ecdsa::Signature::from_slice(signature))
                    .map_err(|e| format!("invalid ECDSA P-256 signature encoding: {e}"))?;
                vk.verify(message, &sig)
                    .map_err(|e| format!("ECDSA P-256 signature verification failed: {e}"))
            }
            Self::Ed25519(vk) => {
                let sig = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|e| format!("invalid Ed25519 signature encoding: {e}"))?;
                vk.verify(message, &sig)
                    .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
            }
        }
    }
}

struct ExtractedBundle {
    payload: Vec<u8>,
    signature: Vec<u8>,
    dsse_payload_type: Option<String>,
    message_digest_sha256_hex: Option<String>,
    embedded_cert_der: Option<Vec<u8>>,
    embedded_cert_pem: Option<String>,
    embedded_pub_pem: Option<String>,
}

/// Cryptographically verifies a provenance bundle against configured trusted public keys
/// and optionally checks that the attested subject digest matches `expected_digest`.
pub fn verify_provenance(
    bundle: &ProvenanceBundle,
    trusted_keys: &[TrustedKeyConfig],
    expected_digest: Option<&str>,
    ecosystem: Ecosystem,
    package_name: &str,
) -> Result<(), String> {
    if trusted_keys.is_empty() {
        return Err("no trusted public keys configured for provenance verification".to_string());
    }

    let applicable_keys: Vec<(&TrustedKeyConfig, ParsedVerifyingKey)> = trusted_keys
        .iter()
        .filter(|k| {
            k.scopes.is_empty()
                || k.scopes
                    .iter()
                    .any(|s| matches_scoped_pattern(ecosystem, package_name, s))
        })
        .filter_map(|k| {
            ParsedVerifyingKey::from_pem_or_cert(&k.public_key_pem, Some(&k.algorithm))
                .ok()
                .map(|parsed| (k, parsed))
        })
        .collect();

    if applicable_keys.is_empty() {
        return Err(format!(
            "no valid trusted public keys apply to {ecosystem}:{package_name}"
        ));
    }

    let extracted = extract_bundle_material(bundle)?;

    // Determine candidate verifying keys from the trusted set, enforcing that any key/cert
    // embedded in the bundle is itself trusted.
    let mut bundle_keys: Vec<ParsedVerifyingKey> = Vec::new();
    if let Some(ref pub_pem) = extracted.embedded_pub_pem {
        bundle_keys.push(ParsedVerifyingKey::from_pem_or_cert(pub_pem, None)?);
    }
    if let Some(ref cert_pem) = extracted.embedded_cert_pem {
        bundle_keys.push(ParsedVerifyingKey::from_pem_or_cert(cert_pem, None)?);
    }
    if let Some(ref cert_der) = extracted.embedded_cert_der {
        bundle_keys.push(ParsedVerifyingKey::from_x509_der(cert_der, None)?);
    }

    let candidate_trusted: Vec<&ParsedVerifyingKey> = if bundle_keys.is_empty() {
        applicable_keys.iter().map(|(_, vk)| vk).collect()
    } else {
        for bk in &bundle_keys {
            if !applicable_keys.iter().any(|(_, tk)| tk == bk) {
                return Err(
                    "bundle signing key/certificate is not in trusted_public_keys".to_string(),
                );
            }
        }
        applicable_keys
            .iter()
            .map(|(_, tk)| tk)
            .filter(|tk| bundle_keys.iter().any(|bk| bk == *tk))
            .collect()
    };

    if candidate_trusted.is_empty() {
        return Err("no matching trusted key found for bundle".to_string());
    }

    if extracted.signature.is_empty() {
        return Err("provenance bundle contains an empty signature".to_string());
    }

    // Build candidate signed messages according to envelope type.
    let messages_to_try: Vec<Vec<u8>> = if let Some(ref ptype) = extracted.dsse_payload_type {
        // Explicit DSSE envelope / PEP 740 envelope: must verify DSSE PAE.
        vec![dsse_pae(ptype, &extracted.payload)]
    } else if matches!(
        bundle.format,
        ProvenanceFormat::SigstoreBundle
            | ProvenanceFormat::NpmAttestation
            | ProvenanceFormat::PypiPep740
    ) {
        // Direct payload+signature supplied on ProvenanceBundle without raw_json:
        // accept DSSE PAE (standard in-toto) or direct payload signature.
        vec![
            dsse_pae("application/vnd.in-toto+json", &extracted.payload),
            extracted.payload.clone(),
        ]
    } else {
        // CosignSimple signs the raw payload bytes directly (or DSSE PAE if wrapped).
        vec![
            extracted.payload.clone(),
            dsse_pae("application/vnd.in-toto+json", &extracted.payload),
        ]
    };

    let mut verified = false;
    'outer: for key in &candidate_trusted {
        for msg in &messages_to_try {
            if key.verify(msg, &extracted.signature).is_ok() {
                verified = true;
                break 'outer;
            }
        }
    }

    if !verified {
        return Err("cryptographic signature verification failed against trusted keys".to_string());
    }

    // Verify expected artifact digest if provided.
    if let Some(expected) = expected_digest {
        verify_subject_digest(
            bundle.format,
            &extracted.payload,
            extracted.message_digest_sha256_hex.as_deref(),
            expected,
        )?;
    }

    Ok(())
}

fn extract_bundle_material(bundle: &ProvenanceBundle) -> Result<ExtractedBundle, String> {
    let mut out = ExtractedBundle {
        payload: bundle.payload.clone(),
        signature: bundle.signature.clone(),
        dsse_payload_type: None,
        message_digest_sha256_hex: None,
        embedded_cert_der: None,
        embedded_cert_pem: bundle.cert_pem.clone(),
        embedded_pub_pem: bundle.public_key_pem.clone(),
    };

    let Some(ref raw_json) = bundle.raw_json else {
        return Ok(out);
    };

    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid provenance raw_json: {e}"))?;

    // npm attestations sometimes wrap the Sigstore bundle under `.bundle`
    let root = parsed.get("bundle").unwrap_or(&parsed);

    // Extract certificate from Sigstore verificationMaterial or PEP 740 verification_material
    if out.embedded_cert_der.is_none() && out.embedded_cert_pem.is_none() {
        if let Some(cert_b64) = root
            .pointer("/verificationMaterial/x509CertificateChain/certificates/0/rawBytes")
            .and_then(Value::as_str)
            .or_else(|| {
                root.pointer("/verificationMaterial/certificate/rawBytes")
                    .and_then(Value::as_str)
            })
        {
            out.embedded_cert_der = Some(
                B64.decode(cert_b64.trim())
                    .map_err(|e| format!("invalid base64 certificate in Sigstore bundle: {e}"))?,
            );
        } else if let Some(cert_val) = root
            .pointer("/verification_material/certificate")
            .and_then(Value::as_str)
        {
            if cert_val.contains("-----BEGIN CERTIFICATE-----") {
                out.embedded_cert_pem = Some(cert_val.to_string());
            } else {
                out.embedded_cert_der =
                    Some(B64.decode(cert_val.trim()).map_err(|e| {
                        format!("invalid base64 certificate in PEP 740 bundle: {e}")
                    })?);
            }
        }
    }

    // 1. DSSE envelope (SigstoreBundle / NpmAttestation / PEP 740)
    if let Some(dsse) = root.get("dsseEnvelope") {
        let payload_type = dsse
            .get("payloadType")
            .and_then(Value::as_str)
            .unwrap_or("application/vnd.in-toto+json")
            .to_string();
        let payload_b64 = dsse
            .get("payload")
            .and_then(Value::as_str)
            .ok_or_else(|| "dsseEnvelope missing payload".to_string())?;
        let payload_bytes = B64
            .decode(payload_b64.trim())
            .map_err(|e| format!("invalid base64 dsseEnvelope.payload: {e}"))?;
        let sig_b64 = dsse
            .pointer("/signatures/0/sig")
            .and_then(Value::as_str)
            .ok_or_else(|| "dsseEnvelope missing signatures[0].sig".to_string())?;
        let sig_bytes = B64
            .decode(sig_b64.trim())
            .map_err(|e| format!("invalid base64 dsseEnvelope signature: {e}"))?;

        out.payload = payload_bytes;
        out.signature = sig_bytes;
        out.dsse_payload_type = Some(payload_type);
        return Ok(out);
    }

    // 2. PEP 740 envelope: { "envelope": { "statement": "<b64>", "signature": "<b64>" } }
    if let Some(env) = root.get("envelope") {
        let stmt_b64 = env
            .get("statement")
            .and_then(Value::as_str)
            .ok_or_else(|| "PEP 740 envelope missing statement".to_string())?;
        let stmt_bytes = B64
            .decode(stmt_b64.trim())
            .map_err(|e| format!("invalid base64 PEP 740 statement: {e}"))?;
        let sig_b64 = env
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| "PEP 740 envelope missing signature".to_string())?;
        let sig_bytes = B64
            .decode(sig_b64.trim())
            .map_err(|e| format!("invalid base64 PEP 740 signature: {e}"))?;

        out.payload = stmt_bytes;
        out.signature = sig_bytes;
        out.dsse_payload_type = Some("application/vnd.in-toto+json".to_string());
        return Ok(out);
    }

    // 3. Sigstore messageSignature
    if let Some(ms) = root.get("messageSignature") {
        let sig_b64 = ms
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| "messageSignature missing signature".to_string())?;
        out.signature = B64
            .decode(sig_b64.trim())
            .map_err(|e| format!("invalid base64 messageSignature.signature: {e}"))?;
        if let Some(dig_b64) = ms.pointer("/messageDigest/digest").and_then(Value::as_str) {
            let dig_bytes = B64
                .decode(dig_b64.trim())
                .map_err(|e| format!("invalid base64 messageDigest.digest: {e}"))?;
            let dig_hex = hex::encode(dig_bytes);
            if !out.payload.is_empty() {
                let actual_hex = hex::encode(Sha256::digest(&out.payload));
                if actual_hex != dig_hex {
                    return Err(format!(
                        "messageSignature payload SHA-256 mismatch: expected {dig_hex}, actual {actual_hex}"
                    ));
                }
            }
            out.message_digest_sha256_hex = Some(dig_hex);
        }
        return Ok(out);
    }

    // 4. CosignSimple JSON fallback
    if bundle.format == ProvenanceFormat::CosignSimple {
        if out.payload.is_empty() {
            if let Some(p_b64) = root.get("payload").and_then(Value::as_str) {
                out.payload = B64
                    .decode(p_b64.trim())
                    .map_err(|e| format!("invalid base64 cosign payload: {e}"))?;
            } else {
                out.payload = raw_json.as_bytes().to_vec();
            }
        }
        if out.signature.is_empty() {
            if let Some(s_b64) = root.get("signature").and_then(Value::as_str) {
                out.signature = B64
                    .decode(s_b64.trim())
                    .map_err(|e| format!("invalid base64 cosign signature: {e}"))?;
            }
        }
    }

    Ok(out)
}

fn normalize_sha256_hex(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_prefix("sha256:").unwrap_or(&lower).to_string()
}

fn verify_subject_digest(
    format: ProvenanceFormat,
    payload: &[u8],
    message_digest_hex: Option<&str>,
    expected_digest: &str,
) -> Result<(), String> {
    let expected_hex = normalize_sha256_hex(expected_digest);

    if let Some(msg_hex) = message_digest_hex {
        if normalize_sha256_hex(msg_hex) != expected_hex {
            return Err(format!(
                "artifact digest mismatch: expected sha256:{expected_hex}, attestation has sha256:{msg_hex}"
            ));
        }
        return Ok(());
    }

    let json: Value = match serde_json::from_slice(payload) {
        Ok(v) => v,
        Err(_) => {
            // If payload is raw artifact bytes (e.g. raw messageSignature without JSON), check Sha256(payload)
            let actual = hex::encode(Sha256::digest(payload));
            if actual == expected_hex {
                return Ok(());
            }
            return Err(format!(
                "provenance payload is not an in-toto JSON statement and does not match expected digest sha256:{expected_hex}"
            ));
        }
    };

    // in-toto Statement: subject[].digest.sha256
    if let Some(subjects) = json.get("subject").and_then(Value::as_array) {
        let matched = subjects.iter().any(|subj| {
            subj.pointer("/digest/sha256")
                .and_then(Value::as_str)
                .map(|d| normalize_sha256_hex(d) == expected_hex)
                .unwrap_or(false)
        });
        if matched {
            return Ok(());
        }
        return Err(format!(
            "artifact digest mismatch: expected sha256:{expected_hex} not found in in-toto subject[].digest.sha256"
        ));
    }

    // Cosign simple signing: critical.image.docker-manifest-digest
    if let Some(docker_digest) = json
        .pointer("/critical/image/docker-manifest-digest")
        .and_then(Value::as_str)
    {
        let actual_hex = normalize_sha256_hex(docker_digest);
        if actual_hex == expected_hex {
            return Ok(());
        }
        return Err(format!(
            "cosign image digest mismatch: expected sha256:{expected_hex}, got sha256:{actual_hex}"
        ));
    }

    if matches!(
        format,
        ProvenanceFormat::SigstoreBundle
            | ProvenanceFormat::NpmAttestation
            | ProvenanceFormat::PypiPep740
    ) {
        return Err(format!(
            "in-toto statement missing subject[].digest.sha256 for expected digest sha256:{expected_hex}"
        ));
    }

    Ok(())
}
