//! Cryptographic provenance verification for Sigstore, Cosign, npm, and PyPI PEP 740 bundles.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::pkcs8::DecodePublicKey as _;
use ed25519_dalek::Verifier as _;
use pkgwall_core::{
    Ecosystem, ProvenanceBundle, ProvenanceFormat, ProvenancePolicy, TrustedKeyConfig,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use x509_parser::extensions::GeneralName;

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
                let sig = sig.normalize_s();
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
    cert_chain_der: Vec<Vec<u8>>,
    has_rekor_entry: bool,
}

/// Verifies a provenance bundle using the full [`ProvenancePolicy`], supporting both
/// static `trusted_public_keys` and Keyless Sigstore (Fulcio X.509 OIDC + Rekor).
pub fn verify_provenance_with_policy(
    bundle: &ProvenanceBundle,
    policy: &ProvenancePolicy,
    expected_digest: Option<&str>,
    ecosystem: Ecosystem,
    package_name: &str,
) -> Result<(), String> {
    let keyless_configured = !policy.trusted_root_certs_pem.is_empty()
        || !policy.allowed_oidc_issuers.is_empty()
        || !policy.allowed_identities.is_empty();

    if policy.trusted_public_keys.is_empty() && !keyless_configured {
        return Err(
            "no trusted public keys or OIDC policies configured for provenance verification"
                .to_string(),
        );
    }

    if !policy.trusted_public_keys.is_empty() {
        match verify_provenance(
            bundle,
            &policy.trusted_public_keys,
            expected_digest,
            ecosystem,
            package_name,
        ) {
            Ok(()) => return Ok(()),
            Err(err) if !keyless_configured => return Err(err),
            Err(_) => {}
        }
    }

    verify_keyless_sigstore(bundle, policy, expected_digest)
}

fn verify_keyless_sigstore(
    bundle: &ProvenanceBundle,
    policy: &ProvenancePolicy,
    expected_digest: Option<&str>,
) -> Result<(), String> {
    let extracted = extract_bundle_material(bundle)?;
    if extracted.signature.is_empty() {
        return Err("provenance bundle contains an empty signature".to_string());
    }
    if policy.require_rekor_entry && !extracted.has_rekor_entry {
        return Err("provenance bundle missing Rekor transparency log entry".to_string());
    }

    let leaf_der = if let Some(ref der) = extracted.embedded_cert_der {
        der.clone()
    } else if let Some(ref pem) = extracted.embedded_cert_pem {
        let (_, parsed_pem) = x509_parser::pem::parse_x509_pem(pem.as_bytes())
            .map_err(|e| format!("invalid leaf X.509 PEM: {e}"))?;
        parsed_pem.contents
    } else if let Some(first) = extracted.cert_chain_der.first() {
        first.clone()
    } else {
        return Err(
            "keyless Sigstore verification requires an embedded X.509 signing certificate"
                .to_string(),
        );
    };

    let (_, leaf_cert) = x509_parser::parse_x509_certificate(&leaf_der)
        .map_err(|e| format!("invalid leaf X.509 certificate DER: {e}"))?;

    if !policy.trusted_root_certs_pem.is_empty() {
        verify_cert_chain_against_roots(
            &leaf_der,
            &leaf_cert,
            &extracted.cert_chain_der,
            &policy.trusted_root_certs_pem,
        )?;
    }

    if !policy.allowed_oidc_issuers.is_empty() {
        let issuer = extract_fulcio_oidc_issuer(&leaf_cert)
            .ok_or_else(|| "leaf Fulcio certificate missing OIDC issuer extension".to_string())?;
        let issuer_ok = policy
            .allowed_oidc_issuers
            .iter()
            .any(|pat| uri_wildcard_match(pat.trim(), &issuer));
        if !issuer_ok {
            return Err(format!(
                "certificate OIDC issuer '{issuer}' is not in allowed_oidc_issuers"
            ));
        }
    }

    if !policy.allowed_identities.is_empty() {
        let sans = extract_san_identities(&leaf_cert);
        if sans.is_empty() {
            return Err("leaf certificate missing SubjectAlternativeName identity".to_string());
        }
        let san_ok = sans.iter().any(|san| {
            policy
                .allowed_identities
                .iter()
                .any(|pat| uri_wildcard_match(pat.trim(), san))
        });
        if !san_ok {
            return Err(format!(
                "certificate identities {:?} do not match allowed_identities",
                sans
            ));
        }
    }

    let leaf_vk =
        ParsedVerifyingKey::from_spki_der(leaf_cert.tbs_certificate.subject_pki.raw, None)?;
    let messages_to_try = build_signed_messages(bundle.format, &extracted);
    if !messages_to_try
        .iter()
        .any(|msg| leaf_vk.verify(msg, &extracted.signature).is_ok())
    {
        return Err("keyless Fulcio certificate signature verification failed".to_string());
    }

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

fn verify_cert_chain_against_roots(
    leaf_der: &[u8],
    leaf_cert: &x509_parser::certificate::X509Certificate<'_>,
    chain_der: &[Vec<u8>],
    roots_pem: &[String],
) -> Result<(), String> {
    let mut trusted_roots: Vec<Vec<u8>> = Vec::new();
    for pem_str in roots_pem {
        for pem_res in x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes()) {
            let pem = pem_res.map_err(|e| format!("invalid root CA PEM: {e}"))?;
            trusted_roots.push(pem.contents);
        }
    }
    if trusted_roots.is_empty() {
        return Err("no valid root CA certificates in trusted_root_certs_pem".to_string());
    }

    // Parse optional intermediates from bundle chain (skipping leaf at index 0 if identical)
    let mut intermediates: Vec<Vec<u8>> = Vec::new();
    for der in chain_der {
        if der.as_slice() != leaf_der {
            intermediates.push(der.clone());
        }
    }

    // Try direct signing by root first, then via one intermediate CA
    for root_der in &trusted_roots {
        let (_, root_cert) = x509_parser::parse_x509_certificate(root_der)
            .map_err(|e| format!("invalid root CA DER: {e}"))?;
        if let Ok(Some(bc)) = root_cert.basic_constraints() {
            if !bc.value.ca {
                continue;
            }
        }
        if verify_cert_signed_by(leaf_cert, &root_cert).is_ok() {
            return Ok(());
        }
        for inter_der in &intermediates {
            if let Ok((_, inter_cert)) = x509_parser::parse_x509_certificate(inter_der) {
                if inter_cert.is_ca()
                    && verify_cert_signed_by(&inter_cert, &root_cert).is_ok()
                    && verify_cert_signed_by(leaf_cert, &inter_cert).is_ok()
                {
                    return Ok(());
                }
            }
        }
    }

    Err("Fulcio certificate chain did not verify against trusted_root_certs_pem".to_string())
}

fn verify_cert_signed_by(
    child: &x509_parser::certificate::X509Certificate<'_>,
    issuer: &x509_parser::certificate::X509Certificate<'_>,
) -> Result<(), String> {
    if child.issuer() != issuer.subject() {
        return Err("issuer DN mismatch".to_string());
    }
    let issuer_vk =
        ParsedVerifyingKey::from_spki_der(issuer.tbs_certificate.subject_pki.raw, None)?;
    issuer_vk.verify(
        child.tbs_certificate.as_ref(),
        child.signature_value.data.as_ref(),
    )
}

fn extract_fulcio_oidc_issuer(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Option<String> {
    // Prefer Fulcio Issuer v2 (1.3.6.1.4.1.57264.1.8 - DER UTF8String) over v1 (1.3.6.1.4.1.57264.1.1)
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == "1.3.6.1.4.1.57264.1.8" {
            if let Some(s) = decode_der_utf8_string(ext.value) {
                return Some(s);
            }
        }
    }
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == "1.3.6.1.4.1.57264.1.1" {
            if let Ok(s) = std::str::from_utf8(ext.value) {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }
    None
}

fn decode_der_utf8_string(der: &[u8]) -> Option<String> {
    if der.len() < 2 || der[0] != 0x0c {
        return None;
    }
    let (len, offset) = if der[1] & 0x80 == 0 {
        (der[1] as usize, 2)
    } else {
        let num_bytes = (der[1] & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || der.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &der[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = offset.checked_add(len)?;
    if end > der.len() {
        return None;
    }
    std::str::from_utf8(&der[offset..end])
        .ok()
        .map(|s| s.trim().to_string())
}

/// Matches URI/email identity patterns where `*` matches any sequence of characters
/// (including `/` and leading `.` in `.github/workflows/...`) and `?` matches any single byte.
fn uri_wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            while pi < p.len() && p[pi] == b'*' {
                pi += 1;
            }
            star_pi = Some(pi);
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn extract_san_identities(cert: &x509_parser::certificate::X509Certificate<'_>) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::URI(uri) => out.push((*uri).to_string()),
                GeneralName::RFC822Name(email) => out.push((*email).to_string()),
                _ => {}
            }
        }
    }
    out
}

fn build_signed_messages(format: ProvenanceFormat, extracted: &ExtractedBundle) -> Vec<Vec<u8>> {
    if let Some(ref ptype) = extracted.dsse_payload_type {
        vec![dsse_pae(ptype, &extracted.payload)]
    } else if matches!(
        format,
        ProvenanceFormat::SigstoreBundle
            | ProvenanceFormat::NpmAttestation
            | ProvenanceFormat::PypiPep740
    ) {
        vec![
            dsse_pae("application/vnd.in-toto+json", &extracted.payload),
            extracted.payload.clone(),
        ]
    } else {
        vec![
            extracted.payload.clone(),
            dsse_pae("application/vnd.in-toto+json", &extracted.payload),
        ]
    }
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
    let messages_to_try = build_signed_messages(bundle.format, &extracted);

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
        cert_chain_der: Vec::new(),
        has_rekor_entry: bundle
            .rekor_log_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty()),
    };

    let Some(ref raw_json) = bundle.raw_json else {
        return Ok(out);
    };

    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid provenance raw_json: {e}"))?;

    // npm attestations sometimes wrap the Sigstore bundle under `.bundle`
    let root = parsed.get("bundle").unwrap_or(&parsed);

    if let Some(certs) = root
        .pointer("/verificationMaterial/x509CertificateChain/certificates")
        .and_then(Value::as_array)
    {
        for cert_obj in certs {
            if let Some(raw_b64) = cert_obj.get("rawBytes").and_then(Value::as_str) {
                if let Ok(der) = B64.decode(raw_b64.trim()) {
                    out.cert_chain_der.push(der);
                }
            }
        }
    }
    if root
        .pointer("/verificationMaterial/tlogEntries")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty())
        || root
            .pointer("/verification_material/tlog_entries")
            .and_then(Value::as_array)
            .is_some_and(|arr| !arr.is_empty())
    {
        out.has_rekor_entry = true;
    }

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
