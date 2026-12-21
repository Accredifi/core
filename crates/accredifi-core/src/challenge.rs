use crate::error::{Error, Result};

const HEADER: &str = "ACCREDIFI-CHALLENGE";
const VERSION: &str = "1";
const MAX_CHALLENGE_LEN: usize = 16_384;
const MAX_TOKEN_LEN: usize = 256;

/// Inputs used to build a canonical challenge message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeParams {
    /// Domain that issued the challenge, typically a hostname.
    pub domain: String,
    /// Intended audience, typically an application identifier.
    pub audience: String,
    /// Purpose of the signature, for example `wallet-control`.
    pub purpose: String,
    /// Chain identifier, for example `bitcoin`.
    pub chain: String,
    /// Network identifier, for example `bitcoin`.
    pub network: String,
    /// Optional address bound into the challenge.
    pub address: Option<String>,
    /// Expiry as a non-zero Unix timestamp in seconds.
    pub expires_at: u64,
    /// Non-zero 32-byte nonce.
    pub nonce: [u8; 32],
}

/// Parsed challenge fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// Challenge format version.
    pub version: String,
    /// Domain that issued the challenge.
    pub domain: String,
    /// Intended audience.
    pub audience: String,
    /// Purpose of the signature.
    pub purpose: String,
    /// Chain identifier.
    pub chain: String,
    /// Network identifier.
    pub network: String,
    /// Optional bound address.
    pub address: Option<String>,
    /// Expiry as a Unix timestamp in seconds.
    pub expires_at: u64,
    /// Lowercase hex-encoded 32-byte nonce.
    pub nonce: String,
}

/// Expected values supplied by the consuming application during validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeExpectation {
    /// Expected domain.
    pub domain: String,
    /// Expected audience.
    pub audience: String,
    /// Expected purpose.
    pub purpose: String,
    /// Expected chain identifier, for example `bitcoin`.
    pub chain: String,
    /// Expected network identifier, for example `bitcoin`.
    pub network: String,
    /// Expected bound address, or `None` if the challenge must be unbound.
    pub address: Option<String>,
    /// Caller-supplied current Unix timestamp in seconds.
    pub now: u64,
}

/// Generate a 32-byte nonce using the operating system CSPRNG.
pub fn generate_nonce() -> Result<[u8; 32]> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|err| Error::Nonce(err.to_string()))?;
    Ok(nonce)
}

/// Build a canonical UTF-8 challenge message.
///
/// This does not issue, store, or consume challenges. Single-use enforcement
/// belongs to the consuming application.
pub fn build_challenge(params: &ChallengeParams) -> Result<String> {
    validate_token("domain", &params.domain)?;
    validate_token("audience", &params.audience)?;
    validate_token("purpose", &params.purpose)?;
    validate_token("chain", &params.chain)?;
    validate_token("network", &params.network)?;
    if let Some(address) = &params.address {
        validate_token("address", address)?;
    }
    if params.expires_at == 0 {
        return Err(Error::InvalidChallenge(
            "expires_at must be a positive unix timestamp".to_owned(),
        ));
    }
    if params.nonce == [0u8; 32] {
        return Err(Error::InvalidChallenge(
            "nonce must not be all zeroes".to_owned(),
        ));
    }

    let address = params.address.as_deref().unwrap_or("");
    Ok(format!(
        "{HEADER}\nversion:{VERSION}\ndomain:{}\naudience:{}\npurpose:{}\nchain:{}\nnetwork:{}\naddress:{address}\nexpires_at:{}\nnonce:{}\n",
        params.domain,
        params.audience,
        params.purpose,
        params.chain,
        params.network,
        params.expires_at,
        hex::encode(params.nonce)
    ))
}

/// Parse a challenge and check structure, all binding fields, and expiry.
///
/// Expiry is evaluated against `expectation.now`. This function does not
/// prevent replay.
pub fn validate_challenge(message: &str, expectation: &ChallengeExpectation) -> Result<Challenge> {
    let challenge = parse_challenge(message)?;

    if challenge.domain != expectation.domain {
        return Err(Error::InvalidChallenge("domain mismatch".to_owned()));
    }
    if challenge.audience != expectation.audience {
        return Err(Error::InvalidChallenge("audience mismatch".to_owned()));
    }
    if challenge.purpose != expectation.purpose {
        return Err(Error::InvalidChallenge("purpose mismatch".to_owned()));
    }
    if challenge.chain != expectation.chain {
        return Err(Error::InvalidChallenge("chain mismatch".to_owned()));
    }
    if challenge.network != expectation.network {
        return Err(Error::InvalidChallenge("network mismatch".to_owned()));
    }
    if challenge.address != expectation.address {
        return Err(Error::InvalidChallenge("address mismatch".to_owned()));
    }
    if expectation.now >= challenge.expires_at {
        return Err(Error::ChallengeExpired);
    }

    Ok(challenge)
}

/// Parse a strictly canonical challenge without checking application bindings.
pub fn parse_challenge(message: &str) -> Result<Challenge> {
    if message.len() > MAX_CHALLENGE_LEN {
        return Err(Error::InvalidChallenge(
            "challenge exceeds maximum length".to_owned(),
        ));
    }
    if message.contains('\r') {
        return Err(Error::InvalidChallenge(
            "challenge must use LF line endings".to_owned(),
        ));
    }
    let body = message.strip_suffix('\n').ok_or_else(|| {
        Error::InvalidChallenge("challenge must end with a single newline".to_owned())
    })?;

    let mut lines = body.split('\n');
    if lines.next() != Some(HEADER) {
        return Err(Error::InvalidChallenge(
            "missing challenge header".to_owned(),
        ));
    }

    let version = parse_field(lines.next(), "version")?;
    if version != VERSION {
        return Err(Error::InvalidChallenge(
            "unsupported challenge version".to_owned(),
        ));
    }

    let domain = parse_token_field(lines.next(), "domain")?;
    let audience = parse_token_field(lines.next(), "audience")?;
    let purpose = parse_token_field(lines.next(), "purpose")?;
    let chain = parse_token_field(lines.next(), "chain")?;
    let network = parse_token_field(lines.next(), "network")?;

    let address_raw = parse_field(lines.next(), "address")?;
    let address = if address_raw.is_empty() {
        None
    } else {
        validate_token("address", address_raw)?;
        Some(address_raw.to_owned())
    };

    let expires_raw = parse_field(lines.next(), "expires_at")?;
    let expires_at = parse_canonical_timestamp(expires_raw)?;

    let nonce_raw = parse_field(lines.next(), "nonce")?;
    validate_nonce_hex(nonce_raw)?;

    if lines.next().is_some() {
        return Err(Error::InvalidChallenge(
            "challenge contains unexpected trailing lines".to_owned(),
        ));
    }

    Ok(Challenge {
        version: version.to_owned(),
        domain,
        audience,
        purpose,
        chain,
        network,
        address,
        expires_at,
        nonce: nonce_raw.to_owned(),
    })
}

fn parse_field<'a>(line: Option<&'a str>, expected_key: &str) -> Result<&'a str> {
    let line = line.ok_or_else(|| {
        Error::InvalidChallenge(format!("missing challenge field: {expected_key}"))
    })?;
    let (key, value) = line
        .split_once(':')
        .ok_or_else(|| Error::InvalidChallenge("malformed challenge line".to_owned()))?;
    if key != expected_key {
        return Err(Error::InvalidChallenge(format!(
            "unexpected challenge field: expected {expected_key}"
        )));
    }
    Ok(value)
}

fn parse_token_field(line: Option<&str>, expected_key: &str) -> Result<String> {
    let value = parse_field(line, expected_key)?;
    validate_token(expected_key, value)?;
    Ok(value.to_owned())
}

fn parse_canonical_timestamp(value: &str) -> Result<u64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidChallenge(
            "expires_at must be a canonical positive unix timestamp".to_owned(),
        ));
    }
    let parsed = value.parse::<u64>().map_err(|_| {
        Error::InvalidChallenge("expires_at must be a canonical positive unix timestamp".to_owned())
    })?;
    if parsed == 0 {
        return Err(Error::InvalidChallenge(
            "expires_at must be a canonical positive unix timestamp".to_owned(),
        ));
    }
    Ok(parsed)
}

fn validate_nonce_hex(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::InvalidChallenge(
            "nonce must be 32 bytes of lowercase hex".to_owned(),
        ));
    }
    if value.bytes().all(|b| b == b'0') {
        return Err(Error::InvalidChallenge(
            "nonce must not be all zeroes".to_owned(),
        ));
    }
    Ok(())
}

fn validate_token(name: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidChallenge(format!("{name} is empty")));
    }
    if value.len() > MAX_TOKEN_LEN {
        return Err(Error::InvalidChallenge(format!(
            "{name} exceeds maximum length"
        )));
    }
    if !value.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
        return Err(Error::InvalidChallenge(format!(
            "{name} contains disallowed characters"
        )));
    }
    Ok(())
}
