use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

pub const SESSION_COOKIE_NAME: &str = "home_session";
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";
pub const OWNER_PRINCIPAL: &str = "local-owner";

const OWNER_USER_ID: Uuid = Uuid::from_u128(0x686f_6d65_0000_0000_0000_0000_0000_0001);
const DEFAULT_ENROLLMENT_TTL_MS: u64 = 5 * 60 * 1000;
const DEFAULT_SESSION_TTL_MS: u64 = 12 * 60 * 60 * 1000;
const DEFAULT_SESSION_IDLE_MS: u64 = 30 * 60 * 1000;
const DEFAULT_CEREMONY_TTL_MS: u64 = 60 * 1000;
const MAX_PENDING_CEREMONIES: usize = 8;
const MAX_SESSIONS: usize = 16;

pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Deterministic clock for tests and budget checks.
#[derive(Debug)]
pub struct FixedClock {
    now_ms: std::sync::atomic::AtomicU64,
}

impl FixedClock {
    pub fn new(now_ms: u64) -> Self {
        Self {
            now_ms: std::sync::atomic::AtomicU64::new(now_ms),
        }
    }

    pub fn advance(&self, delta_ms: u64) {
        self.now_ms
            .fetch_add(delta_ms, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn set(&self, now_ms: u64) {
        self.now_ms
            .store(now_ms, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub rp_id: String,
    pub rp_origin: String,
    pub enrollment_code_ttl_ms: u64,
    pub session_ttl_ms: u64,
    pub session_idle_ms: u64,
    pub ceremony_ttl_ms: u64,
    pub state_file: Option<PathBuf>,
    pub remote_rp_id: Option<String>,
    pub remote_origin: Option<String>,
    pub remote_state_file: Option<PathBuf>,
}

impl AuthConfig {
    pub fn new(rp_id: impl Into<String>, rp_origin: impl Into<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            rp_origin: rp_origin.into(),
            enrollment_code_ttl_ms: DEFAULT_ENROLLMENT_TTL_MS,
            session_ttl_ms: DEFAULT_SESSION_TTL_MS,
            session_idle_ms: DEFAULT_SESSION_IDLE_MS,
            ceremony_ttl_ms: DEFAULT_CEREMONY_TTL_MS,
            state_file: None,
            remote_rp_id: None,
            remote_origin: None,
            remote_state_file: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    Configuration(String),
    InvalidCode,
    CodeExpired,
    AlreadyEnrolled,
    NotEnrolled,
    RemoteNotConfigured,
    RemoteCredentialMissing,
    RemotePrincipalMismatch,
    RemoteChallengeInvalid,
    RemoteChallengeExpired,
    RemoteTooManyChallenges,
    RemoteVerificationFailed,
    CeremonyInvalid,
    CeremonyExpired,
    RegistrationInvalid,
    VerificationFailed,
    TooManyCeremonies,
    Entropy,
    StateStore(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(reason) => write!(f, "authentication configuration error: {reason}"),
            Self::InvalidCode => f.write_str("invalid enrollment code"),
            Self::CodeExpired => f.write_str("enrollment code expired"),
            Self::AlreadyEnrolled => f.write_str("owner passkey is already enrolled"),
            Self::NotEnrolled => f.write_str("no owner passkey is enrolled"),
            Self::RemoteNotConfigured => f.write_str("remote control is not configured"),
            Self::RemoteCredentialMissing => f.write_str("no remote credential is enrolled"),
            Self::RemotePrincipalMismatch => f.write_str("remote principal mismatch"),
            Self::RemoteChallengeInvalid => f.write_str("invalid remote challenge"),
            Self::RemoteChallengeExpired => f.write_str("remote challenge expired"),
            Self::RemoteTooManyChallenges => f.write_str("too many pending remote challenges"),
            Self::RemoteVerificationFailed => f.write_str("remote verification failed"),
            Self::CeremonyInvalid => f.write_str("invalid authentication ceremony"),
            Self::CeremonyExpired => f.write_str("authentication ceremony expired"),
            Self::RegistrationInvalid => f.write_str("credential registration was rejected"),
            Self::VerificationFailed => f.write_str("authentication verification failed"),
            Self::TooManyCeremonies => f.write_str("too many pending authentication ceremonies"),
            Self::Entropy => f.write_str("system entropy is unavailable"),
            Self::StateStore(reason) => write!(f, "owner credential store error: {reason}"),
        }
    }
}

impl std::error::Error for AuthError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    pub token: String,
    pub csrf_token: String,
    pub principal: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedSession {
    pub token: String,
    pub csrf_token: String,
    pub principal: String,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StartCeremony {
    pub ceremony_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct StartLogin {
    pub login_id: String,
    pub challenge: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteCredentialInfo {
    pub credential_id: String,
    pub fingerprint: String,
    pub principal: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRemoteAssertion {
    pub verified: bool,
    pub credential_id: String,
    pub origin: String,
    pub rp_id: String,
    pub user_verification: bool,
    pub fingerprint: String,
}

#[derive(Debug, Clone)]
struct PendingRemoteChallenge {
    challenge: Vec<u8>,
    principal: String,
    credential_id: String,
    origin: String,
    rp_id: String,
    expires_utc_ms: u64,
}

#[derive(Debug, Clone)]
struct RemoteCredential {
    passkey: Passkey,
    credential_id: String,
    fingerprint: String,
    principal: String,
}

#[derive(Serialize, Deserialize)]
struct PersistedRemoteCredential {
    v: u8,
    principal: String,
    passkey: Passkey,
}

#[derive(Debug, Clone)]
struct PendingCode {
    code: String,
    expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CeremonyKind {
    Enroll,
    Recovery,
}

struct PendingEnrollment {
    state: PasskeyRegistration,
    expires_at_ms: u64,
    kind: CeremonyKind,
}

struct PendingLogin {
    state: PasskeyAuthentication,
    expires_at_ms: u64,
}

#[derive(Debug, Clone)]
struct Session {
    token: String,
    csrf_token: String,
    principal: String,
    expires_at_ms: u64,
    last_seen_ms: u64,
}

struct AuthInner {
    webauthn: Webauthn,
    passkey: Option<Passkey>,
    enrollment_code: Option<PendingCode>,
    enroll_ceremonies: HashMap<String, PendingEnrollment>,
    login_ceremonies: HashMap<String, PendingLogin>,
    sessions: HashMap<String, Session>,
    session_order: VecDeque<String>,
    remote_webauthn: Option<Webauthn>,
    remote_origin: Option<String>,
    remote_rp_id: Option<String>,
    remote_state_file: Option<PathBuf>,
    remote_credential: Option<RemoteCredential>,
    remote_challenges: HashMap<String, PendingRemoteChallenge>,
    remote_challenge_order: VecDeque<String>,
}

pub struct AuthService {
    clock: Arc<dyn Clock>,
    config: AuthConfig,
    inner: Mutex<AuthInner>,
}

#[derive(Serialize, Deserialize)]
struct PersistedPasskey {
    v: u8,
    passkey: Passkey,
}

impl AuthService {
    pub fn new(config: AuthConfig, clock: Arc<dyn Clock>) -> Result<Self, AuthError> {
        validate_config(&config)?;
        let origin = Url::parse(&config.rp_origin)
            .map_err(|_| AuthError::Configuration("rp_origin must be a valid URL".into()))?;
        if origin.scheme() != "https" {
            return Err(AuthError::Configuration(
                "rp_origin must use https".into(),
            ));
        }
        if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
            return Err(AuthError::Configuration(
                "rp_origin must be an origin without path, query or fragment".into(),
            ));
        }
        let builder = WebauthnBuilder::new(&config.rp_id, &origin)
            .map_err(|_| AuthError::Configuration("rp_id must be an effective domain of rp_origin".into()))?
            .rp_name("Home")
            .allow_subdomains(false)
            .allow_any_port(false)
            .timeout(std::time::Duration::from_millis(config.ceremony_ttl_ms.min(60_000).max(1_000)));
        let webauthn = builder
            .build()
            .map_err(|_| AuthError::Configuration("webauthn configuration rejected".into()))?;
        let passkey = match &config.state_file {
            Some(path) => load_passkey(path)?,
            None => None,
        };
        let (remote_webauthn, remote_origin, remote_rp_id) = build_remote_config(&config)?;
        let remote_credential = match &config.remote_state_file {
            Some(path) if remote_webauthn.is_some() => load_remote_credential(path)?,
            _ => None,
        };
        let remote_state_file = config.remote_state_file.clone();
        Ok(Self {
            clock,
            config,
            inner: Mutex::new(AuthInner {
                webauthn,
                passkey,
                remote_webauthn,
                remote_origin,
                remote_rp_id,
                remote_state_file,
                remote_credential,
                remote_challenges: HashMap::new(),
                remote_challenge_order: VecDeque::new(),
                enrollment_code: None,
                enroll_ceremonies: HashMap::new(),
                login_ceremonies: HashMap::new(),
                sessions: HashMap::new(),
                session_order: VecDeque::new(),
            }),
        })
    }

    pub fn clock(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }

    pub fn is_enrolled(&self) -> bool {
        self.inner.lock().expect("auth lock").passkey.is_some()
    }

    pub fn issue_enrollment_code(&self) -> Result<String, AuthError> {
        let code = random_hex(16)?;
        self.set_enrollment_code(code.clone());
        Ok(code)
    }

    /// Installs a console/config-provided single-use enrollment or recovery code.
    pub fn set_enrollment_code(&self, code: String) {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        inner.enrollment_code = Some(PendingCode {
            code,
            expires_at_ms: now.saturating_add(self.config.enrollment_code_ttl_ms),
        });
    }

    /// Begins first-time owner enrollment using the single-use console code.
    pub fn start_enrollment(&self, code: &str) -> Result<StartCeremony, AuthError> {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        if inner.passkey.is_some() {
            return Err(AuthError::AlreadyEnrolled);
        }
        consume_enrollment_code(&mut inner, code, now)?;
        cleanup_ceremonies(&mut inner, now);
        if inner.enroll_ceremonies.len() >= MAX_PENDING_CEREMONIES {
            return Err(AuthError::TooManyCeremonies);
        }
        let webauthn = inner.webauthn.clone();
        let (challenge, state) = webauthn
            .start_passkey_registration(OWNER_USER_ID, OWNER_PRINCIPAL, "Local owner", None)
            .map_err(|_| AuthError::Configuration("registration challenge failed".into()))?;
        let ceremony_id = random_hex(16)?;
        inner.enroll_ceremonies.insert(
            ceremony_id.clone(),
            PendingEnrollment {
                state,
                expires_at_ms: now.saturating_add(self.config.ceremony_ttl_ms),
                kind: CeremonyKind::Enroll,
            },
        );
        let challenge = serde_json::to_value(challenge)
            .map_err(|_| AuthError::Configuration("challenge serialization failed".into()))?;
        Ok(StartCeremony {
            ceremony_id,
            challenge,
        })
    }

    pub fn finish_enrollment(
        &self,
        ceremony_id: &str,
        credential: RegisterPublicKeyCredential,
    ) -> Result<SessionInfo, AuthError> {
        let now = self.clock.now_ms();
        let passkey = {
            let mut inner = self.inner.lock().expect("auth lock");
            if inner.passkey.is_some() {
                return Err(AuthError::AlreadyEnrolled);
            }
            let ceremony = inner
                .enroll_ceremonies
                .remove(ceremony_id)
                .ok_or(AuthError::CeremonyInvalid)?;
            if ceremony.kind != CeremonyKind::Enroll {
                return Err(AuthError::CeremonyInvalid);
            }
            if now >= ceremony.expires_at_ms {
                return Err(AuthError::CeremonyExpired);
            }
            let webauthn = inner.webauthn.clone();
            let passkey = webauthn
                .finish_passkey_registration(&credential, &ceremony.state)
                .map_err(|_| AuthError::RegistrationInvalid)?;
            store_passkey(self.config.state_file.as_deref(), &passkey)?;
            inner.passkey = Some(passkey.clone());
            inner.enrollment_code = None;
            passkey
        };
        let _ = passkey;
        self.create_session()
    }

    /// Begins offline recovery by enrolling a replacement passkey using a fresh
    /// single-use console code. All existing sessions are revoked on completion.
    pub fn start_recovery(&self, code: &str) -> Result<StartCeremony, AuthError> {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        if inner.passkey.is_none() {
            return Err(AuthError::NotEnrolled);
        }
        consume_enrollment_code(&mut inner, code, now)?;
        cleanup_ceremonies(&mut inner, now);
        if inner.enroll_ceremonies.len() >= MAX_PENDING_CEREMONIES {
            return Err(AuthError::TooManyCeremonies);
        }
        let webauthn = inner.webauthn.clone();
        let (challenge, state) = webauthn
            .start_passkey_registration(OWNER_USER_ID, OWNER_PRINCIPAL, "Local owner", None)
            .map_err(|_| AuthError::Configuration("registration challenge failed".into()))?;
        let ceremony_id = random_hex(16)?;
        inner.enroll_ceremonies.insert(
            ceremony_id.clone(),
            PendingEnrollment {
                state,
                expires_at_ms: now.saturating_add(self.config.ceremony_ttl_ms),
                kind: CeremonyKind::Recovery,
            },
        );
        let challenge = serde_json::to_value(challenge)
            .map_err(|_| AuthError::Configuration("challenge serialization failed".into()))?;
        Ok(StartCeremony {
            ceremony_id,
            challenge,
        })
    }

    pub fn finish_recovery(
        &self,
        ceremony_id: &str,
        credential: RegisterPublicKeyCredential,
    ) -> Result<SessionInfo, AuthError> {
        let now = self.clock.now_ms();
        {
            let mut inner = self.inner.lock().expect("auth lock");
            if inner.passkey.is_none() {
                return Err(AuthError::NotEnrolled);
            }
            let ceremony = inner
                .enroll_ceremonies
                .remove(ceremony_id)
                .ok_or(AuthError::CeremonyInvalid)?;
            if ceremony.kind != CeremonyKind::Recovery {
                return Err(AuthError::CeremonyInvalid);
            }
            if now >= ceremony.expires_at_ms {
                return Err(AuthError::CeremonyExpired);
            }
            let webauthn = inner.webauthn.clone();
            let passkey = webauthn
                .finish_passkey_registration(&credential, &ceremony.state)
                .map_err(|_| AuthError::RegistrationInvalid)?;
            store_passkey(self.config.state_file.as_deref(), &passkey)?;
            inner.passkey = Some(passkey);
            inner.enrollment_code = None;
            inner.login_ceremonies.clear();
            inner.sessions.clear();
            inner.session_order.clear();
        }
        self.create_session()
    }

    pub fn start_login(&self) -> Result<StartLogin, AuthError> {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        let Some(passkey) = inner.passkey.clone() else {
            return Err(AuthError::NotEnrolled);
        };
        cleanup_login_ceremonies(&mut inner, now);
        if inner.login_ceremonies.len() >= MAX_PENDING_CEREMONIES {
            return Err(AuthError::TooManyCeremonies);
        }
        let webauthn = inner.webauthn.clone();
        let (challenge, state) = webauthn
            .start_passkey_authentication(std::slice::from_ref(&passkey))
            .map_err(|_| AuthError::Configuration("authentication challenge failed".into()))?;
        let login_id = random_hex(16)?;
        inner.login_ceremonies.insert(
            login_id.clone(),
            PendingLogin {
                state,
                expires_at_ms: now.saturating_add(self.config.ceremony_ttl_ms),
            },
        );
        let challenge = serde_json::to_value(challenge)
            .map_err(|_| AuthError::Configuration("challenge serialization failed".into()))?;
        Ok(StartLogin {
            login_id,
            challenge,
        })
    }

    pub fn finish_login(
        &self,
        login_id: &str,
        credential: PublicKeyCredential,
    ) -> Result<SessionInfo, AuthError> {
        let now = self.clock.now_ms();
        {
            let mut inner = self.inner.lock().expect("auth lock");
            let ceremony = inner
                .login_ceremonies
                .remove(login_id)
                .ok_or(AuthError::CeremonyInvalid)?;
            if now >= ceremony.expires_at_ms {
                return Err(AuthError::CeremonyExpired);
            }
            let Some(passkey) = inner.passkey.clone() else {
                return Err(AuthError::NotEnrolled);
            };
            let webauthn = inner.webauthn.clone();
            let result = webauthn
                .finish_passkey_authentication(&credential, &ceremony.state)
                .map_err(|_| AuthError::VerificationFailed)?;
            if !result.user_verified() {
                return Err(AuthError::VerificationFailed);
            }
            let mut updated = passkey;
            let changed = updated.update_credential(&result).unwrap_or(false);
            if changed || result.needs_update() {
                store_passkey(self.config.state_file.as_deref(), &updated)?;
            }
            inner.passkey = Some(updated);
        }
        self.create_session()
    }

    pub fn authenticate_session(&self, token: &str) -> Option<AuthenticatedSession> {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        let expired = {
            let session = inner.sessions.get(token)?;
            let idle_expired = now.saturating_sub(session.last_seen_ms) > self.config.session_idle_ms;
            now >= session.expires_at_ms || idle_expired
        };
        if expired {
            inner.sessions.remove(token);
            inner.session_order.retain(|item| item != token);
            return None;
        }
        if let Some(session) = inner.sessions.get_mut(token) {
            session.last_seen_ms = now;
            return Some(AuthenticatedSession {
                token: session.token.clone(),
                csrf_token: session.csrf_token.clone(),
                principal: session.principal.clone(),
                expires_at_ms: session.expires_at_ms,
            });
        }
        None
    }

    pub fn revoke_session(&self, token: &str) -> bool {
        let mut inner = self.inner.lock().expect("auth lock");
        let removed = inner.sessions.remove(token).is_some();
        inner.session_order.retain(|item| item != token);
        removed
    }

    pub fn revoke_all_sessions(&self) -> usize {
        let mut inner = self.inner.lock().expect("auth lock");
        let count = inner.sessions.len();
        inner.sessions.clear();
        inner.session_order.clear();
        count
    }

    pub fn verify_csrf(session: &AuthenticatedSession, provided: &str) -> bool {
        constant_time_eq(session.csrf_token.as_bytes(), provided.as_bytes())
    }

    pub fn session_cookie(token: &str, max_age_secs: u64) -> String {
        format!(
            "{SESSION_COOKIE_NAME}={token}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age_secs}"
        )
    }

    pub fn clear_session_cookie() -> String {
        format!(
            "{SESSION_COOKIE_NAME}=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
        )
    }

    pub fn session_max_age_secs(&self) -> u64 {
        self.config.session_ttl_ms / 1000
    }

    pub fn remote_configured(&self) -> bool {
        self.inner.lock().expect("auth lock").remote_origin.is_some()
    }

    pub fn remote_expected(&self) -> Option<(String, String)> {
        let inner = self.inner.lock().expect("auth lock");
        Some((inner.remote_origin.clone()?, inner.remote_rp_id.clone()?))
    }

    pub fn remote_credential_info(&self) -> Option<RemoteCredentialInfo> {
        let inner = self.inner.lock().expect("auth lock");
        let credential = inner.remote_credential.as_ref()?;
        Some(RemoteCredentialInfo {
            credential_id: credential.credential_id.clone(),
            fingerprint: credential.fingerprint.clone(),
            principal: credential.principal.clone(),
        })
    }

    /// Installs the separately provisioned remote WebAuthn credential through
    /// the local trusted service. The remote credential is never the local
    /// owner passkey and is bound to the single local owner principal.
    pub fn install_remote_credential(
        &self,
        passkey: Passkey,
        principal: &str,
    ) -> Result<RemoteCredentialInfo, AuthError> {
        let mut inner = self.inner.lock().expect("auth lock");
        if inner.remote_origin.is_none() {
            return Err(AuthError::RemoteNotConfigured);
        }
        if principal != OWNER_PRINCIPAL {
            return Err(AuthError::RemotePrincipalMismatch);
        }
        let credential_id = general_purpose::URL_SAFE_NO_PAD.encode(passkey.cred_id());
        let fingerprint = remote_credential_fingerprint(&credential_id);
        let credential = RemoteCredential {
            passkey,
            credential_id,
            fingerprint,
            principal: principal.to_string(),
        };
        store_remote_credential(inner.remote_state_file.as_deref(), &credential)?;
        inner.remote_credential = Some(credential.clone());
        inner.remote_challenges.clear();
        inner.remote_challenge_order.clear();
        Ok(RemoteCredentialInfo {
            credential_id: credential.credential_id,
            fingerprint: credential.fingerprint,
            principal: credential.principal,
        })
    }

    pub fn remote_prepare_challenge(
        &self,
        principal: &str,
        credential_id: &str,
        origin: &str,
        rp_id: &str,
        challenge_id: &str,
        challenge_b64: &str,
        expires_utc_ms: u64,
    ) -> Result<(), AuthError> {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        let (Some(remote_origin), Some(remote_rp_id)) =
            (inner.remote_origin.as_deref(), inner.remote_rp_id.as_deref())
        else {
            return Err(AuthError::RemoteNotConfigured);
        };
        if principal != OWNER_PRINCIPAL {
            return Err(AuthError::RemotePrincipalMismatch);
        }
        let Some(credential) = inner.remote_credential.as_ref() else {
            return Err(AuthError::RemoteCredentialMissing);
        };
        if credential.principal != principal {
            return Err(AuthError::RemotePrincipalMismatch);
        }
        if credential.credential_id != credential_id {
            return Err(AuthError::RemoteCredentialMissing);
        }
        if origin != remote_origin || rp_id != remote_rp_id {
            return Err(AuthError::RemoteChallengeInvalid);
        }
        if challenge_id.is_empty() {
            return Err(AuthError::RemoteChallengeInvalid);
        }
        let challenge = general_purpose::STANDARD
            .decode(challenge_b64)
            .map_err(|_| AuthError::RemoteChallengeInvalid)?;
        if challenge.len() != 32 {
            return Err(AuthError::RemoteChallengeInvalid);
        }
        if now >= expires_utc_ms {
            return Err(AuthError::RemoteChallengeExpired);
        }
        inner
            .remote_challenges
            .retain(|_, pending| now < pending.expires_utc_ms);
        let stale: Vec<String> = {
            let challenges = &inner.remote_challenges;
            inner
                .remote_challenge_order
                .iter()
                .filter(|id| !challenges.contains_key(*id))
                .cloned()
                .collect()
        };
        for stale in stale {
            inner
                .remote_challenge_order
                .retain(|id| *id != stale);
        }
        if inner.remote_challenges.len() >= MAX_PENDING_CEREMONIES {
            return Err(AuthError::RemoteTooManyChallenges);
        }
        inner
            .remote_challenge_order
            .retain(|id| id != challenge_id);
        inner.remote_challenge_order.push_back(challenge_id.to_string());
        inner.remote_challenges.insert(
            challenge_id.to_string(),
            PendingRemoteChallenge {
                challenge,
                principal: principal.to_string(),
                credential_id: credential_id.to_string(),
                origin: origin.to_string(),
                rp_id: rp_id.to_string(),
                expires_utc_ms,
            },
        );
        while inner.remote_challenges.len() > MAX_PENDING_CEREMONIES {
            if let Some(oldest) = inner.remote_challenge_order.pop_front() {
                inner.remote_challenges.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Verifies a remote WebAuthn assertion against the separately enrolled
    /// remote credential, the exact configured remote origin/RP ID and the
    /// single-use board challenge. Returns only after cryptographic user
    /// verification succeeds.
    pub fn remote_verify_assertion(
        &self,
        principal: &str,
        challenge_id: &str,
        credential_id: &str,
        response: &PublicKeyCredential,
    ) -> Result<VerifiedRemoteAssertion, AuthError> {
        let now = self.clock.now_ms();
        let mut inner = self.inner.lock().expect("auth lock");
        let (Some(remote_origin), Some(remote_rp_id)) =
            (inner.remote_origin.clone(), inner.remote_rp_id.clone())
        else {
            return Err(AuthError::RemoteNotConfigured);
        };
        if principal != OWNER_PRINCIPAL {
            return Err(AuthError::RemotePrincipalMismatch);
        }
        let Some(credential) = inner.remote_credential.clone() else {
            return Err(AuthError::RemoteCredentialMissing);
        };
        if credential.principal != principal {
            return Err(AuthError::RemotePrincipalMismatch);
        }
        let Some(pending) = inner.remote_challenges.remove(challenge_id) else {
            return Err(AuthError::RemoteChallengeInvalid);
        };
        inner
            .remote_challenge_order
            .retain(|id| id != challenge_id);
        if pending.principal != principal
            || pending.credential_id != credential_id
            || credential.credential_id != credential_id
            || pending.origin != remote_origin
            || pending.rp_id != remote_rp_id
        {
            return Err(AuthError::RemoteChallengeInvalid);
        }
        if now >= pending.expires_utc_ms {
            return Err(AuthError::RemoteChallengeExpired);
        }
        let webauthn = inner
            .remote_webauthn
            .as_ref()
            .ok_or(AuthError::RemoteNotConfigured)?;
        let passkey = credential.passkey.clone();
        let (_, state) = webauthn
            .start_passkey_authentication(std::slice::from_ref(&passkey))
            .map_err(|_| AuthError::RemoteVerificationFailed)?;
        let mut state_value =
            serde_json::to_value(&state).map_err(|_| AuthError::RemoteVerificationFailed)?;
        state_value["ast"]["challenge"] = serde_json::Value::String(general_purpose::URL_SAFE_NO_PAD.encode(&pending.challenge));
        let state: PasskeyAuthentication = serde_json::from_value(state_value)
            .map_err(|_| AuthError::RemoteVerificationFailed)?;
        let result = webauthn
            .finish_passkey_authentication(response, &state)
            .map_err(|_| AuthError::RemoteVerificationFailed)?;
        if !result.user_verified() {
            return Err(AuthError::RemoteVerificationFailed);
        }
        if result.cred_id() != passkey.cred_id() {
            return Err(AuthError::RemoteVerificationFailed);
        }
        let mut updated = passkey;
        let changed = updated.update_credential(&result).unwrap_or(false);
        let updated_credential = RemoteCredential {
            passkey: updated,
            credential_id: credential.credential_id.clone(),
            fingerprint: credential.fingerprint.clone(),
            principal: credential.principal.clone(),
        };
        if changed || result.needs_update() {
            store_remote_credential(inner.remote_state_file.as_deref(), &updated_credential)?;
        }
        inner.remote_credential = Some(updated_credential);
        Ok(VerifiedRemoteAssertion {
            verified: true,
            credential_id: credential.credential_id,
            origin: remote_origin.to_string(),
            rp_id: remote_rp_id.to_string(),
            user_verification: true,
            fingerprint: credential.fingerprint,
        })
    }

    pub fn remote_clear_challenges(&self) {
        let mut inner = self.inner.lock().expect("auth lock");
        inner.remote_challenges.clear();
        inner.remote_challenge_order.clear();
    }

    fn create_session(&self) -> Result<SessionInfo, AuthError> {
        let now = self.clock.now_ms();
        let token = random_hex(32)?;
        let csrf_token = random_hex(32)?;
        self.create_session_with_tokens(now, token, csrf_token)
    }

    fn create_session_with_tokens(
        &self,
        now: u64,
        token: String,
        csrf_token: String,
    ) -> Result<SessionInfo, AuthError> {
        let expires_at_ms = now.saturating_add(self.config.session_ttl_ms);
        let mut inner = self.inner.lock().expect("auth lock");
        cleanup_sessions(&mut inner, now, self.config.session_idle_ms);
        inner.session_order.push_back(token.clone());
        inner.sessions.insert(
            token.clone(),
            Session {
                token: token.clone(),
                csrf_token: csrf_token.clone(),
                principal: OWNER_PRINCIPAL.to_string(),
                expires_at_ms,
                last_seen_ms: now,
            },
        );
        while inner.sessions.len() > MAX_SESSIONS {
            if let Some(oldest) = inner.session_order.pop_front() {
                inner.sessions.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(SessionInfo {
            token,
            csrf_token,
            principal: OWNER_PRINCIPAL.to_string(),
            expires_at_ms,
        })
    }
}

fn validate_config(config: &AuthConfig) -> Result<(), AuthError> {
    if config.rp_id.is_empty() {
        return Err(AuthError::Configuration("rp_id must not be empty".into()));
    }
    if config.rp_id.contains('/') || config.rp_id.contains(':') {
        return Err(AuthError::Configuration(
            "rp_id must be a bare hostname".into(),
        ));
    }
    if config.enrollment_code_ttl_ms == 0
        || config.session_ttl_ms == 0
        || config.ceremony_ttl_ms == 0
    {
        return Err(AuthError::Configuration(
            "credential and session lifetimes must be non-zero".into(),
        ));
    }
    Ok(())
}

fn consume_enrollment_code(inner: &mut AuthInner, code: &str, now: u64) -> Result<(), AuthError> {
    let Some(pending) = inner.enrollment_code.as_ref() else {
        return Err(AuthError::InvalidCode);
    };
    if now >= pending.expires_at_ms {
        inner.enrollment_code = None;
        return Err(AuthError::CodeExpired);
    }
    if !constant_time_eq(pending.code.as_bytes(), code.as_bytes()) {
        return Err(AuthError::InvalidCode);
    }
    inner.enrollment_code = None;
    Ok(())
}

fn cleanup_ceremonies(inner: &mut AuthInner, now: u64) {
    inner
        .enroll_ceremonies
        .retain(|_, ceremony| now < ceremony.expires_at_ms);
    inner
        .login_ceremonies
        .retain(|_, ceremony| now < ceremony.expires_at_ms);
}

fn cleanup_login_ceremonies(inner: &mut AuthInner, now: u64) {
    inner
        .login_ceremonies
        .retain(|_, ceremony| now < ceremony.expires_at_ms);
}

fn cleanup_sessions(inner: &mut AuthInner, now: u64, idle_ms: u64) {
    let stale: Vec<String> = inner
        .sessions
        .iter()
        .filter(|(_, session)| {
            now >= session.expires_at_ms
                || now.saturating_sub(session.last_seen_ms) > idle_ms
        })
        .map(|(token, _)| token.clone())
        .collect();
    for token in stale {
        inner.sessions.remove(&token);
    }
    inner.session_order.retain(|token| inner.sessions.contains_key(token));
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    bool::from(left.ct_eq(right))
}

pub fn random_hex(bytes: usize) -> Result<String, AuthError> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|_| AuthError::Entropy)?;
    let mut out = String::with_capacity(bytes * 2);
    for byte in buffer {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    Ok(out)
}

fn load_passkey(path: &Path) -> Result<Option<Passkey>, AuthError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AuthError::StateStore(err.kind().to_string())),
    };
    let persisted: PersistedPasskey =
        serde_json::from_slice(&bytes).map_err(|_| AuthError::StateStore("invalid state file".into()))?;
    if persisted.v != 1 {
        return Err(AuthError::StateStore("unsupported state version".into()));
    }
    Ok(Some(persisted.passkey))
}

fn store_passkey(path: Option<&Path>, passkey: &Passkey) -> Result<(), AuthError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|err| AuthError::StateStore(err.kind().to_string()))?;
        }
    }
    let payload = serde_json::to_vec(&PersistedPasskey {
        v: 1,
        passkey: passkey.clone(),
    })
    .map_err(|_| AuthError::StateStore("state serialization failed".into()))?;
    let suffix = random_hex(4)?;
    let temp_path = path.with_extension(format!("tmp-{suffix}"));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|err| AuthError::StateStore(err.kind().to_string()))?;
    file.write_all(&payload)
        .and_then(|_| file.sync_all())
        .map_err(|err| AuthError::StateStore(err.kind().to_string()))?;
    drop(file);
    std::fs::rename(&temp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&temp_path);
        AuthError::StateStore(err.kind().to_string())
    })
}

fn remote_credential_fingerprint(credential_id: &str) -> String {
    let digest = Sha256::digest(credential_id.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn build_remote_config(
    config: &AuthConfig,
) -> Result<(Option<Webauthn>, Option<String>, Option<String>), AuthError> {
    let (Some(remote_rp_id), Some(remote_origin)) =
        (config.remote_rp_id.as_deref(), config.remote_origin.as_deref())
    else {
        if config.remote_rp_id.is_some() || config.remote_origin.is_some() {
            return Err(AuthError::Configuration(
                "remote origin and rp_id must be configured together".into(),
            ));
        }
        return Ok((None, None, None));
    };
    if remote_rp_id.is_empty()
        || remote_rp_id.contains('/')
        || remote_rp_id.contains(':')
        || remote_rp_id.len() > 255
    {
        return Err(AuthError::Configuration("remote rp_id must be a bare hostname".into()));
    }
    let origin = Url::parse(remote_origin)
        .map_err(|_| AuthError::Configuration("remote origin must be a valid URL".into()))?;
    if origin.scheme() != "https" {
        return Err(AuthError::Configuration(
            "remote origin must use https".into(),
        ));
    }
    if origin.path() != "/" || origin.query().is_some() || origin.fragment().is_some() {
        return Err(AuthError::Configuration(
            "remote origin must be an origin without path, query or fragment".into(),
        ));
    }
    let builder = WebauthnBuilder::new(remote_rp_id, &origin)
        .map_err(|_| {
            AuthError::Configuration(
                "remote rp_id must be an effective domain of remote origin".into(),
            )
        })?
        .rp_name("Home")
        .allow_subdomains(false)
        .allow_any_port(false)
        .timeout(std::time::Duration::from_millis(
            config.ceremony_ttl_ms.min(60_000).max(1_000),
        ));
    let webauthn = builder
        .build()
        .map_err(|_| AuthError::Configuration("remote webauthn configuration rejected".into()))?;
    Ok((
        Some(webauthn),
        Some(remote_origin.to_string()),
        Some(remote_rp_id.to_string()),
    ))
}

fn load_remote_credential(
    path: &Path,
) -> Result<Option<RemoteCredential>, AuthError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(AuthError::StateStore(err.kind().to_string())),
    };
    let persisted: PersistedRemoteCredential = serde_json::from_slice(&bytes)
        .map_err(|_| AuthError::StateStore("invalid remote state file".into()))?;
    if persisted.v != 1 {
        return Err(AuthError::StateStore(
            "unsupported remote state version".into(),
        ));
    }
    if persisted.principal != OWNER_PRINCIPAL {
        return Err(AuthError::StateStore(
            "remote credential principal mismatch".into(),
        ));
    }
    let credential_id =
        general_purpose::URL_SAFE_NO_PAD.encode(persisted.passkey.cred_id());
    let fingerprint = remote_credential_fingerprint(&credential_id);
    Ok(Some(RemoteCredential {
        passkey: persisted.passkey,
        credential_id,
        fingerprint,
        principal: persisted.principal,
    }))
}

fn store_remote_credential(
    path: Option<&Path>,
    credential: &RemoteCredential,
) -> Result<(), AuthError> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|err| AuthError::StateStore(err.kind().to_string()))?;
        }
    }
    let payload = serde_json::to_vec(&PersistedRemoteCredential {
        v: 1,
        principal: credential.principal.clone(),
        passkey: credential.passkey.clone(),
    })
    .map_err(|_| AuthError::StateStore("remote state serialization failed".into()))?;
    let suffix = random_hex(4)?;
    let temp_path = path.with_extension(format!("tmp-{suffix}"));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temp_path)
        .map_err(|err| AuthError::StateStore(err.kind().to_string()))?;
    file.write_all(&payload)
        .and_then(|_| file.sync_all())
        .map_err(|err| AuthError::StateStore(err.kind().to_string()))?;
    drop(file);
    std::fs::rename(&temp_path, path).map_err(|err| {
        let _ = std::fs::remove_file(&temp_path);
        AuthError::StateStore(err.kind().to_string())
    })
}
