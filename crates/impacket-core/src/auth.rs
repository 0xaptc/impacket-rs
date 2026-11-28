//! Universal Authentication & Credential Architecture (`impacket-core::auth`).
//!
//! Provides a single unified `Credential` enum supporting:
//! - Cleartext Passwords (`Credential::Password`)
//! - NT Hashes / Pass-the-Hash (`Credential::NtHash`)
//! - Kerberos Ticket Caches / Pass-the-Ticket (`Credential::KerberosTicket`)
//! - Raw Kerberos Encryption Keys (`Credential::KerberosKey`)
//! - X.509 PFX Certificates for PKINIT (`Credential::PfxCertificate`)
//! - Anonymous / Guest Sessions (`Credential::Anonymous`)
//!
//! Exposes the asynchronous `Authenticatable` trait implemented by protocol clients
//! across SMB, MSRPC, LDAP, MSSQL, WinRM, and DCOM.

use std::fmt;
use std::path::{Path, PathBuf};

use crate::{CoreError, NtlmHashes, SecretString, TargetSpec};

/// Identifies the category of credential supplied for authentication.
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub enum AuthKind {
    Anonymous,
    Password,
    NtHash,
    KerberosTicket,
    KerberosKey,
    PfxCertificate,
}

impl AuthKind {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Anonymous => "Anonymous",
            Self::Password => "Cleartext Password",
            Self::NtHash => "NTLM Pass-the-Hash",
            Self::KerberosTicket => "Kerberos Pass-the-Ticket (ccache/kirbi)",
            Self::KerberosKey => "Kerberos AES/RC4 Key",
            Self::PfxCertificate => "X.509 Certificate (PKINIT)",
        }
    }
}

/// Universal, memory-safe credential container for all protocols in `impacket-rs`.
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// Anonymous / guest connection (no credentials).
    Anonymous,

    /// Cleartext password authentication.
    Password {
        domain: String,
        username: String,
        password: SecretString,
    },

    /// NTLM Pass-the-Hash authentication using 16-byte NT hash (and optional LM hash).
    NtHash {
        domain: String,
        username: String,
        hashes: NtlmHashes,
    },

    /// Kerberos Pass-the-Ticket authentication using a credentials cache file (.ccache / .kirbi).
    KerberosTicket {
        domain: String,
        username: String,
        ccache_path: Option<PathBuf>,
        raw_ticket: Option<Vec<u8>>,
    },

    /// Kerberos authentication using a raw symmetric key (AES-128, AES-256, or RC4).
    KerberosKey {
        domain: String,
        username: String,
        key: Vec<u8>,
        key_type: u32,
    },

    /// X.509 Certificate authentication for PKINIT or TLS client authentication.
    PfxCertificate {
        domain: String,
        username: String,
        pfx_bytes: Vec<u8>,
        password: Option<SecretString>,
    },
}

impl Credential {
    /// Constructs a cleartext password credential.
    pub fn password(
        domain: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self::Password {
            domain: domain.into(),
            username: username.into(),
            password: SecretString::new(password.into()),
        }
    }

    /// Constructs an NTLM Pass-the-Hash credential.
    pub fn nt_hash(
        domain: impl Into<String>,
        username: impl Into<String>,
        hashes: NtlmHashes,
    ) -> Self {
        Self::NtHash {
            domain: domain.into(),
            username: username.into(),
            hashes,
        }
    }

    /// Constructs an NTLM Pass-the-Hash credential from a 32-character hex string.
    pub fn nt_hash_str(
        domain: impl Into<String>,
        username: impl Into<String>,
        hash_str: &str,
    ) -> Result<Self, CoreError> {
        let hashes = NtlmHashes::parse(hash_str)?;
        Ok(Self::NtHash {
            domain: domain.into(),
            username: username.into(),
            hashes,
        })
    }

    /// Constructs a Kerberos ticket cache credential pointing to a file path.
    pub fn kerberos_ccache(
        domain: impl Into<String>,
        username: impl Into<String>,
        path: impl AsRef<Path>,
    ) -> Self {
        Self::KerberosTicket {
            domain: domain.into(),
            username: username.into(),
            ccache_path: Some(path.as_ref().to_path_buf()),
            raw_ticket: None,
        }
    }

    /// Constructs a Kerberos credential using the `$KRB5CCNAME` environment variable,
    /// or falling back to the default ticket cache path.
    pub fn from_env_ccache(
        domain: impl Into<String>,
        username: impl Into<String>,
    ) -> Option<Self> {
        if let Ok(path) = std::env::var("KRB5CCNAME") {
            let path_str = path.trim();
            let clean_path = path_str.strip_prefix("FILE:").unwrap_or(path_str);
            if !clean_path.is_empty() && Path::new(clean_path).exists() {
                return Some(Self::kerberos_ccache(domain, username, clean_path));
            }
        }
        None
    }

    /// Derives the appropriate `Credential` variant from an Impacket `TargetSpec`.
    pub fn from_target_spec(target: &TargetSpec) -> Result<Self, CoreError> {
        if let Some(hashes) = &target.hashes {
            return Ok(Self::NtHash {
                domain: target.domain.clone(),
                username: target.username.clone(),
                hashes: hashes.clone(),
            });
        }

        if let Some(aes_key) = &target.aes_key {
            return Ok(Self::KerberosKey {
                domain: target.domain.clone(),
                username: target.username.clone(),
                key: aes_key.clone(),
                key_type: if aes_key.len() == 32 { 18 } else { 17 }, // AES256 vs AES128
            });
        }

        if target.use_kerberos {
            if let Some(ccache_cred) = Self::from_env_ccache(&target.domain, &target.username) {
                return Ok(ccache_cred);
            }
        }

        if let Some(password) = &target.password {
            return Ok(Self::Password {
                domain: target.domain.clone(),
                username: target.username.clone(),
                password: password.clone(),
            });
        }

        if target.no_pass || (target.username.is_empty() && target.domain.is_empty()) {
            return Ok(Self::Anonymous);
        }

        Err(CoreError::InvalidTarget(
            "Target specification missing password, hash, or Kerberos ticket".into(),
        ))
    }

    /// Returns the credential kind.
    pub const fn kind(&self) -> AuthKind {
        match self {
            Self::Anonymous => AuthKind::Anonymous,
            Self::Password { .. } => AuthKind::Password,
            Self::NtHash { .. } => AuthKind::NtHash,
            Self::KerberosTicket { .. } => AuthKind::KerberosTicket,
            Self::KerberosKey { .. } => AuthKind::KerberosKey,
            Self::PfxCertificate { .. } => AuthKind::PfxCertificate,
        }
    }

    /// Returns the username, or an empty string if anonymous.
    pub fn username(&self) -> &str {
        match self {
            Self::Anonymous => "",
            Self::Password { username, .. }
            | Self::NtHash { username, .. }
            | Self::KerberosTicket { username, .. }
            | Self::KerberosKey { username, .. }
            | Self::PfxCertificate { username, .. } => username.as_str(),
        }
    }

    /// Returns the domain/realm name, or an empty string if none.
    pub fn domain(&self) -> &str {
        match self {
            Self::Anonymous => "",
            Self::Password { domain, .. }
            | Self::NtHash { domain, .. }
            | Self::KerberosTicket { domain, .. }
            | Self::KerberosKey { domain, .. }
            | Self::PfxCertificate { domain, .. } => domain.as_str(),
        }
    }

    /// Returns formatted `DOMAIN/username` identity string.
    pub fn display_identity(&self) -> String {
        match self {
            Self::Anonymous => "Anonymous".to_string(),
            _ => {
                let d = self.domain();
                let u = self.username();
                if d.is_empty() {
                    u.to_string()
                } else {
                    format!("{}/{}", d, u)
                }
            }
        }
    }

    /// Returns true if this is an anonymous / guest credential.
    pub const fn is_anonymous(&self) -> bool {
        matches!(self, Self::Anonymous)
    }

    /// Returns true if this credential utilizes Kerberos.
    pub const fn is_kerberos(&self) -> bool {
        matches!(self, Self::KerberosTicket { .. } | Self::KerberosKey { .. })
    }

    /// Returns true if this credential utilizes NTLM Pass-the-Hash.
    pub const fn is_nt_hash(&self) -> bool {
        matches!(self, Self::NtHash { .. })
    }
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => write!(f, "Credential::Anonymous"),
            Self::Password { domain, username, .. } => write!(
                f,
                "Credential::Password {{ domain: {:?}, username: {:?}, password: [REDACTED] }}",
                domain, username
            ),
            Self::NtHash { domain, username, .. } => write!(
                f,
                "Credential::NtHash {{ domain: {:?}, username: {:?}, hashes: [REDACTED] }}",
                domain, username
            ),
            Self::KerberosTicket { domain, username, ccache_path, .. } => write!(
                f,
                "Credential::KerberosTicket {{ domain: {:?}, username: {:?}, ccache: {:?} }}",
                domain, username, ccache_path
            ),
            Self::KerberosKey { domain, username, key_type, .. } => write!(
                f,
                "Credential::KerberosKey {{ domain: {:?}, username: {:?}, key_type: {} }}",
                domain, username, key_type
            ),
            Self::PfxCertificate { domain, username, .. } => write!(
                f,
                "Credential::PfxCertificate {{ domain: {:?}, username: {:?}, cert: [REDACTED] }}",
                domain, username
            ),
        }
    }
}

/// Universal asynchronous authentication trait implemented by all network protocol clients.
pub trait Authenticatable {
    /// Authenticates the client session using the provided universal `Credential`.
    fn authenticate(
        &mut self,
        creds: &Credential,
    ) -> impl std::future::Future<Output = Result<(), CoreError>> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_password() {
        let cred = Credential::password("CORP", "Administrator", "Secret123!");
        assert_eq!(cred.kind(), AuthKind::Password);
        assert_eq!(cred.username(), "Administrator");
        assert_eq!(cred.domain(), "CORP");
        assert_eq!(cred.display_identity(), "CORP/Administrator");
        assert!(!cred.is_anonymous());
        assert!(!cred.is_nt_hash());
    }

    #[test]
    fn test_credential_nt_hash() {
        let cred = Credential::nt_hash_str(
            "CORP",
            "Administrator",
            "aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0",
        )
        .unwrap();
        assert_eq!(cred.kind(), AuthKind::NtHash);
        assert!(cred.is_nt_hash());
        assert_eq!(cred.display_identity(), "CORP/Administrator");
    }

    #[test]
    fn test_credential_from_target_spec() {
        let spec = TargetSpec::parse("corp.local/admin:Pass123!@192.168.1.10").unwrap();
        let cred = Credential::from_target_spec(&spec).unwrap();
        assert_eq!(cred.kind(), AuthKind::Password);
        assert_eq!(cred.username(), "admin");
        assert_eq!(cred.domain(), "corp.local");
    }
}
