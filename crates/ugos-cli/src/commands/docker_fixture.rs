use ugos_client::{Credentials, Session, TlsPolicy, UgosClient};

// An unmatched IPv6 bracket makes URL construction fail before any I/O.
pub(super) fn client() -> anyhow::Result<UgosClient> {
    Ok(UgosClient::from_session(
        "[",
        0,
        Credentials {
            username: String::new(),
            password: String::new(),
            otp: None,
            otp_secret: None,
        },
        Session {
            token: String::new(),
            public_key: String::new(),
        },
        &TlsPolicy::Insecure,
    )?)
}
