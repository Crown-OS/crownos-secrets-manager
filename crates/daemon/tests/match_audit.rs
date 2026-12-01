//! The audit lines of refused `match_secrets` calls. This test has a program of its own: a
//! subscriber that one test thread sets sees no event of a callsite that another test thread
//! registers at the same time.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crownos_secretsd::{AdminPolicy, Caller, ProgramPolicy, SecretsService, ServiceError};
use secrecy::SecretSlice;
use secrets_core::{SecretKind, SecretName};
use secrets_protocol::matching::{MAX_MATCH_BYTES, MAX_MATCHES};
use secrets_vault::{KdfParams, Vault};

const ADMIN: &str = "/usr/bin/crownos-secrets";
const REDACTOR: &str = "/usr/bin/crownos-computer-use";
const PASSWORD: &[u8] = b"master";
const PLAIN_VALUE: &str = "plover-anvil-91";

#[derive(Clone, Default)]
struct CapturedLog(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedLog {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log lines that `action` writes.
fn logged(action: impl FnOnce()) -> String {
    let log = CapturedLog::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, action);
    String::from_utf8(log.0.lock().unwrap().clone()).unwrap()
}

/// An unlocked vault with one value of no known format.
fn service(vault_path: &Path, now: Instant) -> SecretsService {
    let mut service = SecretsService::new(
        Vault::new(vault_path.to_owned()).with_kdf_params(KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        }),
        AdminPolicy::trusting(vec![ADMIN.into()]),
        vault_path.with_extension("data"),
    )
    .with_redaction_callers(ProgramPolicy::trusting(vec![REDACTOR.into()]));
    let admin = Caller::from_executable(Path::new(ADMIN));
    let password = || Ok(SecretSlice::from(PASSWORD.to_vec()));
    service.init(&admin, password, now).unwrap();
    service
        .add(
            &admin,
            &SecretName::parse("door_code").unwrap(),
            SecretKind::Note,
            password,
            || Ok(SecretSlice::from(PLAIN_VALUE.as_bytes().to_vec())),
            now,
        )
        .unwrap();
    service
}

#[test]
fn each_refusal_of_a_redaction_caller_is_audited() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let redactor = Caller::from_executable(Path::new(REDACTOR));
    let log = logged(|| {
        assert!(matches!(
            service.match_secrets(&redactor, &[" ".repeat(MAX_MATCH_BYTES + 1)], now),
            Err(ServiceError::TooLarge)
        ));
        let flood = format!("{PLAIN_VALUE} ").repeat(MAX_MATCHES + 1);
        assert!(matches!(
            service.match_secrets(&redactor, &[flood], now),
            Err(ServiceError::TooManyMatches)
        ));
        assert!(
            service
                .match_secrets(&redactor, &[PLAIN_VALUE.to_owned()], now)
                .is_ok()
        );
    });
    assert!(log.contains("outcome=too-large"), "{log}");
    assert!(log.contains("outcome=too-many-matches"), "{log}");
    assert_eq!(log.matches("match-secrets").count(), 2, "{log}");
}
