//! `match_secrets`: the vault match for redaction. It finds stored values in any form, gives
//! names and ranges only, and fails while the vault is locked.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crownos_redact::{RedactError, Redactor, SecretsMatcher};
use crownos_secretsd::{
    AcceptedProgramIdentity, AdminPolicy, Caller, ProgramPolicy, SecretsService, ServiceError,
};
use secrecy::SecretSlice;
use secrets_core::{SecretKind, SecretName};
use secrets_protocol::matching::{MAX_MATCH_BYTES, MAX_MATCH_TEXTS, MAX_MATCHES};
use secrets_protocol::secrets::Client;
use secrets_protocol::transfer::{TransferError, value_pipe};
use secrets_protocol::{VaultMatch, error_code};
use secrets_vault::{KdfParams, Vault};

const ADMIN: &str = "/usr/bin/crownos-secrets";
const REDACTOR: &str = "/usr/bin/crownos-computer-use";
const AGENT: &str = "/usr/bin/crownos-secrets-mcp";
const PASSWORD: &[u8] = b"master";
/// A value that no detector knows: it has no prefix, no secret name and little entropy.
const PLAIN_VALUE: &[u8] = b"plover-anvil-91";
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(30));

fn name(text: &str) -> SecretName {
    SecretName::parse(text).unwrap()
}

fn bytes(value: &'static [u8]) -> impl FnOnce() -> Result<SecretSlice<u8>, TransferError> {
    move || Ok(SecretSlice::from(value.to_vec()))
}

fn caller(path: &str) -> Caller {
    Caller::from_executable(Path::new(path))
}

fn texts(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

fn test_vault(path: &Path) -> Vault {
    Vault::new(path.to_owned()).with_kdf_params(KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    })
}

/// An unlocked vault with `door_code` (a value of no known format), a short `pin` and a
/// `login_name` user name.
fn service(vault_path: &Path, now: Instant) -> SecretsService {
    let mut service = SecretsService::new(
        test_vault(vault_path),
        AdminPolicy::trusting(vec![ADMIN.into()]),
        vault_path.with_extension("data"),
    )
    .with_redaction_callers(ProgramPolicy::trusting(vec![REDACTOR.into()]));
    let admin = caller(ADMIN);
    service.init(&admin, bytes(PASSWORD), now).unwrap();
    for (secret, kind, value) in [
        ("door_code", SecretKind::Note, PLAIN_VALUE),
        ("pin", SecretKind::Password, b"40512".as_slice()),
        (
            "login_name",
            SecretKind::Username,
            b"jane.roe.example".as_slice(),
        ),
    ] {
        let value = SecretSlice::from(value.to_vec());
        service
            .add(
                &admin,
                &name(secret),
                kind,
                bytes(PASSWORD),
                move || Ok(value),
                now,
            )
            .unwrap();
    }
    service
}

#[test]
fn a_stored_value_of_no_known_format_is_found_by_name() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let screen = "the gate code is plover-anvil-91, see you";
    assert!(crownos_redact::find_secrets(screen).is_empty());
    let found = service
        .match_secrets(&caller(REDACTOR), &texts(&["nothing here", screen]), now)
        .unwrap();
    let start = screen.find("plover").unwrap();
    assert_eq!(
        found,
        [VaultMatch {
            text_index: 1,
            start,
            end: start + PLAIN_VALUE.len(),
            name: name("door_code"),
        }]
    );
    assert_eq!(
        crownos_redact::redact_text_with_names(screen, &found),
        "the gate code is <secret:door_code>, see you"
    );
}

#[test]
fn short_values_and_user_names_are_not_matched() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let found = service
        .match_secrets(
            &caller(REDACTOR),
            &texts(&["order 40512 for jane.roe.example"]),
            now,
        )
        .unwrap();
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_locked_vault_matches_nothing_and_says_locked() {
    let directory = tempfile::tempdir().unwrap();
    let vault_path = directory.path().join("secrets.vault");
    let now = Instant::now();
    let mut service = service(&vault_path, now);
    let screen = texts(&["plover-anvil-91"]);
    assert_eq!(
        service
            .match_secrets(&caller(REDACTOR), &screen, now)
            .unwrap()
            .len(),
        1
    );

    service.lock(&caller(ADMIN)).unwrap();
    assert!(matches!(
        service.match_secrets(&caller(REDACTOR), &screen, now),
        Err(ServiceError::Locked)
    ));

    service
        .unlock(&caller(ADMIN), bytes(PASSWORD), now)
        .unwrap();
    assert_eq!(
        service
            .match_secrets(&caller(REDACTOR), &screen, now)
            .unwrap()
            .len(),
        1
    );

    let after_the_unlock_time = now + Duration::from_secs(60 * 60 * 24);
    assert!(matches!(
        service.match_secrets(&caller(REDACTOR), &screen, after_the_unlock_time),
        Err(ServiceError::Locked)
    ));

    let mut fresh = SecretsService::new(
        test_vault(&vault_path),
        AdminPolicy::trusting(vec![ADMIN.into()]),
        vault_path.with_extension("data"),
    )
    .with_redaction_callers(ProgramPolicy::trusting(vec![REDACTOR.into()]));
    assert!(matches!(
        fresh.match_secrets(&caller(REDACTOR), &screen, now),
        Err(ServiceError::Locked)
    ));
}

#[test]
fn the_matcher_follows_added_and_removed_values() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let admin = caller(ADMIN);
    let screen = texts(&["plover-anvil-91 and quartz-otter-77"]);
    service
        .add(
            &admin,
            &name("locker"),
            SecretKind::Password,
            bytes(PASSWORD),
            bytes(b"quartz-otter-77"),
            now,
        )
        .unwrap();
    let names = |found: Vec<VaultMatch>| -> Vec<String> {
        found
            .into_iter()
            .map(|found| found.name.to_string())
            .collect()
    };
    assert_eq!(
        names(
            service
                .match_secrets(&caller(REDACTOR), &screen, now)
                .unwrap()
        ),
        ["door_code", "locker"]
    );
    service
        .remove(&admin, &name("door_code"), bytes(PASSWORD), now)
        .unwrap();
    assert_eq!(
        names(
            service
                .match_secrets(&caller(REDACTOR), &screen, now)
                .unwrap()
        ),
        ["locker"]
    );
}

#[test]
fn only_redaction_callers_may_match() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    for other in [caller(AGENT), caller(ADMIN), Caller::unidentified()] {
        assert!(matches!(
            service.match_secrets(&other, &texts(&["plover-anvil-91"]), now),
            Err(ServiceError::NotRedactionCaller)
        ));
    }
}

#[test]
fn calls_are_rate_limited_and_capped_in_size() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let redactor = caller(REDACTOR);
    assert!(matches!(
        service.match_secrets(&redactor, &[" ".repeat(MAX_MATCH_BYTES + 1)], now),
        Err(ServiceError::TooLarge)
    ));
    assert!(matches!(
        service.match_secrets(&redactor, &vec![String::new(); MAX_MATCH_TEXTS + 1], now),
        Err(ServiceError::TooLarge)
    ));
    let flood = "plover-anvil-91 ".repeat(MAX_MATCHES + 1);
    assert!(matches!(
        service.match_secrets(&redactor, &[flood], now),
        Err(ServiceError::TooManyMatches)
    ));
    let mut allowed = 3;
    while service
        .match_secrets(&redactor, &texts(&["x"]), now)
        .is_ok()
    {
        allowed += 1;
    }
    assert_eq!(allowed, 1200);
    assert!(matches!(
        service.match_secrets(&redactor, &texts(&["x"]), now),
        Err(ServiceError::RateLimited)
    ));
    let later = now + Duration::from_secs(1);
    assert!(
        service
            .match_secrets(&redactor, &texts(&["x"]), later)
            .is_ok()
    );
}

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

/// The daemon on a real socket, with this test program as the admin and the redaction caller.
fn start_daemon(socket_directory: &Path, vault_path: PathBuf, log: CapturedLog) {
    let this_program = std::env::current_exe().unwrap();
    let mut server = crownos_secretsd::server::bind_socket(Some(socket_directory)).unwrap();
    std::thread::spawn(move || {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || log.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        let service = SecretsService::new(
            test_vault(&vault_path),
            AdminPolicy::trusting(vec![this_program.clone()]),
            vault_path.with_extension("data"),
        )
        .with_redaction_callers(ProgramPolicy::trusting(vec![this_program]));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _ = runtime.block_on(crownos_secretsd::server::serve(
            &mut server,
            service,
            AcceptedProgramIdentity,
        ));
    });
}

#[test]
fn the_redactor_names_vault_values_over_the_socket_and_fails_closed_when_locked() {
    let directory = tempfile::tempdir().unwrap();
    let socket_directory = directory.path().join("runtime");
    let log = CapturedLog::default();
    start_daemon(
        &socket_directory,
        directory.path().join("data/secrets.vault"),
        log.clone(),
    );
    let mut admin = Client::connect_in(&socket_directory).unwrap();
    let mut call =
        |start: &dyn Fn(&mut Client) -> Result<crownos_ipc::Pending<()>, crownos_ipc::Error>| {
            let pending = start(&mut admin).unwrap();
            admin.wait(pending, TIMEOUT)
        };

    let mut redactor = Redactor::new(SecretsMatcher::connect_in(&socket_directory).unwrap());
    assert!(matches!(
        redactor.redact_text("plover-anvil-91"),
        Err(RedactError::Locked)
    ));

    call(&|client| client.init(value_pipe(PASSWORD).unwrap())).unwrap();
    call(&|client| {
        client.add(
            name("door_code"),
            SecretKind::Note,
            value_pipe(PASSWORD).unwrap(),
            value_pipe(PLAIN_VALUE).unwrap(),
        )
    })
    .unwrap();

    let screen = [
        "gate: plover-anvil-91",
        "export OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWx",
        "KEYBOARD_LAYOUT=us",
    ];
    let redacted = redactor.redact_texts(&screen).unwrap();
    assert_eq!(
        redacted,
        [
            "gate: <secret:door_code>",
            "export OPENAI_API_KEY=<secret>",
            "KEYBOARD_LAYOUT=us",
        ]
    );
    let findings = redactor.find(&screen).unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].name, Some(name("door_code")));
    assert_eq!(findings[1].text_index, 1);

    call(&|client| client.lock()).unwrap();
    assert!(matches!(
        redactor.redact_texts(&screen),
        Err(RedactError::Locked)
    ));

    let mut raw = Client::connect_in(&socket_directory).unwrap();
    let pending = raw.match_secrets(texts(&["x"])).unwrap();
    let reply = raw.wait(pending, TIMEOUT);
    match reply {
        Err(crownos_ipc::Error::Remote(remote)) => assert_eq!(remote.code, error_code::LOCKED),
        other => panic!("{other:?}"),
    }

    let log = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(!log.contains("plover-anvil-91"));
}

/// The log lines that `action` writes on this thread.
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

#[test]
fn each_refusal_of_a_redaction_caller_is_audited() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let redactor = caller(REDACTOR);
    let log = logged(|| {
        assert!(matches!(
            service.match_secrets(&redactor, &[" ".repeat(MAX_MATCH_BYTES + 1)], now),
            Err(ServiceError::TooLarge)
        ));
        let flood = "plover-anvil-91 ".repeat(MAX_MATCHES + 1);
        assert!(matches!(
            service.match_secrets(&redactor, &[flood], now),
            Err(ServiceError::TooManyMatches)
        ));
        assert!(
            service
                .match_secrets(&redactor, &texts(&["plover-anvil-91"]), now)
                .is_ok()
        );
    });
    assert!(log.contains("outcome=too-large"), "{log}");
    assert!(log.contains("outcome=too-many-matches"), "{log}");
    assert_eq!(log.matches("match-secrets").count(), 2, "{log}");
}

#[test]
fn overlapping_values_are_both_found_and_redacted_whole() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    let admin = caller(ADMIN);
    for (secret, value) in [
        ("short_password", b"123456".as_slice()),
        ("long_password", b"6passwordsupersecret".as_slice()),
    ] {
        let value = SecretSlice::from(value.to_vec());
        service
            .add(
                &admin,
                &name(secret),
                SecretKind::Password,
                bytes(PASSWORD),
                move || Ok(value),
                now,
            )
            .unwrap();
    }
    let screen = "typed 123456passwordsupersecret here";
    let found = service
        .match_secrets(&caller(REDACTOR), &texts(&[screen]), now)
        .unwrap();
    let mut names: Vec<String> = found.iter().map(|found| found.name.to_string()).collect();
    names.sort();
    assert_eq!(names, ["long_password", "short_password"]);
    let redacted = crownos_redact::redact_text_with_names(screen, &found);
    assert!(
        !redacted.contains("123456") && !redacted.contains("supersecret"),
        "{redacted}"
    );
    assert!(
        redacted.starts_with("typed <secret:") && redacted.ends_with("> here"),
        "{redacted}"
    );
}

#[test]
fn a_run_of_one_value_is_one_range() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let mut service = service(&directory.path().join("secrets.vault"), now);
    service
        .add(
            &caller(ADMIN),
            &name("dashes"),
            SecretKind::Password,
            bytes(PASSWORD),
            bytes(b"zzzzzzzz"),
            now,
        )
        .unwrap();
    let run = "z".repeat(MAX_MATCHES * 2);
    let found = service
        .match_secrets(&caller(REDACTOR), &texts(&["x", &run]), now)
        .unwrap();
    assert_eq!(
        found,
        [VaultMatch {
            text_index: 1,
            start: 0,
            end: run.len(),
            name: name("dashes"),
        }]
    );
}

#[test]
fn the_redactor_splits_a_text_with_more_values_than_one_reply() {
    let directory = tempfile::tempdir().unwrap();
    let socket_directory = directory.path().join("runtime");
    start_daemon(
        &socket_directory,
        directory.path().join("data/secrets.vault"),
        CapturedLog::default(),
    );
    let mut admin = Client::connect_in(&socket_directory).unwrap();
    let pending = admin.init(value_pipe(PASSWORD).unwrap()).unwrap();
    admin.wait(pending, TIMEOUT).unwrap();
    let pending = admin
        .add(
            name("door_code"),
            SecretKind::Note,
            value_pipe(PASSWORD).unwrap(),
            value_pipe(PLAIN_VALUE).unwrap(),
        )
        .unwrap();
    admin.wait(pending, TIMEOUT).unwrap();

    let occurrences = MAX_MATCHES + 1000;
    let screen = "plover-anvil-91, ".repeat(occurrences);
    let mut redactor = Redactor::new(SecretsMatcher::connect_in(&socket_directory).unwrap());
    let redacted = redactor.redact_text(&screen).unwrap();
    assert!(!redacted.contains("plover"));
    assert_eq!(redacted.matches("<secret:door_code>").count(), occurrences);
}
