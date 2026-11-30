//! Runs the daemon on a real socket, uses it like the CLI and an agent would, and checks that no
//! reply, no event and no log line holds the planted value or the master password.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use crownos_ipc::Pending;
use crownos_secretsd::typing::TypingPolicy;
use crownos_secretsd::{AcceptedProgramIdentity, AdminPolicy, ProgramPolicy, SecretsService};
use secrets_core::{
    Binding, Confirm, HttpBinding, RunTemplate, SecretKind, SecretName, Target, TemplateName,
    UseOutcome,
};
use secrets_protocol::secrets::{self, Client, Event};
use secrets_protocol::{ProxySessionReply, RunReply, TypingTarget, error_code, transfer};
use secrets_run::Launcher;
use secrets_vault::{KdfParams, Vault};
use serde::de::DeserializeOwned;

const PLANTED_VALUE: &[u8] = b"ghp_PLANTED_v4lue_0123456789";
const MASTER_PASSWORD: &[u8] = b"master-PASSWORD-planted";
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(30));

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

fn name(text: &str) -> SecretName {
    SecretName::parse(text).unwrap()
}

fn test_executable() -> String {
    std::env::current_exe()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

fn password_pipe() -> std::os::fd::OwnedFd {
    transfer::value_pipe(MASTER_PASSWORD).unwrap()
}

fn value_pipe() -> std::os::fd::OwnedFd {
    transfer::value_pipe(PLANTED_VALUE).unwrap()
}

/// Starts a daemon on its own thread, serving in `socket_directory`.
fn start_daemon(
    socket_directory: &Path,
    vault_path: PathBuf,
    admin: String,
    log: CapturedLog,
    concurrent_runs: usize,
    launcher: Option<Launcher>,
) {
    let mut server = crownos_secretsd::server::bind_socket(Some(socket_directory)).unwrap();
    std::thread::spawn(move || {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || log.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        let data_directory = vault_path.with_extension("data");
        let applications = vault_path.with_extension("applications");
        std::fs::create_dir_all(&applications).unwrap();
        std::fs::write(
            applications.join("org.example.browser.desktop"),
            "[Desktop Entry]\nExec=true\n",
        )
        .unwrap();
        let typing_policy = TypingPolicy::new(
            ProgramPolicy::trusting(vec![PathBuf::from(&admin)]),
            vec![applications],
        );
        let vault = Vault::new(vault_path).with_kdf_params(KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
        });
        let service = SecretsService::new(
            vault,
            AdminPolicy::trusting(vec![PathBuf::from(&admin)]),
            data_directory,
        )
        .with_concurrent_runs(concurrent_runs)
        .with_launcher(launcher.unwrap_or_else(|| Launcher {
            bwrap: PathBuf::from("/nonexistent/bwrap"),
            ..Launcher::default()
        }))
        .with_upstream_roots(rustls::RootCertStore::empty())
        .with_typing_policy(typing_policy)
        .with_redaction_callers(ProgramPolicy::trusting(vec![PathBuf::from(&admin)]));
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

struct Recorder {
    client: Client,
    seen: String,
}

impl Recorder {
    fn call<R: DeserializeOwned + std::fmt::Debug>(
        &mut self,
        start: impl FnOnce(&mut Client) -> Result<Pending<R>, crownos_ipc::Error>,
    ) -> Result<R, crownos_ipc::RemoteError> {
        let pending = start(&mut self.client).unwrap();
        let reply = match self.client.wait(pending, TIMEOUT) {
            Ok(reply) => Ok(reply),
            Err(crownos_ipc::Error::Remote(remote)) => Err(remote),
            Err(other) => panic!("transport: {other}"),
        };
        self.seen.push_str(&format!("{reply:?}\n"));
        reply
    }

    fn drain_events(&mut self) -> Vec<secrets::Used> {
        let mut used = Vec::new();
        while let Some(Event::Used(event)) = self.client.next_event() {
            self.seen.push_str(&format!("{event:?}\n"));
            used.push(event);
        }
        used
    }
}

fn revealing_forms() -> Vec<Vec<u8>> {
    vec![
        PLANTED_VALUE.to_vec(),
        MASTER_PASSWORD.to_vec(),
        base64::engine::general_purpose::STANDARD
            .encode(PLANTED_VALUE)
            .into_bytes(),
        PLANTED_VALUE
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
            .into_bytes(),
        format!("{:?}", PLANTED_VALUE).into_bytes(),
    ]
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn typing_target(window: &str) -> TypingTarget {
    TypingTarget {
        window: window.to_owned(),
        app_id: "org.example.browser".to_owned(),
        origin: None,
    }
}

fn bound_to_this_test() -> Binding {
    Binding {
        agents: vec![format!("exe:{}", test_executable())],
        confirm: Some(Confirm::Never),
        ..Binding::default()
    }
}

fn bound_with_http() -> Binding {
    Binding {
        targets: vec![Target::AppId("org.example.*".into())],
        http: vec![HttpBinding {
            host: "api.example.com".into(),
            header: "Authorization".into(),
            format: "Bearer {value}".into(),
            methods: Vec::new(),
            paths: Vec::new(),
        }],
        ..bound_to_this_test()
    }
}

#[test]
fn no_reply_event_or_log_line_holds_a_value() {
    let directory = tempfile::tempdir().unwrap();
    let socket_directory = directory.path().join("runtime");
    let vault_path = directory.path().join("data/crownos/secrets.vault");
    let log = CapturedLog::default();
    start_daemon(
        &socket_directory,
        vault_path.clone(),
        test_executable(),
        log.clone(),
        3,
        Launcher::private_test_manager(),
    );

    let mut recorder = Recorder {
        client: Client::connect_in(&socket_directory).unwrap(),
        seen: String::new(),
    };
    recorder
        .client
        .subscribe_blocking::<secrets::Used>(TIMEOUT)
        .unwrap();

    let status = recorder.call(|client| client.status()).unwrap();
    assert!(!status.vault_exists && status.locked);
    let missing = recorder
        .call(|client| client.unlock(password_pipe()))
        .unwrap_err();
    assert_eq!(missing.code, error_code::VAULT);

    let locked_use = recorder
        .call(|client| client.type_into(name("github_token"), typing_target("w1\n\u{1b}[31m")));
    assert_eq!(locked_use.unwrap(), UseOutcome::Locked);

    recorder
        .call(|client| client.init(password_pipe()))
        .unwrap();
    recorder
        .call(|client| {
            client.add(
                name("github_token"),
                SecretKind::Token,
                password_pipe(),
                value_pipe(),
            )
        })
        .unwrap();
    recorder
        .call(|client| client.bind(name("github_token"), bound_with_http(), password_pipe()))
        .unwrap();
    recorder
        .call(|client| {
            client.add(
                name("unbound"),
                SecretKind::ApiKey,
                password_pipe(),
                value_pipe(),
            )
        })
        .unwrap();
    let wrong_password = transfer::value_pipe(b"wrong-password").unwrap();
    let refused = recorder
        .call(|client| client.bind(name("unbound"), bound_to_this_test(), wrong_password))
        .unwrap_err();
    assert_eq!(refused.code, error_code::VAULT);

    recorder.call(|client| client.lock()).unwrap();
    let wrong_password = transfer::value_pipe(b"wrong-password").unwrap();
    let wrong = recorder
        .call(|client| client.unlock(wrong_password))
        .unwrap_err();
    assert_eq!(wrong.code, error_code::VAULT);
    recorder
        .call(|client| client.unlock(password_pipe()))
        .unwrap();

    let listed = recorder.call(|client| client.list()).unwrap();
    let names: Vec<&str> = listed.iter().map(|meta| meta.name.as_str()).collect();
    assert_eq!(names, ["github_token", "unbound"]);

    let screen = format!("token: {}", String::from_utf8_lossy(PLANTED_VALUE));
    let matched = recorder
        .call(|client| client.match_secrets(vec![screen]))
        .unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].name, name("github_token"));
    assert_eq!(
        (matched[0].start, matched[0].end),
        (7, 7 + PLANTED_VALUE.len())
    );

    let permitted = recorder
        .call(|client| client.type_into(name("github_token"), typing_target("w1")))
        .unwrap_err();
    assert_eq!(permitted.code, error_code::UNAVAILABLE);
    let denied = recorder
        .call(|client| client.fill_login(name("unbound"), name("unbound"), typing_target("w1")));
    assert_eq!(denied.unwrap(), UseOutcome::Denied);
    let unknown = recorder.call(|client| client.proxy_session(vec![name("missing")], 5));
    assert_eq!(
        unknown.unwrap(),
        ProxySessionReply::Refused(UseOutcome::Unknown)
    );
    let template = TemplateName::parse("missing").unwrap();
    let no_template = recorder.call(|client| client.run(template, Vec::new(), String::new()));
    assert_eq!(no_template.unwrap(), RunReply::Refused(UseOutcome::Unknown));
    let request = recorder.call(|client| {
        client.request(
            name("openai_api_key"),
            SecretKind::ApiKey,
            "call the OpenAI API\n\u{1b}[2Jforged line".into(),
        )
    });
    assert!(request.is_ok());
    if Launcher::private_test_manager().is_some() {
        let template = RunTemplate {
            command: vec![
                "/usr/bin/sh".into(),
                "-c".into(),
                r#"echo "$TOKEN"; printf %s "$TOKEN" | base64; echo "$TOKEN" >&2"#.into(),
            ],
            environment: [("TOKEN".to_owned(), name("github_token"))].into(),
            ..RunTemplate::default()
        };
        let template_name = TemplateName::parse("echo-token").unwrap();
        recorder
            .call(|client| {
                client.set_template(template_name.clone(), Some(template), password_pipe())
            })
            .unwrap();
        let reply = recorder
            .call(|client| client.run(template_name, Vec::new(), String::new()))
            .unwrap();
        let RunReply::Finished(output) = reply else {
            panic!("{reply:?}");
        };
        assert!(
            output.stdout.contains("[secret:github_token]"),
            "{output:?}"
        );
    }
    let session = recorder
        .call(|client| client.proxy_session(vec![name("github_token")], 5))
        .unwrap();
    assert!(
        matches!(session, ProxySessionReply::Started(_)),
        "{session:?}"
    );
    let status = recorder.call(|client| client.status()).unwrap();
    assert_eq!(status.pending_requests.len(), 1);
    assert!(!status.pending_requests[0].purpose.contains('\u{1b}'));
    assert!(!status.locked);

    let events = recorder.drain_events();
    let outcomes: Vec<UseOutcome> = events.iter().map(|event| event.outcome).collect();
    assert_eq!(
        outcomes,
        [
            UseOutcome::Locked,
            UseOutcome::Denied,
            UseOutcome::Denied,
            UseOutcome::Unknown
        ]
    );
    assert!(events.iter().all(|event| !event.target.contains('\n')));

    let log = log.0.lock().unwrap().clone();
    let log_text = String::from_utf8_lossy(&log);
    assert!(log_text.contains("crownos::audit::secrets"), "{log_text}");
    assert!(log_text.contains("github_token"), "{log_text}");
    assert!(!log_text.contains('\u{1b}'), "{log_text}");
    let vault_file = std::fs::read(&vault_path).unwrap();
    for form in revealing_forms() {
        let shown = String::from_utf8_lossy(&form);
        assert!(!contains(&log, &form), "log holds {shown}");
        assert!(
            !contains(recorder.seen.as_bytes(), &form),
            "replies hold {shown}"
        );
        assert!(!contains(&vault_file, &form), "vault file holds {shown}");
    }
}

#[test]
fn rules_survive_a_restart_and_only_admins_change_them() {
    let directory = tempfile::tempdir().unwrap();
    let vault_path = directory.path().join("secrets.vault");

    let first_socket = directory.path().join("first");
    start_daemon(
        &first_socket,
        vault_path.clone(),
        test_executable(),
        CapturedLog::default(),
        3,
        Launcher::private_test_manager(),
    );
    let mut first = Recorder {
        client: Client::connect_in(&first_socket).unwrap(),
        seen: String::new(),
    };
    first.call(|client| client.init(password_pipe())).unwrap();
    first
        .call(|client| {
            client.add(
                name("mail"),
                SecretKind::Password,
                password_pipe(),
                value_pipe(),
            )
        })
        .unwrap();
    let binding = Binding {
        agents: vec!["exe:/usr/bin/crownos-secrets-mcp".into()],
        require_password_field: true,
        ..Binding::default()
    };
    first
        .call(|client| client.bind(name("mail"), binding.clone(), password_pipe()))
        .unwrap();
    let invalid = Binding {
        agents: vec![String::new()],
        ..Binding::default()
    };
    let refused = first
        .call(|client| client.bind(name("mail"), invalid, password_pipe()))
        .unwrap_err();
    assert_eq!(refused.code, error_code::INVALID_ARGUMENT);

    let second_socket = directory.path().join("second");
    start_daemon(
        &second_socket,
        vault_path.clone(),
        test_executable(),
        CapturedLog::default(),
        3,
        Launcher::private_test_manager(),
    );
    let mut second = Recorder {
        client: Client::connect_in(&second_socket).unwrap(),
        seen: String::new(),
    };
    let status = second.call(|client| client.status()).unwrap();
    assert!(status.vault_exists && status.locked);
    let locked = second.call(|client| client.list()).unwrap_err();
    assert_eq!(locked.code, error_code::LOCKED);
    second
        .call(|client| client.unlock(password_pipe()))
        .unwrap();
    let listed = second.call(|client| client.list()).unwrap();
    let mail = listed
        .iter()
        .find(|meta| meta.name.as_str() == "mail")
        .unwrap();
    assert_eq!(mail.kind, SecretKind::Password);
    assert_eq!(mail.binding, binding);
    assert!(
        second
            .call(|client| client.remove(name("mail"), password_pipe()))
            .unwrap()
    );

    let third_socket = directory.path().join("third");
    start_daemon(
        &third_socket,
        vault_path,
        "/usr/bin/crownos-secrets".into(),
        CapturedLog::default(),
        3,
        Launcher::private_test_manager(),
    );
    let mut third = Recorder {
        client: Client::connect_in(&third_socket).unwrap(),
        seen: String::new(),
    };
    let refused = third
        .call(|client| {
            client.add(
                name("mail"),
                SecretKind::Password,
                password_pipe(),
                value_pipe(),
            )
        })
        .unwrap_err();
    assert_eq!(refused.code, error_code::UNAUTHORIZED);
    let refused = third.call(|client| client.lock()).unwrap_err();
    assert_eq!(refused.code, error_code::UNAUTHORIZED);
}

#[test]
fn a_large_run_output_fits_one_reply() {
    if Launcher::private_test_manager().is_none() {
        eprintln!("no private user manager; skipping");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let socket_directory = directory.path().join("runtime");
    start_daemon(
        &socket_directory,
        directory.path().join("secrets.vault"),
        test_executable(),
        CapturedLog::default(),
        3,
        Launcher::private_test_manager(),
    );
    let mut recorder = Recorder {
        client: Client::connect_in(&socket_directory).unwrap(),
        seen: String::new(),
    };
    let long_name = name(&"n".repeat(64));
    recorder
        .call(|client| client.init(password_pipe()))
        .unwrap();
    let short_value = transfer::value_pipe(b"zzzz").unwrap();
    recorder
        .call(|client| {
            client.add(
                long_name.clone(),
                SecretKind::Token,
                password_pipe(),
                short_value,
            )
        })
        .unwrap();
    recorder
        .call(|client| client.bind(long_name.clone(), bound_to_this_test(), password_pipe()))
        .unwrap();
    let template = RunTemplate {
        command: vec!["/usr/bin/sh".into(), "-c".into(), "yes zzzz".into()],
        environment: [("TOKEN".to_owned(), long_name)].into(),
        max_output_bytes: RunTemplate::MAX_OUTPUT_BYTES,
        ..RunTemplate::default()
    };
    let template_name = TemplateName::parse("loud").unwrap();
    recorder
        .call(|client| client.set_template(template_name.clone(), Some(template), password_pipe()))
        .unwrap();
    let reply = recorder
        .call(|client| client.run(template_name, Vec::new(), String::new()))
        .unwrap();
    let RunReply::Finished(output) = reply else {
        panic!("{reply:?}");
    };
    assert!(output.truncated);
    assert!(output.stdout.len() > 500 * 1024, "{}", output.stdout.len());
    assert!(!output.stdout.contains("zzzz"));
}

#[test]
fn runs_answer_later_and_a_run_over_the_limit_is_refused() {
    if Launcher::private_test_manager().is_none() {
        eprintln!("no private user manager; skipping");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let socket_directory = directory.path().join("runtime");
    start_daemon(
        &socket_directory,
        directory.path().join("secrets.vault"),
        test_executable(),
        CapturedLog::default(),
        2,
        Launcher::private_test_manager(),
    );
    let connect = || Recorder {
        client: Client::connect_in(&socket_directory).unwrap(),
        seen: String::new(),
    };
    let mut admin = connect();
    admin.call(|client| client.init(password_pipe())).unwrap();
    admin
        .call(|client| {
            client.add(
                name("token"),
                SecretKind::Token,
                password_pipe(),
                value_pipe(),
            )
        })
        .unwrap();
    admin
        .call(|client| client.bind(name("token"), bound_to_this_test(), password_pipe()))
        .unwrap();
    let template = RunTemplate {
        command: vec!["/usr/bin/sleep".into(), "2".into()],
        environment: [("TOKEN".to_owned(), name("token"))].into(),
        ..RunTemplate::default()
    };
    let nap = TemplateName::parse("nap").unwrap();
    admin
        .call(|client| client.set_template(nap.clone(), Some(template), password_pipe()))
        .unwrap();

    let mut runners: Vec<Recorder> = (0..3).map(|_| connect()).collect();
    let pending: Vec<_> = runners
        .iter_mut()
        .map(|runner| {
            runner
                .client
                .run(nap.clone(), Vec::new(), String::new())
                .unwrap()
        })
        .collect();
    std::thread::sleep(Duration::from_millis(300));
    let asked = std::time::Instant::now();
    admin.call(|client| client.status()).unwrap();
    assert!(
        asked.elapsed() < Duration::from_secs(1),
        "a run held up the request loop"
    );
    let replies: Vec<RunReply> = runners
        .iter_mut()
        .zip(pending)
        .map(|(runner, pending)| runner.client.wait(pending, TIMEOUT).unwrap())
        .collect();
    let finished = replies
        .iter()
        .filter(|reply| matches!(reply, RunReply::Finished(output) if output.exit_code == Some(0)))
        .count();
    let refused = replies
        .iter()
        .filter(|reply| **reply == RunReply::TooManyRuns)
        .count();
    assert_eq!((finished, refused), (2, 1), "{replies:?}");
}
