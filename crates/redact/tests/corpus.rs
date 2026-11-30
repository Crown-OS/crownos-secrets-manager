//! Real-format fake keys in `.env` lines, shell commands, JSON and prose. Each value goes and
//! each name stays. Ordinary text, git logs, UUIDs and data URLs stay as they are.
//!
//! The keys are random and fake. `concat!` splits each prefix from its body, so the source does
//! not hold a full provider pattern for secret scanners to find.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::borrow::Cow;

use crownos_redact::{SecretKind, find_secrets, redact_text, secret_names};

struct FakeKey {
    name: &'static str,
    value: &'static str,
    /// Whether the value alone, with no name in front, is found. A key without a prefix and
    /// with `/` in it, such as an AWS secret access key, is found only by its name.
    found_alone: bool,
}

const fn key(name: &'static str, value: &'static str) -> FakeKey {
    FakeKey {
        name,
        value,
        found_alone: true,
    }
}

const FAKE_KEYS: [FakeKey; 19] = [
    key(
        "OPENAI_API_KEY",
        concat!(
            "sk-",
            "proj-rhQSMlvNaAmERWHjdjzYPzxiBzSlHNJqiJ5PqKfUg7z1xtn1DjaiZ9sHB7QziKzxgErUFUc3IdT3BlbkFJJE-3536_U9Zk-N21XP2a4QL_Ol9TtSz7SzeNPNqI"
        ),
    ),
    key(
        "ANTHROPIC_API_KEY",
        concat!(
            "sk-",
            "ant-api03-OXUmKwvzfyMcU2of_WRRJaLZ-lEtSbWI9vAMuIiLyCIzC8gwrqeg577wl6tPbGhKKtCkMWZ9RdnfECc2xbNDaWdoqNdTOAA"
        ),
    ),
    key(
        "NVIDIA_NIM_API_KEY",
        concat!(
            "nvapi",
            "-niqNcM_8ZvU4mOjGiDWfOXL6oDQRPR39TP2Fcit5EJhueUa1GnoBcMqHaWB8m25y"
        ),
    ),
    key(
        "GITHUB_TOKEN",
        concat!("ghp", "_2NyEN5qBHLVar1uFJtGed4GJDwuDosUovYnd"),
    ),
    key(
        "GH_FINE_GRAINED_TOKEN",
        concat!(
            "github",
            "_pat_11EIBNQ0MLB3M8QXGAPS9C_qYWMMgLpL2JOXQ8ZGpSqptA1U7MrfxmqU5nMQxaE3xqob1TmTsc9GjqFcf9"
        ),
    ),
    key("AWS_ACCESS_KEY_ID", concat!("AKIA", "TPR50YAI20LLKYQW")),
    FakeKey {
        name: "AWS_SECRET_ACCESS_KEY",
        value: "LK4axTU4tZUJ2CqO1Y/gWx2LZghrrADIomTo8+tD",
        found_alone: false,
    },
    key(
        "SESSION_JWT",
        concat!(
            "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9",
            ".eyJzdWIiOiAiMTIzNDU2Nzg5MCIsICJuYW1lIjogIkphbmUgUm9lIiwgImlhdCI6IDE3NjQ0NjA4MDB9",
            ".v194W6591gBQjRIVXRjUz0kZAnHM4GhcFCl-6qdP5hY"
        ),
    ),
    key(
        "STRIPE_SECRET_KEY",
        concat!(
            "sk_",
            "live_51QPpEW9pyobFmicrhGdscBhujlxzwhJAReMvB83mBRK5PcXxFSs25g3jFm25ECrugcYq8YYUt3pnMWdKNHpZhfuNIqwpJ7DtjR"
        ),
    ),
    key(
        "STRIPE_RESTRICTED_KEY",
        concat!(
            "rk_",
            "live_51G0aQ3x1p5jBdeMGSbVfwbZzoYfe8C6dQcS2hjU75neHgL2dxEq8A5vlsKnT5ddK1VZSJpFesNe8OKlUHTOfW4cyXWuXynyK9K"
        ),
    ),
    key(
        "HF_TOKEN",
        concat!("hf", "_wPmxCkx99CBZ5EtMlc5jb3W9qa0aiPOZeS"),
    ),
    key("GITLAB_TOKEN", concat!("glpat", "-hAfe0LwDuyWqX-nkYYv6")),
    key(
        "SLACK_BOT_TOKEN",
        concat!(
            "xoxb",
            "-523103123272-3941104972191-BMjFfgSPPvHHspEVWuoyVXfG"
        ),
    ),
    key(
        "GOOGLE_API_KEY",
        concat!("AIza", "PO_jWkw84jI9RZh2rXF3IgVQ4P2NUPkrMqZ"),
    ),
    key("SESSION_SECRET", "DBqQwh9u318kVo7ijfRx1kfIO827E6Qa"),
    key("UPLOAD_TOKEN", "qphacj8SlQ3RpDclRF8thETBmdvaognu"),
    key("CSRF_SECRET", "zhKv5ONIghEXY5zJldyWoW6U9Ar9VHkR"),
    key(
        "WEBHOOK_SIGNING_SECRET",
        "25679868094d9b2ada50029f6fac72e7b4cb67e8b808bc40",
    ),
    key(
        "REFRESH_TOKEN",
        "gZ5lUH22HVc9NbWS5d_Hy954aQG6qsVNz_cKvrEXuiW",
    ),
];

fn assert_redacted(text: &str, value: &str, kept: &[&str]) {
    let redacted = redact_text(text);
    assert!(!redacted.contains(value), "the value stays in {redacted:?}");
    assert!(
        redacted.contains("<secret>"),
        "no placeholder in {redacted:?}"
    );
    for part in kept {
        assert!(redacted.contains(part), "{part:?} went from {redacted:?}");
    }
}

#[test]
fn each_key_goes_and_its_name_stays() {
    for FakeKey {
        name,
        value,
        found_alone,
    } in FAKE_KEYS
    {
        assert_redacted(
            &format!("{name}={value}"),
            value,
            &[&format!("{name}=<secret>")],
        );
        assert_redacted(
            &format!("export {name}=\"{value}\"  # production"),
            value,
            &[&format!("export {name}=\"<secret>\""), "# production"],
        );
        assert_redacted(
            &format!("{name}={value} python3 -m app --port 8080"),
            value,
            &[name, "python3 -m app --port 8080"],
        );
        assert_redacted(
            &format!(r#"{{"env": {{"{name}": "{value}"}}, "region": "eu-west-1"}}"#),
            value,
            &[
                &format!(r#""{name}": "<secret>""#),
                r#""region": "eu-west-1""#,
            ],
        );
        assert_redacted(
            &format!(r#"curl -s -H "Authorization: Bearer {value}" https://api.example.com/v1"#),
            value,
            &["Authorization: Bearer ", "https://api.example.com/v1"],
        );
        if found_alone {
            assert_redacted(
                &format!("Here is the key {value}, keep it safe."),
                value,
                &["Here is the key ", ", keep it safe."],
            );
        }
    }
}

#[test]
fn urls_keep_everything_but_the_password() {
    for (url, password) in [
        (
            "postgres://app_user:Xk9mP2vQ7wL4@db.internal:5432/app",
            "Xk9mP2vQ7wL4",
        ),
        (
            "postgresql://app:0ZBBBuwWGng9Gz8D@localhost/app?sslmode=require",
            "0ZBBBuwWGng9Gz8D",
        ),
        (
            "mysql://root:hunter2hunter2@127.0.0.1:3306/shop",
            "hunter2hunter2",
        ),
        (
            "mongodb+srv://admin:Zq8Rk3Lw9Xm2@cluster0.abcde.mongodb.net/test",
            "Zq8Rk3Lw9Xm2",
        ),
        ("redis://:s3cr3tR3dis@cache:6379/0", "s3cr3tR3dis"),
        ("amqp://guest:rabbitPass99@mq:5672/", "rabbitPass99"),
    ] {
        let line = format!("DATABASE_URL={url}");
        let redacted = redact_text(&line);
        assert_eq!(redacted, line.replace(password, "<secret>"));
        let command = format!("psql \"{url}\" -c 'select 1'");
        assert_eq!(redact_text(&command), command.replace(password, "<secret>"));
    }
}

#[test]
fn a_slack_webhook_keeps_its_host() {
    let url = concat!(
        "https://hooks.slack.com/services/",
        "T0SSGAEPT2S/B0IX5E8MRNZ/EBBt3pdzn0MrYIi9l9qhyjd3"
    );
    assert_eq!(
        redact_text(&format!("SLACK_WEBHOOK_URL={url}")),
        "SLACK_WEBHOOK_URL=https://hooks.slack.com/services/<secret>"
    );
    assert_eq!(
        find_secrets(url).first().map(|hit| hit.kind),
        Some(SecretKind::WebhookUrl)
    );
}

#[test]
fn a_whole_env_file_keeps_its_comments_and_names() {
    let file = [
        "# Provider keys for the dev stack",
        &format!("OPENAI_API_KEY={}", FAKE_KEYS[0].value),
        &format!("export GITHUB_TOKEN='{}'", FAKE_KEYS[3].value),
        "ANTHROPIC_API_KEY=",
        "KEYBOARD_LAYOUT=us",
        "LOG_LEVEL=debug",
        "DATABASE_URL=postgres://app:Xk9mP2vQ7wL4@db:5432/app",
    ]
    .join("\n");
    assert_eq!(
        redact_text(&file),
        [
            "# Provider keys for the dev stack",
            "OPENAI_API_KEY=<secret>",
            "export GITHUB_TOKEN='<secret>'",
            "ANTHROPIC_API_KEY=",
            "KEYBOARD_LAYOUT=us",
            "LOG_LEVEL=debug",
            "DATABASE_URL=postgres://app:<secret>@db:5432/app",
        ]
        .join("\n")
    );
    assert_eq!(
        secret_names(file.lines()),
        [
            "OPENAI_API_KEY=<secret>",
            "GITHUB_TOKEN=<secret>",
            "ANTHROPIC_API_KEY=<empty>",
            "KEYBOARD_LAYOUT=<secret>",
            "LOG_LEVEL=<secret>",
            "DATABASE_URL=<secret>",
        ]
    );
}

#[test]
fn ordinary_text_stays_as_it_is() {
    for text in [
        "KEYBOARD_LAYOUT=us",
        "PASSWORD_MIN_LENGTH=12\nTOKEN_TTL_SECONDS=86400\nDATABASE_URL=postgres://db.internal:5432/app",
        "fn read_key(path: &Path) -> Result<SecretKey, Error> {\n    let cache_key = format!(\"{user}:{scope}\");\n    let api_key: SecretString = config.api_key.clone();\n    let token = request.headers().get(AUTHORIZATION);\n}",
        "struct Settings {\n    api_key: SecretString,\n    password: Option<String>,\n    token_endpoint: Url,\n}",
        "def login(username, password):\n    password_hash = bcrypt.hashpw(password.encode(), salt)\n    return session.post(LOGIN_URL, data={'user': username})",
        "const { apiKey } = useSettings();\nexport function getAccessToken(): string | undefined { return store.accessToken; }",
        "WpColorManagementOutputV1::get_surface(ZwlrOutputConfigurationHeadV1)",
        "commit 9fceb02d0ae598e95dc970b74767f19372d61af8\nAuthor: Jane Roe <jane@example.com>\nMerge: 1a2b3c4 5d6e7f8\n\n    Fix the token refresh (#1234)",
        "a1b2c3d Fix the token refresh\n9fceb02 Use KEYBOARD_LAYOUT from the settings",
        "checksum = \"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef\"",
        "request 550e8400-e29b-41d4-a716-446655440000 failed; trace {6F9619FF-8B86-D011-B42D-00CF4FC964FF}",
        "<img alt=\"dot\" src=\"data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==\">",
        "/home/jane/.cache/crownos/visual-context-engine/segments/2026-11-30.sqlite",
        "https://github.com/crown-os/crownos-secrets-manager/pull/42/files#diff-3f9a8c1",
        "Rotate the token every 90 days. The password policy needs 12 characters.",
        "target: x86_64-unknown-linux-gnu, rust-analyzer-aarch64-pc-windows-msvc",
    ] {
        assert!(
            matches!(redact_text(text), Cow::Borrowed(_)),
            "{text:?} became {:?}",
            redact_text(text)
        );
    }
}
