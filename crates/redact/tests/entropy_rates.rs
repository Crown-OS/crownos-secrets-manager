//! The miss rate of the entropy rule on random tokens, and its false alarms on real names.
//!
//! The limits come from a measurement of 21 198 runs of 24 or more characters in the CrownOS
//! sources (Rust, TOML, Markdown, JSON, TypeScript and more). The rule flagged 198 of them and no
//! code identifier: 185 random strings (test keys, base64 data), 12 disk model and serial ids and
//! 1 device name.
//! Run with `--nocapture` to see the rates.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use crownos_redact::{SecretKind, find_secrets};

const SAMPLES: u32 = 4000;

/// A small seeded generator, so the test gives the same tokens each time.
struct XorShift(u64);

impl XorShift {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % u64::try_from(limit).unwrap()).unwrap()
    }

    fn token(&mut self, alphabet: &[u8], length: usize) -> String {
        (0..length)
            .map(|_| char::from(alphabet[self.below(alphabet.len())]))
            .collect()
    }
}

fn is_token(text: &str) -> bool {
    find_secrets(text)
        .iter()
        .any(|hit| hit.kind == SecretKind::HighEntropyToken)
}

fn miss_rate(alphabet: &[u8], length: usize, seed: u64) -> f64 {
    let mut random = XorShift(seed);
    let missed = (0..SAMPLES)
        .filter(|_| !is_token(&random.token(alphabet, length)))
        .count();
    f64::from(u32::try_from(missed).unwrap()) / f64::from(SAMPLES)
}

#[test]
fn random_tokens_are_rarely_missed() {
    const BASE62: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const BASE64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const BASE36: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    const HEX: &[u8] = b"0123456789abcdef";
    for (label, alphabet, length, limit) in [
        ("base62", BASE62, 24, 0.03),
        ("base62", BASE62, 32, 0.02),
        ("base62", BASE62, 48, 0.01),
        ("base64url", BASE64URL, 24, 0.04),
        ("base64url", BASE64URL, 43, 0.01),
        ("base36", BASE36, 24, 0.10),
        ("base36", BASE36, 32, 0.07),
        ("hex", HEX, 24, 0.04),
        ("hex", HEX, 48, 0.01),
    ] {
        let rate = miss_rate(alphabet, length, 0x9e37_79b9_7f4a_7c15 ^ length as u64);
        eprintln!("{label} length {length}: {:.2} % missed", rate * 100.0);
        assert!(rate <= limit, "{label} {length}: {rate}");
    }
}

#[test]
fn real_identifiers_are_not_tokens() {
    for name in [
        "getUserAccountSettingsForCurrentSession",
        "AbstractSingletonProxyFactoryBean",
        "handleIncomingWebSocketMessage2",
        "UIApplicationDelegateAdaptor2023",
        "SomeVeryLongTypeNameWithGenerics123",
        "NSApplicationDidFinishLaunchingNotification",
        "PFN_vkGetPhysicalDeviceSurfacePresentModesKHR",
        "ExtImageCopyCaptureSessionV1",
        "ZwpLinuxDmabufFeedbackV1",
        "CrownosGuestSeatManagerV1",
        "kImpellerDrawStyleStrokeAndFill",
        "nvmlDeviceGetMemoryInfo_v2",
        "gl_MaxFragmentUniformVectors",
        "KEY_XF86KbdBrightnessDown",
        "x86_64-unknown-linux-gnu",
        "wgsl-analyzer-x86_64-unknown-linux-musl",
        "release-2026-11-30-build-1234",
        "python3-pip-24-0-1-noble-amd64",
        "MAX_PENDING_REQUESTS_PER_CALLER",
        "CROWNOS_SECRETS_DEBUG_ADMIN_EXECUTABLES",
        "NVIDIA_NIM_API_KEY_PRODUCTION_2",
        "test_the_span_of_a_named_value_covers",
        "gpu-follows-newest-seat-2026-11-27",
    ] {
        assert!(!is_token(name), "{name}");
    }
}

/// A Kubernetes pod name ends with two random parts, so the rule flags it. This is a known false
/// alarm: a redacted pod name costs little, and a rule that passes it would miss random tokens
/// with `-` in them.
#[test]
fn a_pod_name_with_random_parts_is_a_token() {
    assert!(is_token("kubernetes-dashboard-7d9f8b6c5-x2k4p"));
}
