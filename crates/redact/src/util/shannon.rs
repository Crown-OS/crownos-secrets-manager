//! Shannon entropy of a string, in bits for each character.

/// Longer strings than this are measured against the expected entropy of this length. The
/// expected entropy only goes up with the length, so the limit makes the check easier to pass,
/// and it keeps the binomial sum free of underflow.
const LONGEST_EXPECTED_LENGTH: u32 = 256;

/// The entropy of the byte frequencies of `text`.
pub(crate) fn entropy(text: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &byte in text {
        if let Some(count) = counts.get_mut(usize::from(byte)) {
            *count += 1;
        }
    }
    let length = f64::from(u32::try_from(text.len()).unwrap_or(u32::MAX));
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let share = f64::from(count) / length;
            -share * share.log2()
        })
        .sum()
}

/// The mean of [`entropy`] for a string of `length` characters that are drawn at random from
/// `alphabet` symbols. A short random string has less entropy than `log2(alphabet)`, because
/// some symbols occur twice by chance:
///
/// `E[H] = log2(n) - (k / n) * E[X log2 X]`, where `X ~ Binomial(n, 1 / k)`.
pub(crate) fn expected_random_entropy(length: usize, alphabet: u32) -> f64 {
    let draws = u32::try_from(length)
        .unwrap_or(u32::MAX)
        .min(LONGEST_EXPECTED_LENGTH);
    if draws < 2 || alphabet < 2 {
        return 0.0;
    }
    let symbols = f64::from(alphabet);
    let total = f64::from(draws);
    let chance = 1.0 / symbols;
    let odds = chance / (1.0 - chance);
    let mut probability = (1.0 - chance).powf(total);
    let mut sum_of_x_log_x = 0.0;
    for count in 0..draws {
        probability *= f64::from(draws - count) / f64::from(count + 1) * odds;
        let occurrences = f64::from(count + 1);
        sum_of_x_log_x += probability * occurrences * occurrences.log2();
    }
    total.log2() - symbols / total * sum_of_x_log_x
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_counts_bits_for_each_character() {
        assert!(entropy(b"aaaa").abs() < 1e-9);
        assert!((entropy(b"abab") - 1.0).abs() < 1e-9);
        assert!((entropy(b"0123456789abcdef") - 4.0).abs() < 1e-9);
    }

    #[test]
    fn the_expected_entropy_agrees_with_measured_random_strings() {
        assert!((expected_random_entropy(24, 62) - 4.25).abs() < 0.03);
        assert!((expected_random_entropy(40, 62) - 4.77).abs() < 0.03);
        assert!((expected_random_entropy(64, 16) - 3.83).abs() < 0.03);
        assert!(expected_random_entropy(1000, 62) < 62f64.log2());
    }
}
