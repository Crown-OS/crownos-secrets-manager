/// The shortest and the longest payment card number, in digits.
pub(crate) const CARD_MIN_DIGITS: usize = 13;
pub(crate) const CARD_MAX_DIGITS: usize = 19;

/// The shortest and the longest IBAN (ISO 13616), in characters.
pub(crate) const IBAN_MIN_LENGTH: usize = 15;
pub(crate) const IBAN_MAX_LENGTH: usize = 34;
/// The country code and the two check digits, which the check moves to the end.
const IBAN_HEAD_LENGTH: usize = 4;
const IBAN_MODULUS: u32 = 97;
/// The remainder of a valid IBAN.
const IBAN_VALID_REMAINDER: u32 = 1;
/// A letter is 10 to 35, two digits; a digit is one.
const FIRST_TWO_DIGIT_VALUE: u32 = 10;
const ONE_DIGIT_SHIFT: u32 = 10;
const TWO_DIGIT_SHIFT: u32 = 100;
const DECIMAL_BASE: u32 = 10;
const LUHN_DOUBLED_DIGIT_OFFSET: u32 = 9;

/// Whether a run of digits passes the Luhn check, as every payment card number does.
pub(crate) fn is_valid(digits: &str) -> bool {
    let mut sum = 0;
    let mut double = false;
    for digit in digits.bytes().rev() {
        if !digit.is_ascii_digit() {
            return false;
        }
        let mut value = u32::from(digit - b'0');
        if double {
            value *= 2;
            if value > LUHN_DOUBLED_DIGIT_OFFSET {
                value -= LUHN_DOUBLED_DIGIT_OFFSET;
            }
        }
        sum += value;
        double = !double;
    }
    sum % DECIMAL_BASE == 0 && !digits.is_empty()
}

/// Whether `text` is a payment card number: 13 to 19 digits that pass the Luhn check, with
/// any separators between them.
pub(crate) fn is_card_number(text: &str) -> bool {
    let digits: String = text.chars().filter(char::is_ascii_digit).collect();
    (CARD_MIN_DIGITS..=CARD_MAX_DIGITS).contains(&digits.len()) && is_valid(&digits)
}

/// The mod-97 check of an IBAN: letters become two digits, the first four characters move last.
pub(crate) fn iban_is_valid(iban: &str) -> bool {
    if !(IBAN_MIN_LENGTH..=IBAN_MAX_LENGTH).contains(&iban.len()) || !iban.is_ascii() {
        return false;
    }
    let (head, tail) = iban.split_at(IBAN_HEAD_LENGTH);
    let rearranged = format!("{tail}{head}");
    let mut remainder = 0u32;
    for character in rearranged.chars() {
        let value = match character {
            '0'..='9' => u32::from(character) - u32::from('0'),
            'A'..='Z' => u32::from(character) - u32::from('A') + FIRST_TWO_DIGIT_VALUE,
            _ => return false,
        };
        let shift = if value >= FIRST_TWO_DIGIT_VALUE {
            TWO_DIGIT_SHIFT
        } else {
            ONE_DIGIT_SHIFT
        };
        remainder = (remainder * shift + value) % IBAN_MODULUS;
    }
    remainder == IBAN_VALID_REMAINDER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_accepts_test_cards_only() {
        assert!(is_valid("4111111111111111"));
        assert!(is_valid("5500000000000004"));
        assert!(!is_valid("4111111111111112"));
        assert!(!is_valid(""));
    }

    #[test]
    fn iban_check_digits_are_verified() {
        assert!(iban_is_valid("GB82WEST12345698765432"));
        assert!(iban_is_valid("DE89370400440532013000"));
        assert!(!iban_is_valid("DE89370400440532013001"));
        assert!(!iban_is_valid("SHORT"));
    }
}
