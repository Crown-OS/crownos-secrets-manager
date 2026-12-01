//! Finds a checked number inside a run of character groups, such as a card number with a CVV
//! or an expiry date after it, or an IBAN with a currency after it. A regular expression takes
//! the whole run, so a check on that run alone fails and the number would stay visible.

use std::ops::Range;

/// The places where a group starts and ends in `run`. A group is a run of characters that are
/// not separators.
fn group_edges(run: &str, is_separator: fn(char) -> bool) -> (Vec<usize>, Vec<usize>) {
    let mut starts = Vec::new();
    let mut ends = Vec::new();
    let mut inside_group = false;
    for (index, character) in run.char_indices() {
        match (is_separator(character), inside_group) {
            (false, false) => starts.push(index),
            (true, true) => ends.push(index),
            _ => {}
        }
        inside_group = !is_separator(character);
    }
    if inside_group {
        ends.push(run.len());
    }
    (starts, ends)
}

/// The spans of `run` that `is_valid` accepts, from left to right and without overlaps. Each
/// span starts and ends at the edge of a group, so a number never takes part of a group. At
/// each start the longest valid span wins. A span is at most `max_span_bytes` long.
pub(crate) fn valid_spans(
    run: &str,
    is_separator: fn(char) -> bool,
    max_span_bytes: usize,
    is_valid: impl Fn(&str) -> bool,
) -> Vec<Range<usize>> {
    let (starts, ends) = group_edges(run, is_separator);
    let mut spans: Vec<Range<usize>> = Vec::new();
    for start in starts {
        if spans.last().is_some_and(|last| start < last.end) {
            continue;
        }
        let longest_valid = ends
            .iter()
            .rev()
            .filter(|end| **end > start && **end - start <= max_span_bytes)
            .find(|end| run.get(start..**end).is_some_and(&is_valid));
        if let Some(end) = longest_valid {
            spans.push(start..*end);
        }
    }
    spans
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn is_space(character: char) -> bool {
        character == ' '
    }

    #[test]
    fn the_longest_valid_span_at_each_start_wins() {
        let run = "12 3456 78 9";
        let spans = valid_spans(run, is_space, run.len(), |text| text == "3456 78");
        assert_eq!(spans, vec![3..10]);
    }

    #[test]
    fn spans_do_not_overlap_and_respect_the_length_limit() {
        let run = "aa bb aa bb";
        let even = |text: &str| text.len() == 5;
        assert_eq!(valid_spans(run, is_space, 5, even), vec![0..5, 6..11]);
        assert!(valid_spans(run, is_space, 4, even).is_empty());
    }
}
