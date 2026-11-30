//! Replaces byte ranges of a text with placeholders.

use std::borrow::Cow;

/// A byte range to replace, with the name of the secret when the vault knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Span<Name> {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) name: Option<Name>,
}

/// Sorts the spans and joins the ones that overlap or touch. A joined span keeps the first
/// name in it. A range outside `text` is cut to the text, and a range that cuts a character is
/// made wider to the full character, so the replacement removes more, never less.
pub(crate) fn merged<Name: Copy>(
    text: &str,
    spans: impl IntoIterator<Item = Span<Name>>,
) -> Vec<Span<Name>> {
    let mut spans: Vec<Span<Name>> = spans
        .into_iter()
        .map(|span| Span {
            start: text.floor_char_boundary(span.start),
            end: text.ceil_char_boundary(span.end),
            name: span.name,
        })
        .filter(|span| span.start < span.end)
        .collect();
    spans.sort_by_key(|span| span.start);
    let mut joined: Vec<Span<Name>> = Vec::with_capacity(spans.len());
    for span in spans {
        match joined.last_mut() {
            Some(last) if span.start <= last.end => {
                last.end = last.end.max(span.end);
                last.name = last.name.or(span.name);
            }
            _ => joined.push(span),
        }
    }
    joined
}

/// `text` with each span replaced by `placeholder(name)`. The spans must come from
/// [`merged`].
pub(crate) fn replaced<'text, Name: Copy>(
    text: &'text str,
    spans: &[Span<Name>],
    placeholder: impl Fn(Option<Name>) -> Cow<'static, str>,
) -> Cow<'text, str> {
    if spans.is_empty() {
        return Cow::Borrowed(text);
    }
    let mut redacted = String::with_capacity(text.len());
    let mut kept_until = 0;
    for span in spans {
        redacted.push_str(text.get(kept_until..span.start).unwrap_or_default());
        redacted.push_str(&placeholder(span.name));
        kept_until = span.end;
    }
    redacted.push_str(text.get(kept_until..).unwrap_or_default());
    Cow::Owned(redacted)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn span(start: usize, end: usize, name: Option<&str>) -> Span<&str> {
        Span { start, end, name }
    }

    #[test]
    fn overlapping_and_touching_spans_join() {
        let text = "0123456789";
        let joined = merged(
            text,
            [
                span(6, 8, None),
                span(0, 2, None),
                span(1, 4, Some("a")),
                span(4, 5, None),
            ],
        );
        assert_eq!(joined, vec![span(0, 5, Some("a")), span(6, 8, None)]);
    }

    #[test]
    fn a_range_that_cuts_a_character_grows_to_the_full_character() {
        let text = "aé b";
        assert_eq!(merged(text, [span(2, 99, None)]), vec![span(1, 5, None)]);
    }

    #[test]
    fn replacement_keeps_the_text_between_spans() {
        let text = "a=1 b=2";
        let spans = merged(text, [span(2, 3, None), span(6, 7, Some("b"))]);
        let redacted = replaced(text, &spans, |name| Cow::Owned(format!("<{name:?}>")));
        assert_eq!(redacted, "a=<None> b=<Some(\"b\")>");
        assert!(matches!(
            replaced::<&str>(text, &[], |_| Cow::Borrowed("")),
            Cow::Borrowed(_)
        ));
    }
}
