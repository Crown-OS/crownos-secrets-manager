//! The client of `match_secrets`: asks crownos-secretsd where its stored values are in texts.

use std::path::{Path, PathBuf};
use std::time::Duration;

use secrets_protocol::matching::{MATCH_PART_OVERLAP_BYTES, MAX_MATCH_BYTES, MAX_MATCH_TEXTS};
use secrets_protocol::{VaultMatch, error_code, secrets};

use crate::RedactError;

const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// A connection to the secrets daemon for the vault match. Only the installed context engine,
/// computer use and Suja may call it; the daemon refuses other programs.
///
/// Each call blocks until the daemon answers. In async code, call it on a blocking thread.
pub struct SecretsMatcher {
    client: Option<secrets::Client>,
    socket_directory: Option<PathBuf>,
}

impl std::fmt::Debug for SecretsMatcher {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecretsMatcher")
            .field("connected", &self.client.is_some())
            .field("socket_directory", &self.socket_directory)
            .finish()
    }
}

/// A long text that has more stored values than one reply can name is matched again in pieces
/// of this size. Each piece overlaps the next by [`MATCH_PART_OVERLAP_BYTES`], so each value is
/// in one piece in full.
const SPLIT_PIECE_BYTES: usize = 2 * MATCH_PART_OVERLAP_BYTES;

/// A text, or a part of a long text, as it goes into one call.
#[derive(Clone, Copy)]
struct Part<'text> {
    text_index: usize,
    offset: usize,
    text: &'text str,
}

/// Why one call gave no matches.
enum CallError {
    /// The texts hold more values than one reply can name.
    TooManyMatches,
    Failed(RedactError),
}

impl SecretsMatcher {
    /// Connects to the daemon of this session.
    ///
    /// # Errors
    ///
    /// [`RedactError::Unavailable`] when the daemon does not run.
    pub fn connect() -> Result<Self, RedactError> {
        Self::connect_to(None)
    }

    /// Connects to a daemon that serves in `socket_directory`, for tests.
    ///
    /// # Errors
    ///
    /// [`RedactError::Unavailable`] when no daemon serves there.
    pub fn connect_in(socket_directory: &Path) -> Result<Self, RedactError> {
        Self::connect_to(Some(socket_directory.to_owned()))
    }

    fn connect_to(socket_directory: Option<PathBuf>) -> Result<Self, RedactError> {
        let mut matcher = Self {
            client: None,
            socket_directory,
        };
        matcher.client()?;
        Ok(matcher)
    }

    /// The connection, made again when the last call lost it.
    fn client(&mut self) -> Result<&mut secrets::Client, RedactError> {
        let client = match self.client.take() {
            Some(client) => client,
            None => match &self.socket_directory {
                Some(directory) => secrets::Client::connect_in(directory),
                None => secrets::Client::connect(),
            }
            .map_err(|error| RedactError::Unavailable(error.to_string()))?,
        };
        Ok(self.client.insert(client))
    }

    /// Where the stored secret values are in `texts`, as byte ranges with the secret names.
    /// Texts of any size work: the client cuts them into calls that fit the daemon's limits.
    ///
    /// # Errors
    ///
    /// [`RedactError::Locked`] while the vault is locked, and [`RedactError::Unavailable`] when
    /// the daemon does not answer or refuses the call. Then the caller must send nothing.
    pub fn match_spans(&mut self, texts: &[&str]) -> Result<Vec<VaultMatch>, RedactError> {
        let parts = parts(texts);
        let mut found = Vec::new();
        for batch in batches(&parts) {
            self.match_batch(batch, &mut found)?;
        }
        found.sort_by_key(|found| (found.text_index, found.start, found.end));
        found.dedup();
        Ok(found)
    }

    /// Adds the matches of `batch` to `found`. When the daemon has more matches than one reply
    /// can name, the batch goes again in halves, and a long text in pieces. A piece that still
    /// has too many matches fails the call.
    fn match_batch(
        &mut self,
        batch: &[Part<'_>],
        found: &mut Vec<VaultMatch>,
    ) -> Result<(), RedactError> {
        let matches = match self.call(batch) {
            Ok(matches) => matches,
            Err(CallError::Failed(error)) => return Err(error),
            Err(CallError::TooManyMatches) => {
                let smaller = smaller_batches(batch).ok_or_else(|| {
                    RedactError::Unavailable(
                        "the text holds more stored values than one reply can name".into(),
                    )
                })?;
                for smaller_batch in smaller {
                    self.match_batch(&smaller_batch, found)?;
                }
                return Ok(());
            }
        };
        for vault_match in matches {
            let part = batch.get(vault_match.text_index).ok_or_else(|| {
                RedactError::Unavailable("the daemon named a text that it did not get".into())
            })?;
            found.push(VaultMatch {
                text_index: part.text_index,
                start: part.offset + vault_match.start,
                end: part.offset + vault_match.end,
                name: vault_match.name,
            });
        }
        Ok(())
    }

    fn call(&mut self, batch: &[Part<'_>]) -> Result<Vec<VaultMatch>, CallError> {
        let texts = batch.iter().map(|part| part.text.to_owned()).collect();
        let client = self.client().map_err(CallError::Failed)?;
        let reply = client
            .match_secrets(texts)
            .and_then(|pending| client.wait(pending, Some(CALL_TIMEOUT)));
        match reply {
            Ok(found) => Ok(found),
            Err(crownos_ipc::Error::Remote(remote)) if remote.code == error_code::LOCKED => {
                Err(CallError::Failed(RedactError::Locked))
            }
            Err(crownos_ipc::Error::Remote(remote))
                if remote.code == error_code::TOO_MANY_MATCHES =>
            {
                Err(CallError::TooManyMatches)
            }
            Err(crownos_ipc::Error::Remote(remote)) => {
                Err(CallError::Failed(RedactError::Unavailable(remote.message)))
            }
            Err(error) => {
                self.client = None;
                Err(CallError::Failed(RedactError::Unavailable(
                    error.to_string(),
                )))
            }
        }
    }
}

/// `batch` as smaller batches: two halves, or a long text as pieces of [`SPLIT_PIECE_BYTES`].
/// `None` when the batch is one text that cannot be cut smaller.
fn smaller_batches<'text>(batch: &[Part<'text>]) -> Option<Vec<Vec<Part<'text>>>> {
    match batch {
        [] => None,
        [part] if part.text.len() > SPLIT_PIECE_BYTES => Some(
            cut(*part, SPLIT_PIECE_BYTES)
                .into_iter()
                .map(|piece| vec![piece])
                .collect(),
        ),
        [_] => None,
        _ => {
            let (first, second) = batch.split_at(batch.len() / 2);
            Some(vec![first.to_vec(), second.to_vec()])
        }
    }
}

/// `part` cut into pieces of at most `max_bytes` that overlap by [`MATCH_PART_OVERLAP_BYTES`].
/// `max_bytes` must be larger than the overlap.
fn cut(part: Part<'_>, max_bytes: usize) -> Vec<Part<'_>> {
    let text = part.text;
    let mut pieces = Vec::new();
    let mut start = 0;
    loop {
        let end = text.floor_char_boundary(start + max_bytes);
        pieces.push(Part {
            text_index: part.text_index,
            offset: part.offset + start,
            text: text.get(start..end).unwrap_or_default(),
        });
        if end >= text.len() {
            break;
        }
        start = text.floor_char_boundary(end - MATCH_PART_OVERLAP_BYTES);
    }
    pieces
}

/// Each text, with a text longer than [`MAX_MATCH_BYTES`] cut into parts that overlap.
fn parts<'text>(texts: &[&'text str]) -> Vec<Part<'text>> {
    texts
        .iter()
        .enumerate()
        .flat_map(|(text_index, text)| {
            cut(
                Part {
                    text_index,
                    offset: 0,
                    text,
                },
                MAX_MATCH_BYTES,
            )
        })
        .collect()
}

/// Groups of parts that each fit one call.
fn batches<'parts, 'text>(
    parts: &'parts [Part<'text>],
) -> impl Iterator<Item = &'parts [Part<'text>]> {
    let mut rest = parts;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let mut bytes = 0;
        let count = rest
            .iter()
            .take(MAX_MATCH_TEXTS)
            .take_while(|part| {
                bytes += part.text.len();
                bytes <= MAX_MATCH_BYTES
            })
            .count()
            .max(1);
        let (batch, later) = rest.split_at(count.min(rest.len()));
        rest = later;
        Some(batch)
    })
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn no_daemon_means_unavailable() {
        let nowhere = std::env::temp_dir().join(format!("no-secretsd-{}", std::process::id()));
        assert!(matches!(
            SecretsMatcher::connect_in(&nowhere),
            Err(RedactError::Unavailable(_))
        ));
    }

    #[test]
    fn a_long_text_is_cut_into_overlapping_parts() {
        let long = "a".repeat(MAX_MATCH_BYTES * 2 + 10);
        let parts = parts(&["short", &long]);
        assert_eq!(parts[0].text, "short");
        assert!(parts[1..].iter().all(|part| part.text_index == 1));
        assert!(
            parts[1..]
                .iter()
                .all(|part| part.text.len() <= MAX_MATCH_BYTES)
        );
        for pair in parts[1..].windows(2) {
            assert_eq!(
                pair[0].offset + pair[0].text.len() - pair[1].offset,
                MATCH_PART_OVERLAP_BYTES
            );
        }
        let last = &parts[parts.len() - 1];
        assert_eq!(last.offset + last.text.len(), long.len());
    }

    #[test]
    fn batches_stay_inside_the_limits() {
        let text = "b".repeat(MAX_MATCH_BYTES / 3);
        let many: Vec<&str> = std::iter::repeat_n(text.as_str(), 7)
            .chain(std::iter::repeat_n("c", MAX_MATCH_TEXTS + 5))
            .collect();
        let parts = parts(&many);
        let batches: Vec<&[Part<'_>]> = batches(&parts).collect();
        assert_eq!(
            batches.iter().map(|batch| batch.len()).sum::<usize>(),
            parts.len()
        );
        for batch in batches {
            assert!(batch.len() <= MAX_MATCH_TEXTS);
            assert!(batch.iter().map(|part| part.text.len()).sum::<usize>() <= MAX_MATCH_BYTES);
        }
    }

    #[test]
    fn a_crowded_batch_goes_again_in_halves_and_a_long_text_in_pieces() {
        let short = Part {
            text_index: 0,
            offset: 0,
            text: "a",
        };
        let halves = smaller_batches(&[short, short, short]).unwrap();
        assert_eq!(halves.iter().map(Vec::len).collect::<Vec<_>>(), [1, 2]);
        assert!(smaller_batches(&[short]).is_none());

        let long = "z".repeat(SPLIT_PIECE_BYTES * 2);
        let part = Part {
            text_index: 3,
            offset: 100,
            text: &long,
        };
        let pieces = smaller_batches(&[part]).unwrap();
        assert!(pieces.len() > 1);
        for piece in pieces.iter().flatten() {
            assert_eq!(piece.text_index, 3);
            assert!(piece.text.len() <= SPLIT_PIECE_BYTES);
        }
        let last = pieces.last().and_then(|batch| batch.first()).unwrap();
        assert_eq!(last.offset + last.text.len(), 100 + long.len());
        assert!(smaller_batches(&[pieces[0][0]]).is_none());
    }
}
