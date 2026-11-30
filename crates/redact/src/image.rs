//! Opaque fills over secrets in a picture.
//!
//! A box is filled with one solid colour. It is not blurred or pixelated: software can read
//! short blurred or pixelated text again (Hill et al., PoPETs 2016; Unredacter, 2022). A fill
//! is also cheaper.

use crate::RedactError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// Bytes in the order red, green, blue, alpha. computer-use converts each capture to it. It
    /// is `ABGR8888` and `XBGR8888` of `wl_shm` on a little-endian CPU.
    Rgba8,
    /// Bytes in the order blue, green, red, alpha. It is `ARGB8888` and `XRGB8888` of `wl_shm`
    /// on a little-endian CPU.
    Bgra8,
}

const BYTES_PER_PIXEL: usize = 4;

/// The fill colour as red, green and blue: a dark grey that is not black, so a filled box is
/// different from a dark area of the screen.
pub const FILL_RGB: [u8; 3] = [0x30, 0x30, 0x36];

/// Each fill is larger than its box by this many pixels on each side. Text boxes from OCR and
/// from accessibility trees are not exact, and an anti-aliased glyph edge can be outside them.
pub const FILL_MARGIN: u32 = 2;

impl PixelFormat {
    const fn fill_pixel(self) -> [u8; BYTES_PER_PIXEL] {
        let [red, green, blue] = FILL_RGB;
        match self {
            Self::Rgba8 => [red, green, blue, u8::MAX],
            Self::Bgra8 => [blue, green, red, u8::MAX],
        }
    }
}

/// A rectangle in pixels, from its top-left corner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelBox {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

impl PixelBox {
    /// The box with [`FILL_MARGIN`] on each side, cut to the picture, as pixel ranges.
    fn fill_area(
        self,
        width: u32,
        height: u32,
    ) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
        let range = |start: u32, length: u32, limit: u32| {
            let first = start.saturating_sub(FILL_MARGIN).min(limit);
            let last = start
                .saturating_add(length)
                .saturating_add(FILL_MARGIN)
                .min(limit);
            to_index(first)..to_index(last)
        };
        (
            range(self.x, self.width, width),
            range(self.y, self.height, height),
        )
    }
}

fn to_index(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// Fills each box, and [`FILL_MARGIN`] around it, with an opaque [`FILL_RGB`]. `stride` is the
/// number of bytes from the start of one row to the start of the next. A box that is partly
/// outside the picture is cut to it.
///
/// # Errors
///
/// [`RedactError::InvalidImage`] when a row is longer than `stride` or the buffer is too small
/// for `height` rows. The buffer is then not changed, and the caller must not send it.
pub fn redact_image(
    pixels: &mut [u8],
    width: u32,
    height: u32,
    stride: usize,
    format: PixelFormat,
    boxes: &[PixelBox],
) -> Result<(), RedactError> {
    let row_bytes = to_index(width)
        .checked_mul(BYTES_PER_PIXEL)
        .ok_or(RedactError::InvalidImage("the width is too large"))?;
    if row_bytes > stride {
        return Err(RedactError::InvalidImage("a row is longer than the stride"));
    }
    let needed = match to_index(height).checked_sub(1) {
        None => 0,
        Some(last_row) => last_row
            .checked_mul(stride)
            .and_then(|start| start.checked_add(row_bytes))
            .ok_or(RedactError::InvalidImage("the picture is too large"))?,
    };
    if pixels.len() < needed {
        return Err(RedactError::InvalidImage(
            "the buffer is smaller than the rows",
        ));
    }
    let fill = format.fill_pixel();
    for pixel_box in boxes {
        let (columns, rows) = pixel_box.fill_area(width, height);
        for row in rows {
            let start = row * stride + columns.start * BYTES_PER_PIXEL;
            let end = row * stride + columns.end * BYTES_PER_PIXEL;
            if let Some(span) = pixels.get_mut(start..end) {
                span.as_chunks_mut::<BYTES_PER_PIXEL>().0.fill(fill);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const WIDTH: u32 = 40;
    const HEIGHT: u32 = 30;
    /// Rows with padding, as `wl_shm` buffers often have.
    const STRIDE: usize = 48 * BYTES_PER_PIXEL;

    /// A picture where each pixel is different, so a changed pixel shows.
    fn picture() -> Vec<u8> {
        (0..STRIDE * HEIGHT as usize)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect()
    }

    fn pixel(pixels: &[u8], x: usize, y: usize) -> &[u8] {
        let start = y * STRIDE + x * BYTES_PER_PIXEL;
        &pixels[start..start + BYTES_PER_PIXEL]
    }

    fn is_inside(x: usize, y: usize, pixel_box: PixelBox) -> bool {
        let margin = FILL_MARGIN as usize;
        let left = (pixel_box.x as usize).saturating_sub(margin);
        let top = (pixel_box.y as usize).saturating_sub(margin);
        let right = pixel_box.x as usize + pixel_box.width as usize + margin;
        let bottom = pixel_box.y as usize + pixel_box.height as usize + margin;
        (left..right).contains(&x) && (top..bottom).contains(&y)
    }

    #[test]
    fn pixels_in_a_box_are_filled_and_the_others_stay() {
        for (format, expected) in [
            (PixelFormat::Rgba8, [0x30, 0x30, 0x36, 0xff]),
            (PixelFormat::Bgra8, [0x36, 0x30, 0x30, 0xff]),
        ] {
            let original = picture();
            let mut pixels = original.clone();
            let secret = PixelBox {
                x: 10,
                y: 5,
                width: 12,
                height: 6,
            };
            redact_image(&mut pixels, WIDTH, HEIGHT, STRIDE, format, &[secret]).unwrap();
            for y in 0..HEIGHT as usize {
                for x in 0..WIDTH as usize {
                    if is_inside(x, y, secret) {
                        assert_eq!(pixel(&pixels, x, y), expected, "({x}, {y})");
                    } else {
                        assert_eq!(pixel(&pixels, x, y), pixel(&original, x, y), "({x}, {y})");
                    }
                }
            }
            let padding = WIDTH as usize * BYTES_PER_PIXEL..STRIDE;
            for y in 0..HEIGHT as usize {
                let row = y * STRIDE;
                assert_eq!(
                    pixels[row + padding.start..row + padding.end],
                    original[row + padding.start..row + padding.end]
                );
            }
        }
    }

    #[test]
    fn a_box_at_the_edge_is_cut_to_the_picture() {
        let mut pixels = picture();
        let corner = PixelBox {
            x: WIDTH - 3,
            y: HEIGHT - 2,
            width: 100,
            height: 100,
        };
        redact_image(
            &mut pixels,
            WIDTH,
            HEIGHT,
            STRIDE,
            PixelFormat::Rgba8,
            &[corner],
        )
        .unwrap();
        assert_eq!(
            pixel(&pixels, WIDTH as usize - 1, HEIGHT as usize - 1),
            [0x30, 0x30, 0x36, 0xff]
        );
        assert_ne!(pixel(&pixels, 0, 0), [0x30, 0x30, 0x36, 0xff]);
    }

    #[test]
    fn a_buffer_that_does_not_fit_is_refused_and_unchanged() {
        let original = picture();
        let mut pixels = original.clone();
        let everything = PixelBox {
            x: 0,
            y: 0,
            width: WIDTH,
            height: HEIGHT,
        };
        assert!(matches!(
            redact_image(
                &mut pixels,
                WIDTH,
                HEIGHT + 1,
                STRIDE,
                PixelFormat::Rgba8,
                &[everything]
            ),
            Err(RedactError::InvalidImage(_))
        ));
        assert!(matches!(
            redact_image(
                &mut pixels,
                64,
                HEIGHT,
                STRIDE,
                PixelFormat::Rgba8,
                &[everything]
            ),
            Err(RedactError::InvalidImage(_))
        ));
        assert_eq!(pixels, original);
    }
}
