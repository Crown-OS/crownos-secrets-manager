use crownos_redact::{PixelBox, PixelFormat, RedactError, redact_image};

#[test]
fn opaque_fill_respects_row_padding_and_pixel_order() -> Result<(), RedactError> {
    let region = PixelBox {
        x: 0,
        y: 0,
        width: 1,
        height: 1,
    };
    for (format, fill) in [
        (PixelFormat::Rgba8, [0x30, 0x30, 0x36, 0xff]),
        (PixelFormat::Bgra8, [0x36, 0x30, 0x30, 0xff]),
    ] {
        let mut pixels = [7; 36];
        redact_image(&mut pixels, 4, 2, 20, format, &[region])?;
        let mut rows = pixels.chunks(20);
        assert_eq!(
            rows.next(),
            Some([fill, fill, fill, [7; 4], [7; 4]].as_flattened())
        );
        assert_eq!(rows.next(), Some([fill, fill, fill, [7; 4]].as_flattened()));
    }
    Ok(())
}
