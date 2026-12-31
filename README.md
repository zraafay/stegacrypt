# StegaCrypt

**Hide secrets in plain sight.** StegaCrypt is a browser-based steganography tool that tucks a hidden message into the least significant bits of any image — and reveals it again later. Everything runs locally in your browser; images and secrets never leave your device.

No build step, no dependencies, no server. Just open `index.html`.

**Live demo:** https://zraafay.github.io/stegacrypt/

## Features

- **Encode & decode** — hide a UTF-8 message inside an image, then extract it from the resulting PNG.
- **LSB steganography** — 3 bits per pixel, written into the R, G, and B channels (alpha is untouched).
- **Self-describing payload** — a 32-bit big-endian length header followed by the UTF-8 message bytes, so decoding needs no extra configuration.
- **SHA-256 fingerprints** — view the hash of the original image, the encoded output, and any image you decode. Uses the Web Crypto API with a pure-JS fallback for insecure contexts.
- **100% local** — all pixel work happens on `<canvas>` in your browser. Nothing is uploaded.
- **Drag & drop** — or browse for PNG, JPG, WebP, or GIF files up to 25 MB.
- **Capacity meter** — live byte counter and usable capacity for the loaded cover image.
- **Thoughtful UX** — dark particle backdrop, keyboard-accessible tabs, copy-to-clipboard buttons, and toast notifications.

## Usage

1. Open `index.html` in any modern browser (or serve the folder locally with `python -m http.server 8000`).
2. **Encode:** upload a cover image, type your secret message, and click **Encode Message**. Download the resulting PNG.
3. **Decode:** switch to the **Decode** tab, upload an encoded image, and click **Decode Image** to reveal the message.

### Capacity

An image of `W × H` pixels holds 3 bits per pixel:

```
max message bytes = floor((W × H × 3 − 32) / 8)
```

The 32 header bits store the message length. A 1000 × 1000 image fits about 374 KB of text.

### Tips

- **Use PNG** for the encoded output. Lossy formats like JPEG recompress pixel values and destroy the hidden bits.
- Large, detailed images make the few flipped least-significant bits far harder to notice.
- Minimum image size is 10 × 10 pixels.

## How it works

```
header:  32-bit big-endian message length (bits, MSB first)
payload: message bytes as UTF-8 (bits, MSB first)
```

Bits are written sequentially into the R, G, B channels of each pixel (bit `i` → pixel `floor(i / 3)`, channel `i % 3`), replacing only the least significant bit of each channel. Decoding reads the length header, extracts that many bytes, and validates them as UTF-8.

## Project structure

```
index.html   Page markup, encode/decode panels, inline SVG icons
styles.css   Theming (custom properties), layout, responsive dark UI
script.js    Image loading, LSB encode/decode, SHA-256, clipboard, particles
```

## Tech

Plain HTML, CSS, and vanilla JavaScript. No frameworks, no bundler, no npm install.

## Disclaimer

StegaCrypt is for education, CTF challenges, and watermarking experiments. Steganography hides *that* a message exists — it is **not encryption**. Do not rely on it alone to protect sensitive data; encrypt your message first if confidentiality matters.

## License

[MIT](LICENSE) © 2026 Raafay Zeeshan
