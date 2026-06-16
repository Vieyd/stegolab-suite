# StegoLab Suite

Educational Python toolkit for image steganography and offline covert-channel experiments.

This repository packages several information-security lab projects into one portfolio-ready codebase. It demonstrates classic hiding techniques, visual quality metrics, Tkinter GUI demos, and packet-capture based covert-channel analysis.

## Features

- Whitespace text steganography with CLI and GUI workflows.
- LSB embedding for BMP images with key-based channel permutation.
- Koch-Zhao DCT steganography for raster images.
- JPEG-oriented Koch-Zhao workflow with coefficient statistics.
- Offline IPv4 covert channel experiments using generated PCAP files.
- Image quality metrics: MD, AD, NAD, MSE, NMSE, SNR, L2, IF, NC, CQ, SC, PSNR.
- Small educational sample messages in `examples/`.

## Project Layout

```text
src/stego_lab/
  text_whitespace/    Text steganography based on space runs
  lsb_bmp/            BMP LSB embedding and extraction
  koch_zhao/          Raster DCT-based Koch-Zhao method
  jpeg_koch_zhao/     JPEG-oriented DCT workflow
  ip_covert/          Offline IPv4 covert-channel PCAP tools
  metrics/            Shared image quality metrics
examples/
  messages/           Minimal sample payloads
  text/               Text container sample
docs/
  algorithms.md       Short technical overview
  ethics.md           Educational-use disclaimer
```

## Installation

```bash
python -m venv .venv
python -m pip install -U pip
python -m pip install -r requirements.txt
```

Tkinter is required for GUI demos. It is included with many Python distributions, but on some Linux systems it may need to be installed separately.

## Running Demos

Whitespace text steganography has a CLI:

```bash
python -m stego_lab.text_whitespace.main analyze -f examples/text/container.txt --json
python -m stego_lab.text_whitespace.main encrypt -m examples/messages/secret.txt -c examples/text/container.txt -o out/text_stego.txt
python -m stego_lab.text_whitespace.main decrypt -s out/text_stego.txt -o out/recovered_secret.txt
```

GUI entry points:

```bash
python -m stego_lab.text_whitespace.main gui
python -m stego_lab.lsb_bmp.main
python -m stego_lab.koch_zhao.main
python -m stego_lab.jpeg_koch_zhao.main
python -m stego_lab.ip_covert.main
```

For image demos, provide your own small BMP/JPEG/PNG files or add clearly licensed samples under `examples/`. Generated stego files and PCAPs are intentionally ignored by Git.

## Educational Disclaimer

This project is intended for coursework, portfolio demonstration, and controlled lab environments. The IP covert-channel module works with offline PCAP files and should not be used to transmit hidden data across networks you do not own or administer. See `docs/ethics.md`.

## Repository Description

Educational Python toolkit for image steganography and covert channel experiments, featuring LSB BMP embedding, Koch-Zhao DCT methods, JPEG/raster workflows, IP packet covert channels, GUI demos, and quality metrics.

