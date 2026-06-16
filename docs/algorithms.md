# Algorithms Overview

## Whitespace Text Steganography

The text module encodes payload bits by changing runs of spaces in a text container. It stores a small magic header and message length, supports extraction, and includes basic statistical analysis of suspicious space runs.

## BMP LSB

The BMP module hides payload bits in the least significant bits of RGB channels. A key-derived pseudo-random permutation spreads the payload across the image. The module stores message length and a magic marker before the payload.

## Koch-Zhao DCT

The Koch-Zhao modules split the luminance channel into 8x8 blocks, apply DCT, and encode bits by controlling the magnitude relationship between two selected mid-frequency coefficients. The raster module supports several image formats; the JPEG-oriented module saves JPEG output and exposes coefficient statistics.

## IP Covert Channel

The IP module builds synthetic IPv4 packets and writes them to PCAP files. It demonstrates how fields such as ToS, length low bits, or checksum can carry a payload in a controlled offline setting. It also decodes and analyzes generated captures.

