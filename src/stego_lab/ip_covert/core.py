
from __future__ import annotations

import binascii
import hashlib
import struct
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from scapy.all import IP, UDP, Raw, rdpcap, wrpcap  # type: ignore


MAGIC = b"IPCV1"
HEADER_STRUCT = struct.Struct(">5sBII")  # magic, variant, msg_len_bytes, crc32
DEFAULT_SRC_IP = "10.0.0.1"
DEFAULT_DST_IP = "10.0.0.2"
DEFAULT_SPORT = 40000
DEFAULT_DPORT = 40001


class CovertChannelError(Exception):
    """Ошибка работы скрытого канала."""


@dataclass
class MessageStats:
    path: str
    name: str
    size_bytes: int
    size_bits: int
    crc32_hex: str
    sha256_hex: str


def variant_name(variant: int) -> str:
    if variant == 1:
        return "Вариант 1: ToS + len"
    if variant == 2:
        return "Вариант 2: ToS + chksum"
    raise CovertChannelError(f"Неизвестный вариант: {variant}")


def bits_per_packet(variant: int) -> int:
    if variant == 1:
        return 12  # 8 бит в ToS + 4 бита в младшей тетраде len
    if variant == 2:
        return 24  # 8 бит в ToS + 16 бит в chksum
    raise CovertChannelError(f"Неизвестный вариант: {variant}")


def read_message_stats(path: str | Path) -> MessageStats:
    p = Path(path)
    data = p.read_bytes()
    crc32_hex = f"0x{binascii.crc32(data) & 0xFFFFFFFF:08X}"
    sha256_hex = hashlib.sha256(data).hexdigest()
    return MessageStats(
        path=str(p),
        name=p.name,
        size_bytes=len(data),
        size_bits=len(data) * 8,
        crc32_hex=crc32_hex,
        sha256_hex=sha256_hex,
    )


def _int_to_bits(value: int, width: int) -> list[int]:
    return [(value >> shift) & 1 for shift in range(width - 1, -1, -1)]


def _bits_to_int(bits: Iterable[int]) -> int:
    value = 0
    for bit in bits:
        value = (value << 1) | (int(bit) & 1)
    return value


def bytes_to_bits_msb(data: bytes) -> list[int]:
    out: list[int] = []
    for b in data:
        out.extend(_int_to_bits(b, 8))
    return out


def bits_to_bytes_msb(bits: list[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise CovertChannelError("Число бит не кратно 8.")
    out = bytearray()
    for i in range(0, len(bits), 8):
        out.append(_bits_to_int(bits[i:i + 8]))
    return bytes(out)


def build_payload(message_bytes: bytes, variant: int) -> bytes:
    crc32 = binascii.crc32(message_bytes) & 0xFFFFFFFF
    header = HEADER_STRUCT.pack(MAGIC, variant, len(message_bytes), crc32)
    return header + message_bytes


def parse_payload(payload: bytes, expected_variant: int | None = None) -> tuple[bytes, dict]:
    if len(payload) < HEADER_STRUCT.size:
        raise CovertChannelError("Полезная нагрузка слишком короткая.")
    magic, variant, msg_len, crc32 = HEADER_STRUCT.unpack(payload[:HEADER_STRUCT.size])
    if magic != MAGIC:
        raise CovertChannelError("Служебный заголовок не найден.")
    if expected_variant is not None and variant != expected_variant:
        raise CovertChannelError(
            f"В заголовке указан вариант {variant}, а выбран вариант {expected_variant}."
        )
    body = payload[HEADER_STRUCT.size:HEADER_STRUCT.size + msg_len]
    if len(body) != msg_len:
        raise CovertChannelError("Размер сообщения в заголовке не совпадает с фактическим.")
    actual_crc32 = binascii.crc32(body) & 0xFFFFFFFF
    if actual_crc32 != crc32:
        raise CovertChannelError(
            f"CRC32 не совпадает: ожидалось 0x{crc32:08X}, получено 0x{actual_crc32:08X}."
        )
    info = {
        "variant": variant,
        "message_bytes": msg_len,
        "crc32_hex": f"0x{crc32:08X}",
    }
    return body, info


def split_bits_to_chunks(bits: list[int], chunk_size: int) -> list[list[int]]:
    chunks: list[list[int]] = []
    for i in range(0, len(bits), chunk_size):
        chunk = bits[i:i + chunk_size]
        if len(chunk) < chunk_size:
            chunk = chunk + [0] * (chunk_size - len(chunk))
        chunks.append(chunk)
    return chunks


def _make_variant1_packet(
    chunk: list[int],
    seq_idx: int,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
) -> IP:
    tos_value = _bits_to_int(chunk[:8])
    len_low_nibble = _bits_to_int(chunk[8:12])

    base_len = 20 + 8  # IP + UDP
    pad_len = (len_low_nibble - (base_len % 16)) % 16
    payload_bytes = bytes([seq_idx % 256]) * pad_len

    pkt = IP(src=src_ip, dst=dst_ip, tos=tos_value, id=seq_idx % 65535, ttl=64) / UDP(
        sport=sport, dport=dport
    )
    if payload_bytes:
        pkt = pkt / Raw(load=payload_bytes)
    return pkt


def _make_variant2_packet(
    chunk: list[int],
    seq_idx: int,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
) -> IP:
    tos_value = _bits_to_int(chunk[:8])
    chksum_value = _bits_to_int(chunk[8:24])

    pkt = IP(
        src=src_ip,
        dst=dst_ip,
        tos=tos_value,
        id=seq_idx % 65535,
        ttl=64,
        chksum=chksum_value,
    ) / UDP(sport=sport, dport=dport) / Raw(load=bytes([0xAA]) * 8)
    return pkt


def extract_bits_from_packet(pkt: IP, variant: int) -> list[int]:
    ip_layer = pkt[IP]
    if variant == 1:
        tos_bits = _int_to_bits(int(ip_layer.tos) & 0xFF, 8)
        len_bits = _int_to_bits(int(ip_layer.len) & 0xF, 4)
        return tos_bits + len_bits
    if variant == 2:
        tos_bits = _int_to_bits(int(ip_layer.tos) & 0xFF, 8)
        checksum_value = int(ip_layer.chksum or 0) & 0xFFFF
        chksum_bits = _int_to_bits(checksum_value, 16)
        return tos_bits + chksum_bits
    raise CovertChannelError(f"Неизвестный вариант: {variant}")


def generate_pcap(
    message_path: str | Path,
    output_pcap: str | Path,
    variant: int,
    *,
    src_ip: str = DEFAULT_SRC_IP,
    dst_ip: str = DEFAULT_DST_IP,
    sport: int = DEFAULT_SPORT,
    dport: int = DEFAULT_DPORT,
    packet_rate_pps: float = 100.0,
) -> dict:
    if packet_rate_pps <= 0:
        raise CovertChannelError("Скорость генерации пакетов должна быть положительной.")

    message_bytes = Path(message_path).read_bytes()
    payload = build_payload(message_bytes, variant)
    payload_bits = bytes_to_bits_msb(payload)
    bpp = bits_per_packet(variant)
    chunks = split_bits_to_chunks(payload_bits, bpp)

    packets: list[IP] = []
    t0 = time.time()

    for idx, chunk in enumerate(chunks):
        if variant == 1:
            pkt = _make_variant1_packet(chunk, idx, src_ip, dst_ip, sport, dport)
        else:
            pkt = _make_variant2_packet(chunk, idx, src_ip, dst_ip, sport, dport)
        pkt.time = t0 + idx / packet_rate_pps
        packets.append(pkt)

    wrpcap(str(output_pcap), packets)

    duration_s = len(chunks) / packet_rate_pps if chunks else 0.0
    throughput_bps = len(payload_bits) / duration_s if duration_s > 0 else 0.0

    return {
        "message": read_message_stats(message_path).__dict__,
        "variant": variant,
        "variant_name": variant_name(variant),
        "payload_bits": len(payload_bits),
        "payload_bytes": len(payload),
        "packets_generated": len(chunks),
        "bits_per_packet": bpp,
        "estimated_duration_s": round(duration_s, 6),
        "estimated_throughput_bps": round(throughput_bps, 6),
        "source_ip": src_ip,
        "destination_ip": dst_ip,
        "source_port": sport,
        "destination_port": dport,
        "packet_rate_pps": packet_rate_pps,
        "output_pcap": str(output_pcap),
        "used_packets": len(chunks),
        "changed_packets_estimate": len(chunks),
    }


def _iter_ip_packets_from_pcap(path: str | Path) -> list[IP]:
    packets = rdpcap(str(path))
    ip_packets: list[IP] = []
    for pkt in packets:
        if IP in pkt:
            ip_packets.append(pkt)
    if not ip_packets:
        raise CovertChannelError("В PCAP не найдено ни одного IP-пакета.")
    return ip_packets


def decode_from_pcap(
    input_pcap: str | Path,
    variant: int,
    output_file: str | Path | None = None,
) -> dict:
    ip_packets = _iter_ip_packets_from_pcap(input_pcap)

    bits: list[int] = []
    needed_bits: int | None = None
    packets_used = 0

    for pkt in ip_packets:
        bits.extend(extract_bits_from_packet(pkt, variant))
        packets_used += 1

        if needed_bits is None and len(bits) >= HEADER_STRUCT.size * 8:
            header_bytes = bits_to_bytes_msb(bits[: HEADER_STRUCT.size * 8])
            magic, header_variant, msg_len, _crc32 = HEADER_STRUCT.unpack(header_bytes)
            if magic != MAGIC:
                continue
            if header_variant != variant:
                raise CovertChannelError(
                    f"В заголовке PCAP обнаружен вариант {header_variant}, а выбран вариант {variant}."
                )
            needed_bits = (HEADER_STRUCT.size + msg_len) * 8

        if needed_bits is not None and len(bits) >= needed_bits:
            break

    if needed_bits is None:
        raise CovertChannelError("Не удалось обнаружить корректный заголовок скрытого сообщения.")

    payload_bytes = bits_to_bytes_msb(bits[:needed_bits])
    message_bytes, info = parse_payload(payload_bytes, expected_variant=variant)

    if output_file:
        Path(output_file).write_bytes(message_bytes)

    sha256_hex = hashlib.sha256(message_bytes).hexdigest()
    crc32_hex = f"0x{binascii.crc32(message_bytes) & 0xFFFFFFFF:08X}"

    return {
        "input_pcap": str(input_pcap),
        "variant": variant,
        "variant_name": variant_name(variant),
        "output_file": str(output_file) if output_file else None,
        "message_bytes": len(message_bytes),
        "message_bits": len(message_bytes) * 8,
        "payload_bits": needed_bits,
        "packets_used": packets_used,
        "crc32_hex": crc32_hex,
        "sha256_hex": sha256_hex,
        "header_info": info,
    }


def analyze_pcap(input_pcap: str | Path, variant: int) -> dict:
    ip_packets = _iter_ip_packets_from_pcap(input_pcap)
    tos_counter = Counter()
    len_low_counter = Counter()
    chksum_counter = Counter()
    timestamps: list[float] = []

    for pkt in ip_packets:
        tos_counter[int(pkt[IP].tos) & 0xFF] += 1
        len_low_counter[int(pkt[IP].len) & 0xF] += 1
        chksum_counter[int(pkt[IP].chksum or 0) & 0xFFFF] += 1
        try:
            timestamps.append(float(pkt.time))
        except Exception:
            pass

    bpp = bits_per_packet(variant)
    total_packets = len(ip_packets)
    covert_bits_capacity = total_packets * bpp

    duration_s = 0.0
    actual_throughput_bps = 0.0
    if len(timestamps) >= 2:
        duration_s = max(0.0, max(timestamps) - min(timestamps))
        if duration_s > 0:
            actual_throughput_bps = covert_bits_capacity / duration_s

    tos_values = list(tos_counter.keys())
    checksum_values = list(chksum_counter.keys())

    analysis = {
        "input_pcap": str(input_pcap),
        "variant": variant,
        "variant_name": variant_name(variant),
        "packets_total": total_packets,
        "bits_per_packet": bpp,
        "theoretical_capacity_bits": covert_bits_capacity,
        "theoretical_capacity_bytes": covert_bits_capacity // 8,
        "duration_s": round(duration_s, 6),
        "throughput_bps": round(actual_throughput_bps, 6),
        "tos_min": min(tos_values) if tos_values else 0,
        "tos_max": max(tos_values) if tos_values else 0,
        "tos_distinct_values": len(tos_values),
        "top_tos_values": tos_counter.most_common(10),
        "len_low_nibble_histogram": dict(sorted(len_low_counter.items())),
        "checksum_distinct_values": len(checksum_values),
        "checksum_min": min(checksum_values) if checksum_values else 0,
        "checksum_max": max(checksum_values) if checksum_values else 0,
        "top_checksum_values": chksum_counter.most_common(10),
    }

    try:
        trial = decode_from_pcap(input_pcap, variant, None)
        analysis["trial_decode_success"] = True
        analysis["trial_message_bytes"] = trial["message_bytes"]
        analysis["trial_crc32_hex"] = trial["crc32_hex"]
    except Exception as exc:
        analysis["trial_decode_success"] = False
        analysis["trial_error"] = str(exc)

    return analysis


def format_mapping_explanation(variant: int) -> str:
    if variant == 1:
        return (
            "Вариант 1: в поле ToS кодируются 8 бит, а в младшей тетраде поля len кодируются 4 бита. "
            "Для корректности поля len размер UDP-нагрузки подбирается так, чтобы реальная длина IP-пакета "
            "имела требуемую младшую тетраду."
        )
    if variant == 2:
        return (
            "Вариант 2: в поле ToS кодируются 8 бит, а в поле chksum кодируются 16 бит. "
            "В учебной модели скрытый канал анализируется по сохранённым значениям заголовка IP-пакета в PCAP."
        )
    raise CovertChannelError(f"Неизвестный вариант: {variant}")


def pretty_json_like(data: dict, indent: int = 0) -> str:
    lines: list[str] = []
    pad = " " * indent
    for key, value in data.items():
        if isinstance(value, dict):
            lines.append(f"{pad}{key}:")
            lines.append(pretty_json_like(value, indent + 2))
        else:
            lines.append(f"{pad}{key}: {value}")
    return "\n".join(lines)
