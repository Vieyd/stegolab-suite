from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple

import numpy as np
from PIL import Image


MAGIC = b"LSB2"
MAGIC_BITS = 32


class StegoError(Exception):
    """Ошибки LSB-стеганографии."""


@dataclass(frozen=True)
class BMPInfo:
    path: str
    width: int
    height: int
    capacity_bits: int
    capacity_size_bits: int
    max_payload_bytes: int
    file_size_bytes: int


@dataclass
class EmbedResult:
    stego_array: np.ndarray
    used_channel_indices: np.ndarray
    changed_channel_indices: np.ndarray
    message_size_bytes: int
    total_bits: int
    capacity_bits: int
    capacity_size_bits: int
    output_path: str
    container_info: BMPInfo


@dataclass
class ExtractResult:
    message_bytes: bytes
    used_channel_indices: np.ndarray
    message_size_bytes: int
    total_bits: int
    capacity_bits: int
    capacity_size_bits: int
    stego_info: BMPInfo


def _ensure_bmp_path(path: str | Path) -> Path:
    p = Path(path)
    if p.suffix.lower() != ".bmp":
        raise StegoError("Допускаются только BMP-контейнеры (.bmp).")
    return p


def load_bmp_rgb(path: str | Path) -> np.ndarray:
    p = _ensure_bmp_path(path)
    try:
        with Image.open(p) as img:
            if img.format != "BMP":
                raise StegoError("Выбранный файл должен быть изображением формата BMP.")
            rgb = img.convert("RGB")
            arr = np.array(rgb, dtype=np.uint8)
    except StegoError:
        raise
    except Exception as exc:
        raise StegoError(f"Не удалось открыть BMP-файл: {exc}") from exc
    if arr.ndim != 3 or arr.shape[2] != 3:
        raise StegoError("Ожидалось RGB-изображение.")
    return arr



def save_bmp_rgb(array: np.ndarray, path: str | Path) -> None:
    p = _ensure_bmp_path(path)
    try:
        img = Image.fromarray(array.astype(np.uint8), mode="RGB")
        img.save(p, format="BMP")
    except Exception as exc:
        raise StegoError(f"Не удалось сохранить BMP-файл: {exc}") from exc



def read_file_bytes(path: str | Path) -> bytes:
    p = Path(path)
    if not p.exists():
        raise StegoError(f"Файл не найден: {p}")
    return p.read_bytes()



def write_file_bytes(path: str | Path, data: bytes) -> None:
    Path(path).write_bytes(data)



def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()



def sha256_file(path: str | Path) -> str:
    return sha256_bytes(read_file_bytes(path))



def get_rgb_capacity(array: np.ndarray) -> Tuple[int, int]:
    height, width, channels = array.shape
    capacity_bits = int(width * height * channels)
    capacity_size_bits = max(1, int(math.ceil(math.log2(capacity_bits))))
    return capacity_bits, capacity_size_bits



def get_bmp_info(path: str | Path) -> BMPInfo:
    arr = load_bmp_rgb(path)
    capacity_bits, capacity_size_bits = get_rgb_capacity(arr)
    max_payload_bytes = max(0, (capacity_bits - capacity_size_bits - MAGIC_BITS) // 8)
    stat = Path(path).stat()
    return BMPInfo(
        path=str(path),
        width=int(arr.shape[1]),
        height=int(arr.shape[0]),
        capacity_bits=capacity_bits,
        capacity_size_bits=capacity_size_bits,
        max_payload_bytes=max_payload_bytes,
        file_size_bytes=int(stat.st_size),
    )



def bytes_to_bits_msb(data: bytes) -> np.ndarray:
    if not data:
        return np.zeros((0,), dtype=np.uint8)
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big")
    return bits.astype(np.uint8)



def bits_to_bytes_msb(bits: np.ndarray) -> bytes:
    if bits.size == 0:
        return b""
    if bits.size % 8 != 0:
        raise StegoError("Число бит не кратно 8, невозможно восстановить байты.")
    packed = np.packbits(bits.astype(np.uint8), bitorder="big")
    return packed.tobytes()



def int_to_bits(value: int, bit_count: int) -> np.ndarray:
    if value < 0:
        raise StegoError("Размер сообщения не может быть отрицательным.")
    bit_str = format(value, f"0{bit_count}b")
    if len(bit_str) > bit_count:
        raise StegoError("Размер сообщения не помещается в поле длины для данного контейнера.")
    return np.fromiter((1 if ch == "1" else 0 for ch in bit_str), dtype=np.uint8)



def bits_to_int(bits: np.ndarray) -> int:
    if bits.size == 0:
        return 0
    bit_str = "".join("1" if int(x) else "0" for x in bits.tolist())
    return int(bit_str, 2)



def key_to_seed(key: str) -> int:
    normalized = (key or "").encode("utf-8")
    digest = hashlib.sha256(normalized).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=False)



def get_permutation(capacity_bits: int, key: str) -> np.ndarray:
    rng = np.random.default_rng(key_to_seed(key))
    return rng.permutation(capacity_bits)



def _prepare_bitstream(message_bytes: bytes, capacity_size_bits: int) -> np.ndarray:
    size_bits = int_to_bits(len(message_bytes), capacity_size_bits)
    magic_bits = bytes_to_bits_msb(MAGIC)
    payload_bits = bytes_to_bits_msb(message_bytes)
    return np.concatenate([size_bits, magic_bits, payload_bits]).astype(np.uint8)



def _flatten_rgb(array: np.ndarray) -> np.ndarray:
    return array.reshape(-1)



def embed_bytes_in_array(message_bytes: bytes, container_array: np.ndarray, key: str) -> EmbedResult:
    if not message_bytes:
        raise StegoError("Файл сообщения пустой (0 байт).")

    capacity_bits, capacity_size_bits = get_rgb_capacity(container_array)
    bitstream = _prepare_bitstream(message_bytes, capacity_size_bits)
    total_bits = int(bitstream.size)
    if total_bits > capacity_bits:
        max_payload = max(0, (capacity_bits - capacity_size_bits - MAGIC_BITS) // 8)
        raise StegoError(
            "Контейнер слишком мал для встраивания выбранного сообщения.\n"
            f"Максимально допустимый размер сообщения: {max_payload} байт.\n"
            f"Размер выбранного сообщения: {len(message_bytes)} байт."
        )

    perm = get_permutation(capacity_bits, key)
    used_indices = perm[:total_bits]

    stego = container_array.copy()
    flat = _flatten_rgb(stego)
    current_lsb = flat[used_indices] & 1
    changed_mask = current_lsb != bitstream
    changed_indices = used_indices[changed_mask]
    flat[used_indices] = (flat[used_indices] & 0xFE) | bitstream

    return EmbedResult(
        stego_array=stego,
        used_channel_indices=used_indices,
        changed_channel_indices=changed_indices,
        message_size_bytes=len(message_bytes),
        total_bits=total_bits,
        capacity_bits=capacity_bits,
        capacity_size_bits=capacity_size_bits,
        output_path="",
        container_info=BMPInfo(
            path="",
            width=int(container_array.shape[1]),
            height=int(container_array.shape[0]),
            capacity_bits=capacity_bits,
            capacity_size_bits=capacity_size_bits,
            max_payload_bytes=max(0, (capacity_bits - capacity_size_bits - MAGIC_BITS) // 8),
            file_size_bytes=0,
        ),
    )



def embed_file(message_path: str | Path, container_path: str | Path, stego_path: str | Path, key: str) -> EmbedResult:
    message_bytes = read_file_bytes(message_path)
    container_array = load_bmp_rgb(container_path)
    result = embed_bytes_in_array(message_bytes, container_array, key)
    save_bmp_rgb(result.stego_array, stego_path)
    result.output_path = str(stego_path)
    result.container_info = get_bmp_info(container_path)
    return result



def _extract_message_size(flat: np.ndarray, perm: np.ndarray, capacity_size_bits: int) -> int:
    size_bits = flat[perm[:capacity_size_bits]] & 1
    return bits_to_int(size_bits.astype(np.uint8))



def extract_bytes_from_array(stego_array: np.ndarray, key: str) -> ExtractResult:
    capacity_bits, capacity_size_bits = get_rgb_capacity(stego_array)
    perm = get_permutation(capacity_bits, key)
    flat = _flatten_rgb(stego_array)

    message_size_bytes = _extract_message_size(flat, perm, capacity_size_bits)
    total_bits = capacity_size_bits + MAGIC_BITS + message_size_bytes * 8
    if total_bits > capacity_bits:
        raise StegoError(
            "Не удалось извлечь сообщение: длина из заголовка превышает емкость контейнера. "
            "Вероятно, указан неверный стегоключ или файл не содержит стегосообщение данного формата."
        )

    magic_start = capacity_size_bits
    magic_end = magic_start + MAGIC_BITS
    magic_bits = (flat[perm[magic_start:magic_end]] & 1).astype(np.uint8)
    magic = bits_to_bytes_msb(magic_bits)
    if magic != MAGIC:
        raise StegoError(
            "Не найден маркер LSB2. Вероятно, указан неверный стегоключ или выбранный BMP не содержит сообщение, встроенное этой программой."
        )

    payload_start = magic_end
    payload_end = total_bits
    payload_bits = (flat[perm[payload_start:payload_end]] & 1).astype(np.uint8)
    message_bytes = bits_to_bytes_msb(payload_bits)

    return ExtractResult(
        message_bytes=message_bytes,
        used_channel_indices=perm[:total_bits],
        message_size_bytes=message_size_bytes,
        total_bits=total_bits,
        capacity_bits=capacity_bits,
        capacity_size_bits=capacity_size_bits,
        stego_info=BMPInfo(
            path="",
            width=int(stego_array.shape[1]),
            height=int(stego_array.shape[0]),
            capacity_bits=capacity_bits,
            capacity_size_bits=capacity_size_bits,
            max_payload_bytes=max(0, (capacity_bits - capacity_size_bits - MAGIC_BITS) // 8),
            file_size_bytes=0,
        ),
    )



def extract_file(stego_path: str | Path, output_path: str | Path, key: str) -> ExtractResult:
    stego_array = load_bmp_rgb(stego_path)
    result = extract_bytes_from_array(stego_array, key)
    write_file_bytes(output_path, result.message_bytes)
    result.stego_info = get_bmp_info(stego_path)
    return result



def get_message_stats(message_path: str | Path) -> Dict[str, str]:
    data = read_file_bytes(message_path)
    p = Path(message_path)
    return {
        "Путь": str(p),
        "Имя файла": p.name,
        "Размер (байт)": str(len(data)),
        "Размер (бит)": str(len(data) * 8),
        "SHA-256": sha256_bytes(data),
    }



def get_container_stats(container_path: str | Path) -> Dict[str, str]:
    info = get_bmp_info(container_path)
    arr = load_bmp_rgb(container_path)
    lsb = lsb_stats(arr)
    return {
        "Путь": info.path,
        "Ширина": str(info.width),
        "Высота": str(info.height),
        "Размер файла (байт)": str(info.file_size_bytes),
        "Ёмкость RGB-LSB (бит)": str(info.capacity_bits),
        "Бит под длину сообщения": str(info.capacity_size_bits),
        "Макс. размер сообщения (байт)": str(info.max_payload_bytes),
        "LSB нулей": str(lsb["overall_zero_count"]),
        "LSB единиц": str(lsb["overall_one_count"]),
        "Доля единиц LSB": f'{lsb["overall_one_ratio"]:.6f}',
        "Chi-square LSB": f'{lsb["chi_square_overall"]:.6f}',
    }



def lsb_stats(array: np.ndarray) -> Dict[str, float]:
    flat_pixels = array.reshape(-1, 3)
    channels = {"R": flat_pixels[:, 0], "G": flat_pixels[:, 1], "B": flat_pixels[:, 2]}

    result: Dict[str, float] = {}
    all_bits = (array.reshape(-1) & 1).astype(np.uint8)
    overall_ones = int(all_bits.sum())
    overall_total = int(all_bits.size)
    overall_zeros = overall_total - overall_ones
    expected = overall_total / 2 if overall_total else 0.0
    chi_sq = 0.0
    if expected > 0:
        chi_sq = ((overall_zeros - expected) ** 2 + (overall_ones - expected) ** 2) / expected

    result.update(
        {
            "overall_zero_count": overall_zeros,
            "overall_one_count": overall_ones,
            "overall_one_ratio": overall_ones / overall_total if overall_total else 0.0,
            "chi_square_overall": chi_sq,
        }
    )

    for name, channel in channels.items():
        bits = (channel & 1).astype(np.uint8)
        ones = int(bits.sum())
        total = int(bits.size)
        zeros = total - ones
        exp = total / 2 if total else 0.0
        channel_chi = 0.0
        if exp > 0:
            channel_chi = ((zeros - exp) ** 2 + (ones - exp) ** 2) / exp
        result[f"{name}_zero_count"] = zeros
        result[f"{name}_one_count"] = ones
        result[f"{name}_one_ratio"] = ones / total if total else 0.0
        result[f"{name}_chi_square"] = channel_chi

    return result
