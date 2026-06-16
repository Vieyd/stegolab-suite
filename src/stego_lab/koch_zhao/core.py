from __future__ import annotations

import hashlib
import math
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Tuple

import numpy as np
from PIL import Image
from scipy.fftpack import dct, idct


SUPPORTED_EXTENSIONS = {".bmp", ".png", ".jpg", ".jpeg", ".tif", ".tiff"}
HEADER_SIZE_BITS = 32  # размер сообщения в байтах, как в MATLAB-прототипе
DEFAULT_W1 = (2, 5)  # [3, 6] в MATLAB (0-based)
DEFAULT_W2 = (4, 2)  # [5, 3] в MATLAB (0-based)
DEFAULT_P = 50.0


class StegoError(Exception):
    """Ошибки сокрытия/извлечения методом Коха-Жао."""


@dataclass(frozen=True)
class RasterInfo:
    path: str
    width: int
    height: int
    usable_width: int
    usable_height: int
    block_rows: int
    block_cols: int
    capacity_bits: int
    capacity_bytes: int
    file_size_bytes: int


@dataclass
class EmbedResult:
    stego_array: np.ndarray
    used_block_indices: np.ndarray
    changed_block_indices: np.ndarray
    message_size_bytes: int
    total_bits: int
    output_path: str
    container_info: RasterInfo
    strength_p: float


@dataclass
class ExtractResult:
    message_bytes: bytes
    used_block_indices: np.ndarray
    message_size_bytes: int
    total_bits: int
    stego_info: RasterInfo
    extracted_crc32: int


@dataclass(frozen=True)
class KZStats:
    total_blocks: int
    diff_min: float
    diff_max: float
    diff_mean: float
    diff_std: float
    bit0_like_count: int
    bit1_like_count: int
    strong_zero_count: int
    strong_one_count: int
    weak_count: int
    suspicious_strong_ratio: float


def ensure_raster_path(path: str | Path) -> Path:
    p = Path(path)
    if p.suffix.lower() not in SUPPORTED_EXTENSIONS:
        raise StegoError(
            "Поддерживаются только растровые изображения: BMP, PNG, JPG, JPEG, TIF, TIFF."
        )
    return p


# ---------- I/O ----------

def load_raster_rgb(path: str | Path) -> np.ndarray:
    p = ensure_raster_path(path)
    try:
        with Image.open(p) as img:
            rgb = img.convert("RGB")
            arr = np.array(rgb, dtype=np.uint8)
    except Exception as exc:
        raise StegoError(f"Не удалось открыть изображение: {exc}") from exc
    if arr.ndim != 3 or arr.shape[2] != 3:
        raise StegoError("Ожидалось цветное RGB-изображение.")
    return arr


def save_raster_rgb(array: np.ndarray, path: str | Path) -> None:
    p = ensure_raster_path(path)
    try:
        img = Image.fromarray(array.astype(np.uint8), mode="RGB")
        ext = p.suffix.lower()
        if ext in {".jpg", ".jpeg"}:
            img.save(p, quality=95, subsampling=0)
        else:
            img.save(p)
    except Exception as exc:
        raise StegoError(f"Не удалось сохранить изображение: {exc}") from exc


def read_file_bytes(path: str | Path) -> bytes:
    p = Path(path)
    if not p.exists():
        raise StegoError(f"Файл не найден: {p}")
    return p.read_bytes()


def write_file_bytes(path: str | Path, data: bytes) -> None:
    Path(path).write_bytes(data)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------- Color conversion ----------

def rgb_to_ycbcr_arrays(rgb: np.ndarray) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
    pil = Image.fromarray(rgb.astype(np.uint8), mode="RGB").convert("YCbCr")
    arr = np.array(pil, dtype=np.float64)
    return arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]


def ycbcr_to_rgb_array(y: np.ndarray, cb: np.ndarray, cr: np.ndarray) -> np.ndarray:
    stacked = np.stack([
        np.clip(y, 0, 255),
        np.clip(cb, 0, 255),
        np.clip(cr, 0, 255),
    ], axis=2).astype(np.uint8)
    pil = Image.fromarray(stacked, mode="YCbCr").convert("RGB")
    return np.array(pil, dtype=np.uint8)


# ---------- DCT helpers ----------

def dct2(block: np.ndarray) -> np.ndarray:
    return dct(dct(block, axis=0, norm="ortho"), axis=1, norm="ortho")


def idct2(block: np.ndarray) -> np.ndarray:
    return idct(idct(block, axis=0, norm="ortho"), axis=1, norm="ortho")


def get_block_layout(array: np.ndarray) -> Tuple[int, int, int, int]:
    height, width = array.shape[:2]
    block_rows = height // 8
    block_cols = width // 8
    usable_height = block_rows * 8
    usable_width = block_cols * 8
    return block_rows, block_cols, usable_height, usable_width


def get_capacity_bits(array: np.ndarray) -> int:
    block_rows, block_cols, _, _ = get_block_layout(array)
    return block_rows * block_cols


def get_capacity_bytes(array: np.ndarray) -> int:
    capacity_bits = get_capacity_bits(array)
    payload_bits = max(0, capacity_bits - HEADER_SIZE_BITS)
    return payload_bits // 8


def get_raster_info(path: str | Path) -> RasterInfo:
    arr = load_raster_rgb(path)
    block_rows, block_cols, usable_height, usable_width = get_block_layout(arr)
    stat = Path(path).stat()
    capacity_bits = block_rows * block_cols
    capacity_bytes = max(0, (capacity_bits - HEADER_SIZE_BITS) // 8)
    return RasterInfo(
        path=str(path),
        width=int(arr.shape[1]),
        height=int(arr.shape[0]),
        usable_width=usable_width,
        usable_height=usable_height,
        block_rows=block_rows,
        block_cols=block_cols,
        capacity_bits=capacity_bits,
        capacity_bytes=capacity_bytes,
        file_size_bytes=int(stat.st_size),
    )


# ---------- Bit helpers ----------

def bytes_to_bits_msb(data: bytes) -> np.ndarray:
    if not data:
        return np.zeros((0,), dtype=np.uint8)
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big").astype(np.uint8)


def bits_to_bytes_msb(bits: np.ndarray) -> bytes:
    bits = np.asarray(bits, dtype=np.uint8)
    if bits.size == 0:
        return b""
    if bits.size % 8 != 0:
        raise StegoError("Число бит не кратно 8.")
    packed = np.packbits(bits, bitorder="big")
    return packed.tobytes()


def int_to_bits_32(value: int) -> np.ndarray:
    if value < 0 or value > 0xFFFFFFFF:
        raise StegoError("Размер файла не помещается в 32 бита.")
    bit_str = format(value, "032b")
    return np.fromiter((1 if ch == "1" else 0 for ch in bit_str), dtype=np.uint8)


def bits_to_int(bits: np.ndarray) -> int:
    bit_str = "".join("1" if int(x) else "0" for x in np.asarray(bits, dtype=np.uint8).tolist())
    return int(bit_str, 2) if bit_str else 0


def prepare_bitstream(message_bytes: bytes) -> np.ndarray:
    size_bits = int_to_bits_32(len(message_bytes))
    payload_bits = bytes_to_bits_msb(message_bytes)
    return np.concatenate([size_bits, payload_bits]).astype(np.uint8)


# ---------- Keyed block order ----------

def key_to_seed(key: str) -> int:
    digest = hashlib.sha256((key or "").encode("utf-8")).digest()[:8]
    return int.from_bytes(digest, byteorder="big", signed=False)


def get_block_permutation(num_blocks: int, key: str) -> np.ndarray:
    rng = np.random.default_rng(key_to_seed(key))
    return rng.permutation(num_blocks)


# ---------- Koch-Zhao ----------

def extract_bit_from_coeffs(coef1: float, coef2: float) -> int:
    # Ориентация выбрана в соответствии с MATLAB-прототипом из методички:
    # для bit=0 первый коэффициент делается меньше второго по модулю.
    return 0 if abs(coef1) < abs(coef2) else 1


def embed_bit_in_block(coeff_block: np.ndarray, bit: int, p: float, w1: Tuple[int, int], w2: Tuple[int, int]) -> np.ndarray:
    if coeff_block.shape != (8, 8):
        raise StegoError("Ожидался блок ДКП 8x8.")
    if bit not in (0, 1):
        raise StegoError("Встраиваемый бит должен быть 0 или 1.")
    if p <= 0:
        raise StegoError("Порог P должен быть положительным.")

    y = coeff_block.copy()
    c1 = float(y[w1])
    c2 = float(y[w2])
    d = abs(c1) - abs(c2)

    if bit == 0 and d <= -p:
        return y
    if bit == 1 and d >= p:
        return y

    s1 = -1.0 if c1 < 0 else 1.0
    s2 = -1.0 if c2 < 0 else 1.0
    m1 = abs(c1)
    m2 = abs(c2)
    avg = (m1 + m2) / 2.0

    if bit == 0:
        new_m1 = max(0.0, avg - p / 2.0)
        new_m2 = avg + p / 2.0
    else:
        new_m1 = avg + p / 2.0
        new_m2 = max(0.0, avg - p / 2.0)

    y[w1] = s1 * new_m1
    y[w2] = s2 * new_m2
    return y


def block_index_to_rc(block_index: int, block_cols: int) -> Tuple[int, int]:
    return int(block_index // block_cols), int(block_index % block_cols)


def analyze_coeff_differences(y_channel: np.ndarray, p: float, w1: Tuple[int, int], w2: Tuple[int, int]) -> Tuple[np.ndarray, KZStats]:
    block_rows, block_cols, usable_height, usable_width = get_block_layout(y_channel)
    diffs = np.zeros((block_rows, block_cols), dtype=np.float64)
    for br in range(block_rows):
        for bc in range(block_cols):
            block = y_channel[br * 8:(br + 1) * 8, bc * 8:(bc + 1) * 8]
            coeffs = dct2(block)
            diffs[br, bc] = abs(float(coeffs[w1])) - abs(float(coeffs[w2]))

    flat = diffs.reshape(-1)
    total = int(flat.size)
    strong_zero = int(np.sum(flat <= -p))
    strong_one = int(np.sum(flat >= p))
    weak = int(np.sum(np.abs(flat) < p))
    stats = KZStats(
        total_blocks=total,
        diff_min=float(np.min(flat)) if total else 0.0,
        diff_max=float(np.max(flat)) if total else 0.0,
        diff_mean=float(np.mean(flat)) if total else 0.0,
        diff_std=float(np.std(flat)) if total else 0.0,
        bit0_like_count=int(np.sum(flat < 0)),
        bit1_like_count=int(np.sum(flat >= 0)),
        strong_zero_count=strong_zero,
        strong_one_count=strong_one,
        weak_count=weak,
        suspicious_strong_ratio=(strong_zero + strong_one) / total if total else 0.0,
    )
    return diffs, stats


def embed_bytes_in_array(
    message_bytes: bytes,
    container_rgb: np.ndarray,
    key: str,
    strength_p: float,
    w1: Tuple[int, int] = DEFAULT_W1,
    w2: Tuple[int, int] = DEFAULT_W2,
) -> EmbedResult:
    if not message_bytes:
        raise StegoError("Файл сообщения пустой (0 байт).")

    block_rows, block_cols, usable_height, usable_width = get_block_layout(container_rgb)
    num_blocks = block_rows * block_cols
    bitstream = prepare_bitstream(message_bytes)
    total_bits = int(bitstream.size)
    capacity_bytes = max(0, (num_blocks - HEADER_SIZE_BITS) // 8)
    if total_bits > num_blocks:
        raise StegoError(
            "Контейнер слишком мал для выбранного файла.\n"
            f"Максимально допустимый размер сообщения: {capacity_bytes} байт.\n"
            f"Размер выбранного сообщения: {len(message_bytes)} байт."
        )

    y, cb, cr = rgb_to_ycbcr_arrays(container_rgb)
    y_new = y.copy()
    perm = get_block_permutation(num_blocks, key)
    used = perm[:total_bits]
    changed: list[int] = []

    for bit_idx, block_index in enumerate(used):
        br, bc = block_index_to_rc(int(block_index), block_cols)
        r0, r1 = br * 8, (br + 1) * 8
        c0, c1 = bc * 8, (bc + 1) * 8
        block = y_new[r0:r1, c0:c1]
        coeffs = dct2(block)
        before = coeffs.copy()
        coeffs = embed_bit_in_block(coeffs, int(bitstream[bit_idx]), strength_p, w1, w2)
        if not np.allclose(before, coeffs):
            changed.append(int(block_index))
        block_rec = idct2(coeffs)
        y_new[r0:r1, c0:c1] = block_rec

    stego_rgb = ycbcr_to_rgb_array(y_new, cb, cr)
    return EmbedResult(
        stego_array=stego_rgb,
        used_block_indices=used.astype(np.int64),
        changed_block_indices=np.asarray(changed, dtype=np.int64),
        message_size_bytes=len(message_bytes),
        total_bits=total_bits,
        output_path="",
        container_info=RasterInfo(
            path="",
            width=int(container_rgb.shape[1]),
            height=int(container_rgb.shape[0]),
            usable_width=usable_width,
            usable_height=usable_height,
            block_rows=block_rows,
            block_cols=block_cols,
            capacity_bits=num_blocks,
            capacity_bytes=capacity_bytes,
            file_size_bytes=0,
        ),
        strength_p=float(strength_p),
    )


def embed_file(
    message_path: str | Path,
    container_path: str | Path,
    stego_path: str | Path,
    key: str,
    strength_p: float,
    w1: Tuple[int, int] = DEFAULT_W1,
    w2: Tuple[int, int] = DEFAULT_W2,
) -> EmbedResult:
    message_bytes = read_file_bytes(message_path)
    container_rgb = load_raster_rgb(container_path)
    result = embed_bytes_in_array(message_bytes, container_rgb, key, strength_p, w1, w2)
    save_raster_rgb(result.stego_array, stego_path)
    result.output_path = str(stego_path)
    result.container_info = get_raster_info(container_path)
    return result


def _extract_size_from_y(y_channel: np.ndarray, perm: np.ndarray, block_cols: int, w1: Tuple[int, int], w2: Tuple[int, int]) -> int:
    bits = []
    for block_index in perm[:HEADER_SIZE_BITS]:
        br, bc = block_index_to_rc(int(block_index), block_cols)
        block = y_channel[br * 8:(br + 1) * 8, bc * 8:(bc + 1) * 8]
        coeffs = dct2(block)
        bits.append(extract_bit_from_coeffs(float(coeffs[w1]), float(coeffs[w2])))
    return bits_to_int(np.asarray(bits, dtype=np.uint8))


def extract_bytes_from_array(
    stego_rgb: np.ndarray,
    key: str,
    w1: Tuple[int, int] = DEFAULT_W1,
    w2: Tuple[int, int] = DEFAULT_W2,
) -> ExtractResult:
    y, _, _ = rgb_to_ycbcr_arrays(stego_rgb)
    block_rows, block_cols, usable_height, usable_width = get_block_layout(stego_rgb)
    num_blocks = block_rows * block_cols
    if num_blocks <= HEADER_SIZE_BITS:
        raise StegoError("Изображение слишком мало для извлечения даже заголовка.")

    perm = get_block_permutation(num_blocks, key)
    message_size_bytes = _extract_size_from_y(y, perm, block_cols, w1, w2)
    total_bits = HEADER_SIZE_BITS + message_size_bytes * 8
    max_payload_bytes = max(0, (num_blocks - HEADER_SIZE_BITS) // 8)
    if message_size_bytes < 0 or message_size_bytes > max_payload_bytes:
        raise StegoError(
            "Извлечённая длина сообщения выходит за пределы ёмкости контейнера. "
            "Вероятно, указан неверный стегоключ или файл не содержит сообщение данного формата."
        )

    bits = []
    for block_index in perm[HEADER_SIZE_BITS:total_bits]:
        br, bc = block_index_to_rc(int(block_index), block_cols)
        block = y[br * 8:(br + 1) * 8, bc * 8:(bc + 1) * 8]
        coeffs = dct2(block)
        bits.append(extract_bit_from_coeffs(float(coeffs[w1]), float(coeffs[w2])))

    payload = bits_to_bytes_msb(np.asarray(bits, dtype=np.uint8))
    return ExtractResult(
        message_bytes=payload,
        used_block_indices=perm[:total_bits].astype(np.int64),
        message_size_bytes=message_size_bytes,
        total_bits=total_bits,
        stego_info=RasterInfo(
            path="",
            width=int(stego_rgb.shape[1]),
            height=int(stego_rgb.shape[0]),
            usable_width=usable_width,
            usable_height=usable_height,
            block_rows=block_rows,
            block_cols=block_cols,
            capacity_bits=num_blocks,
            capacity_bytes=max_payload_bytes,
            file_size_bytes=0,
        ),
        extracted_crc32=zlib.crc32(payload),
    )


def extract_file(
    stego_path: str | Path,
    output_path: str | Path,
    key: str,
    w1: Tuple[int, int] = DEFAULT_W1,
    w2: Tuple[int, int] = DEFAULT_W2,
) -> ExtractResult:
    stego_rgb = load_raster_rgb(stego_path)
    result = extract_bytes_from_array(stego_rgb, key, w1, w2)
    write_file_bytes(output_path, result.message_bytes)
    result.stego_info = get_raster_info(stego_path)
    return result


# ---------- Stats ----------

def get_message_stats(message_path: str | Path) -> Dict[str, str]:
    data = read_file_bytes(message_path)
    p = Path(message_path)
    return {
        "Путь": str(p),
        "Имя файла": p.name,
        "Размер (байт)": str(len(data)),
        "Размер (бит)": str(len(data) * 8),
        "CRC32": f"0x{zlib.crc32(data):08X}",
        "SHA-256": sha256_bytes(data),
    }


def get_raster_stats(raster_path: str | Path) -> Dict[str, str]:
    info = get_raster_info(raster_path)
    return {
        "Путь": info.path,
        "Ширина": str(info.width),
        "Высота": str(info.height),
        "Рабочая ширина (кратно 8)": str(info.usable_width),
        "Рабочая высота (кратно 8)": str(info.usable_height),
        "Блоков 8x8": str(info.capacity_bits),
        "Макс. размер сообщения (байт)": str(info.capacity_bytes),
        "Размер файла (байт)": str(info.file_size_bytes),
    }


def get_embedding_stats(result: EmbedResult) -> Dict[str, str]:
    return {
        "Размер сообщения (байт)": str(result.message_size_bytes),
        "Полезная нагрузка (бит)": str(result.total_bits),
        "Использовано блоков": str(len(result.used_block_indices)),
        "Изменено блоков": str(len(result.changed_block_indices)),
        "Доля изменённых блоков": f"{(len(result.changed_block_indices) / max(1, len(result.used_block_indices))):.6f}",
        "Порог P": f"{result.strength_p:.3f}",
        "Путь результата": result.output_path or "—",
    }


def get_extraction_stats(result: ExtractResult, output_path: str | Path | None = None) -> Dict[str, str]:
    return {
        "Размер извлечённого сообщения (байт)": str(result.message_size_bytes),
        "Извлечено бит": str(result.total_bits),
        "Использовано блоков": str(len(result.used_block_indices)),
        "CRC32 извлечённого": f"0x{result.extracted_crc32:08X}",
        "Путь результата": str(output_path) if output_path else "—",
    }


def kz_stats_to_dict(stats: KZStats, p: float) -> Dict[str, str]:
    return {
        "Всего блоков": str(stats.total_blocks),
        "Минимум Δ": f"{stats.diff_min:.6f}",
        "Максимум Δ": f"{stats.diff_max:.6f}",
        "Среднее Δ": f"{stats.diff_mean:.6f}",
        "Стд. отклонение Δ": f"{stats.diff_std:.6f}",
        "Блоков bit0-like": str(stats.bit0_like_count),
        "Блоков bit1-like": str(stats.bit1_like_count),
        f"Сильных бит0 (Δ <= -P, P={p:g})": str(stats.strong_zero_count),
        f"Сильных бит1 (Δ >= P, P={p:g})": str(stats.strong_one_count),
        f"Неуверенных (|Δ| < P, P={p:g})": str(stats.weak_count),
        "Доля |Δ| >= P": f"{stats.suspicious_strong_ratio:.6f}",
    }


def analyze_raster_kz(
    raster_path: str | Path,
    p: float,
    w1: Tuple[int, int] = DEFAULT_W1,
    w2: Tuple[int, int] = DEFAULT_W2,
) -> Tuple[np.ndarray, Dict[str, str]]:
    rgb = load_raster_rgb(raster_path)
    y, _, _ = rgb_to_ycbcr_arrays(rgb)
    diffs, stats = analyze_coeff_differences(y, p, w1, w2)
    return diffs, kz_stats_to_dict(stats, p)


# ---------- Verification ----------

def verify_roundtrip(message_path: str | Path, stego_path: str | Path, key: str) -> Dict[str, str]:
    src = read_file_bytes(message_path)
    stego = load_raster_rgb(stego_path)
    extracted = extract_bytes_from_array(stego, key).message_bytes
    return {
        "Исходный размер (байт)": str(len(src)),
        "Извлечённый размер (байт)": str(len(extracted)),
        "Исходный CRC32": f"0x{zlib.crc32(src):08X}",
        "Извлечённый CRC32": f"0x{zlib.crc32(extracted):08X}",
        "Побайтовое совпадение": "ДА" if src == extracted else "НЕТ",
        "Исходный SHA-256": sha256_bytes(src),
        "Извлечённый SHA-256": sha256_bytes(extracted),
    }
