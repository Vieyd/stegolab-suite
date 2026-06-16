from __future__ import annotations

from typing import Iterable, Tuple

import numpy as np
from PIL import Image, ImageTk


DEFAULT_PREVIEW_SIZE = (640, 460)


def array_to_pil(array: np.ndarray) -> Image.Image:
    return Image.fromarray(array.astype(np.uint8), mode="RGB")


def fit_size(
    src_size: Tuple[int, int],
    max_size: Tuple[int, int],
    *,
    fill_factor: float = 0.90,
) -> Tuple[int, int]:
    width, height = src_size
    max_w, max_h = max_size
    max_w = max(32, int(max_w * fill_factor))
    max_h = max(32, int(max_h * fill_factor))

    if width <= 0 or height <= 0:
        return 32, 32

    scale = min(max_w / width, max_h / height)
    scale = max(scale, 0.01)
    new_w = max(1, int(width * scale))
    new_h = max(1, int(height * scale))
    return new_w, new_h


def make_tk_image(
    array: np.ndarray,
    max_size: Tuple[int, int] = DEFAULT_PREVIEW_SIZE,
    *,
    diagnostic: bool = False,
    fill_factor: float = 0.90,
) -> ImageTk.PhotoImage:
    image = array_to_pil(array)
    new_size = fit_size(image.size, max_size, fill_factor=fill_factor)
    if diagnostic:
        resample = Image.Resampling.NEAREST
    else:
        # Для обычных изображений сглаживание делает превью более аккуратным.
        resample = Image.Resampling.LANCZOS
    image = image.resize(new_size, resample)
    return ImageTk.PhotoImage(image)


def channel_indices_to_pixel_mask(channel_indices: Iterable[int], shape: Tuple[int, int, int]) -> np.ndarray:
    height, width, channels = shape
    if channels != 3:
        raise ValueError("Ожидалось RGB-изображение.")

    channel_indices = np.asarray(list(channel_indices), dtype=np.int64)
    mask = np.zeros(height * width, dtype=bool)
    if channel_indices.size > 0:
        pixel_indices = np.unique(channel_indices // 3)
        mask[pixel_indices] = True
    return mask.reshape(height, width)


def mask_to_rgb(mask: np.ndarray, on_color=(255, 255, 255), off_color=(0, 0, 0)) -> np.ndarray:
    out = np.zeros((mask.shape[0], mask.shape[1], 3), dtype=np.uint8)
    out[mask] = np.array(on_color, dtype=np.uint8)
    out[~mask] = np.array(off_color, dtype=np.uint8)
    return out


def overlay_mask(
    image_array: np.ndarray,
    mask: np.ndarray,
    color=(255, 80, 80),
    alpha: float = 0.45,
) -> np.ndarray:
    base = image_array.astype(np.float32).copy()
    overlay_color = np.array(color, dtype=np.float32)
    base[mask] = (1.0 - alpha) * base[mask] + alpha * overlay_color
    return np.clip(base, 0, 255).astype(np.uint8)


def difference_image(container: np.ndarray, stego: np.ndarray) -> np.ndarray:
    """
    Яркая диагностическая визуализация разности.
    Для каждого канала, где есть изменение, показываем насыщенный цвет.
    Это заметнее обычной |A-B|, т.к. в LSB-разности изменение чаще всего равно 1.
    """
    diff = np.abs(container.astype(np.int16) - stego.astype(np.int16))
    changed = diff > 0
    out = np.zeros_like(container, dtype=np.uint8)
    out[..., 0] = np.where(changed[..., 0], 255, 0)
    out[..., 1] = np.where(changed[..., 1], 255, 0)
    out[..., 2] = np.where(changed[..., 2], 255, 0)
    return out


def lsb_plane_image(image_array: np.ndarray) -> np.ndarray:
    lsb = (image_array & 1) * 255
    return lsb.astype(np.uint8)
