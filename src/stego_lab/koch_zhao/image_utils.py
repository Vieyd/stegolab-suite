from __future__ import annotations

from typing import Iterable, Tuple

import numpy as np
from PIL import Image, ImageTk


DISPLAY_MARGIN = 18



def array_to_pil(array: np.ndarray) -> Image.Image:
    if array.ndim == 2:
        return Image.fromarray(array.astype(np.uint8), mode="L")
    return Image.fromarray(array.astype(np.uint8), mode="RGB")



def fit_pil_image(image: Image.Image, target_size: Tuple[int, int], *, pixel_art: bool = False, fill_ratio: float = 0.92) -> Image.Image:
    target_w = max(32, int(target_size[0] * fill_ratio))
    target_h = max(32, int(target_size[1] * fill_ratio))
    src_w, src_h = image.size
    if src_w <= 0 or src_h <= 0:
        return image
    scale = min(target_w / src_w, target_h / src_h)
    if scale <= 0:
        scale = 1.0
    new_w = max(1, int(src_w * scale))
    new_h = max(1, int(src_h * scale))
    resample = Image.NEAREST if pixel_art else Image.LANCZOS
    return image.resize((new_w, new_h), resample=resample)



def make_tk_image(array: np.ndarray, size: Tuple[int, int], *, pixel_art: bool = False) -> ImageTk.PhotoImage:
    pil = array_to_pil(array)
    fitted = fit_pil_image(pil, size, pixel_art=pixel_art)
    return ImageTk.PhotoImage(fitted)



def block_indices_to_mask(block_indices: Iterable[int], shape: Tuple[int, int, int]) -> np.ndarray:
    height, width, _ = shape
    block_rows = height // 8
    block_cols = width // 8
    mask = np.zeros((height, width), dtype=bool)
    for idx in np.asarray(list(block_indices), dtype=np.int64):
        br = int(idx // block_cols)
        bc = int(idx % block_cols)
        if 0 <= br < block_rows and 0 <= bc < block_cols:
            mask[br * 8:(br + 1) * 8, bc * 8:(bc + 1) * 8] = True
    return mask



def overlay_mask(image_array: np.ndarray, mask: np.ndarray, color=(255, 90, 90), alpha: float = 0.45) -> np.ndarray:
    base = image_array.astype(np.float32).copy()
    color_arr = np.array(color, dtype=np.float32)
    base[mask] = (1.0 - alpha) * base[mask] + alpha * color_arr
    return np.clip(base, 0, 255).astype(np.uint8)



def combined_overlay(image_array: np.ndarray, used_mask: np.ndarray | None = None, changed_mask: np.ndarray | None = None) -> np.ndarray:
    out = image_array.copy()
    if used_mask is not None:
        out = overlay_mask(out, used_mask, color=(255, 160, 0), alpha=0.28)
    if changed_mask is not None:
        out = overlay_mask(out, changed_mask, color=(255, 64, 64), alpha=0.50)
    return out



def difference_image(container: np.ndarray, stego: np.ndarray, amplify: int = 16) -> np.ndarray:
    diff = np.abs(container.astype(np.int16) - stego.astype(np.int16)).astype(np.uint16)
    diff = np.clip(diff * amplify, 0, 255).astype(np.uint8)
    return diff



def grayscale_to_rgb(gray: np.ndarray) -> np.ndarray:
    gray_u8 = np.clip(gray, 0, 255).astype(np.uint8)
    return np.repeat(gray_u8[:, :, None], 3, axis=2)



def normalize_float_image(values: np.ndarray) -> np.ndarray:
    arr = values.astype(np.float64)
    if arr.size == 0:
        return np.zeros((1, 1), dtype=np.uint8)
    mn = float(np.min(arr))
    mx = float(np.max(arr))
    if abs(mx - mn) < 1e-12:
        return np.zeros(arr.shape, dtype=np.uint8)
    norm = (arr - mn) / (mx - mn)
    return np.clip(norm * 255.0, 0, 255).astype(np.uint8)



def signed_heatmap(values: np.ndarray) -> np.ndarray:
    arr = values.astype(np.float64)
    if arr.size == 0:
        return np.zeros((1, 1, 3), dtype=np.uint8)
    max_abs = float(np.max(np.abs(arr)))
    if max_abs < 1e-12:
        return np.zeros((arr.shape[0], arr.shape[1], 3), dtype=np.uint8)
    norm = np.clip(arr / max_abs, -1.0, 1.0)
    out = np.zeros((arr.shape[0], arr.shape[1], 3), dtype=np.uint8)
    pos = norm >= 0
    neg = ~pos
    out[pos, 0] = (norm[pos] * 255).astype(np.uint8)
    out[pos, 1] = (norm[pos] * 255).astype(np.uint8)
    out[neg, 2] = ((-norm[neg]) * 255).astype(np.uint8)
    out[neg, 1] = ((-norm[neg]) * 128).astype(np.uint8)
    return out
