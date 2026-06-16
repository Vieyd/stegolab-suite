from __future__ import annotations

from typing import Dict

import numpy as np

EPS = 1e-12


class MetricsError(Exception):
    """Ошибки расчета метрик."""



def _safe_div(num: float, den: float) -> float:
    if abs(den) < EPS:
        return float("inf")
    return float(num / den)



def compute_image_metrics(container: np.ndarray, stego: np.ndarray) -> Dict[str, float]:
    if container.shape != stego.shape:
        raise MetricsError("Для расчёта метрик размеры изображений должны совпадать.")

    c = container.astype(np.float64).reshape(-1)
    s = stego.astype(np.float64).reshape(-1)
    diff = c - s
    abs_diff = np.abs(diff)
    sq_diff = diff ** 2
    n = diff.size

    sum_c = float(np.sum(c))
    sum_c_sq = float(np.sum(c ** 2))
    sum_s_sq = float(np.sum(s ** 2))
    sum_cs = float(np.sum(c * s))
    sum_abs = float(np.sum(abs_diff))
    sum_sq = float(np.sum(sq_diff))

    md = float(np.max(abs_diff)) if n else 0.0
    ad = float(sum_abs / n) if n else 0.0
    nad = _safe_div(sum_abs, sum_c)
    mse = float(sum_sq / n) if n else 0.0
    nmse = _safe_div(sum_sq, sum_c_sq)
    snr = _safe_div(sum_c_sq, sum_sq)
    l2 = float(np.sqrt(mse))
    image_fidelity = 1.0 - _safe_div(sum_sq, sum_c_sq)
    nc = _safe_div(sum_cs, sum_c_sq)
    cq = _safe_div(sum_cs, sum_c)
    sc = _safe_div(sum_c_sq, sum_s_sq)

    # Обычный PSNR добавлен как полезная дополнительная характеристика.
    psnr = float("inf") if mse < EPS else 10.0 * np.log10((255.0 ** 2) / mse)

    return {
        "MD": md,
        "AD": ad,
        "NAD": nad,
        "MSE": mse,
        "NMSE": nmse,
        "SNR": snr,
        "L2": l2,
        "IF": image_fidelity,
        "NC": nc,
        "CQ": cq,
        "SC": sc,
        "PSNR": psnr,
    }



def metrics_to_strings(metrics: Dict[str, float]) -> Dict[str, str]:
    formatted: Dict[str, str] = {}
    for key, value in metrics.items():
        if np.isinf(value):
            formatted[key] = "∞"
        else:
            formatted[key] = f"{value:.12g}"
    return formatted
