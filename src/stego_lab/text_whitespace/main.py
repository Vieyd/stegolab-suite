#!/usr/bin/env python3
# -*- coding: utf-8 -*-


from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Tuple

# GUI
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


SPACE = 0x20
MAGIC = b"STG1"               # 4 байта
HEADER_LEN_BYTES = 8          # MAGIC (4) + LEN (4) = 8 байт
HEADER_LEN_BITS = HEADER_LEN_BYTES * 8


class StegoError(Exception):
    """Ошибки стеганографической обработки."""


# Биты

def _to_bits_msb_first(data: bytes) -> list[int]:
    bits: list[int] = []
    for b in data:
        for shift in range(7, -1, -1):
            bits.append((b >> shift) & 1)
    return bits


def _bits_to_bytes_msb_first(bits: Iterable[int]) -> bytes:
    bits_list = list(bits)
    if len(bits_list) % 8 != 0:
        raise StegoError(f"Число бит ({len(bits_list)}) не кратно 8 — невозможно собрать байты.")
    out = bytearray()
    for i in range(0, len(bits_list), 8):
        val = 0
        for bit in bits_list[i:i + 8]:
            if bit not in (0, 1):
                raise StegoError("В потоке бит обнаружено значение, отличное от 0/1.")
            val = (val << 1) | bit
        out.append(val)
    return bytes(out)


def _u32_to_bytes_be(x: int) -> bytes:
    if not (0 <= x <= 0xFFFFFFFF):
        raise StegoError("Длина сообщения выходит за пределы uint32.")
    return bytes([(x >> 24) & 0xFF, (x >> 16) & 0xFF, (x >> 8) & 0xFF, x & 0xFF])


def _u32_from_bytes_be(b: bytes) -> int:
    if len(b) != 4:
        raise StegoError("Ожидалось 4 байта для uint32.")
    return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]


# -------------------- File helpers / sanity --------------------

def _read_bytes(path: str | Path) -> bytes:
    p = Path(path)
    if not p.exists():
        raise StegoError(f"Файл не найден: {p}")
    return p.read_bytes()


def _write_bytes(path: str | Path, data: bytes) -> None:
    Path(path).write_bytes(data)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_probably_utf16_or_binary(data: bytes) -> bool:
    # BOM UTF-16
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return True
    if not data:
        return False
    nul = data.count(b"\x00")
    # Если нулевых байт заметно много — это почти всегда UTF-16 или бинарный файл
    return (nul / len(data)) > 0.05


def normalize_container_spaces(container_bytes: bytes) -> bytes:
    """
    Нормализация контейнера: сжать серии пробелов до одного пробела.
    Это повышает надежность: исходные двойные пробелы в контейнере иначе воспринимаются как встроенные '0'.
    """
    out = bytearray()
    i = 0
    n = len(container_bytes)
    while i < n:
        b = container_bytes[i]
        if b == SPACE:
            out.append(SPACE)
            i += 1
            while i < n and container_bytes[i] == SPACE:
                i += 1
            continue
        out.append(b)
        i += 1
    return bytes(out)


def _try_decode_preview(data: bytes, limit: int = 1200) -> Tuple[str, str]:
    """
    Возвращает (encoding, preview_text). Если не удалось — ("", "<...>").
    """
    for enc in ("utf-8", "utf-8-sig", "cp1251", "latin-1"):
        try:
            txt = data.decode(enc)
            if len(txt) > limit:
                txt = txt[:limit] + "\n...\n(обрезано)"
            return enc, txt
        except UnicodeDecodeError:
            continue
    return "", "<не удалось декодировать как текст (возможно, файл не текстовый)>"


# -------------------- Space run stats / analysis --------------------

@dataclass(frozen=True)
class SpaceRunStats:
    total_spaces: int
    total_runs: int
    runs_len_1: int
    runs_len_2: int
    runs_len_3_plus: int
    max_run_len: int


def _space_run_stats(data: bytes) -> SpaceRunStats:
    total_spaces = data.count(b" ")
    runs_len_1 = runs_len_2 = runs_len_3_plus = 0
    total_runs = 0
    max_run_len = 0

    i = 0
    n = len(data)
    while i < n:
        if data[i] == SPACE:
            j = i
            while j < n and data[j] == SPACE:
                j += 1
            run_len = j - i
            total_runs += 1
            max_run_len = max(max_run_len, run_len)
            if run_len == 1:
                runs_len_1 += 1
            elif run_len == 2:
                runs_len_2 += 1
            else:
                runs_len_3_plus += 1
            i = j
        else:
            i += 1

    return SpaceRunStats(
        total_spaces=total_spaces,
        total_runs=total_runs,
        runs_len_1=runs_len_1,
        runs_len_2=runs_len_2,
        runs_len_3_plus=runs_len_3_plus,
        max_run_len=max_run_len,
    )


def analyze_bytes(data: bytes) -> dict:
    stats = _space_run_stats(data)

    suspicious_score = 0.0
    if stats.runs_len_2 > 0:
        suspicious_score += 0.6
    if stats.runs_len_3_plus > 0:
        suspicious_score += 0.2
    if stats.total_runs > 0:
        ratio_double = stats.runs_len_2 / stats.total_runs
        if ratio_double >= 0.05:
            suspicious_score += 0.2
        if ratio_double >= 0.20:
            suspicious_score += 0.2
    suspicious_score = min(1.0, suspicious_score)

    return {
        "spaces_total": stats.total_spaces,
        "space_runs_total": stats.total_runs,
        "space_runs_len_1": stats.runs_len_1,
        "space_runs_len_2": stats.runs_len_2,
        "space_runs_len_3_plus": stats.runs_len_3_plus,
        "space_run_max_len": stats.max_run_len,
        "capacity_bits_theoretical": stats.total_spaces,
        "capacity_bytes_theoretical_approx": stats.total_spaces // 8,
        "stego_suspicion_score_0_1": round(suspicious_score, 3),
        "utf16_or_binary_likely": _is_probably_utf16_or_binary(data),
    }


def analyze_file(file_path: str | Path) -> dict:
    data = _read_bytes(file_path)
    base = analyze_bytes(data)
    base.update({
        "file": str(file_path),
        "bytes": len(data),
        "notes": (
            "Для данного метода наличие двойных пробелов (серии длиной 2) — основной признак. "
            "Если двойных пробелов нет, это не доказывает отсутствие стего (сообщение могло содержать много '1')."
        ),
    })
    return base


# -------------------- Core stego --------------------

def _capacity_bits(container_bytes: bytes) -> int:
    return container_bytes.count(b" ")


def _build_payload(message_bytes: bytes) -> bytes:
    return MAGIC + _u32_to_bytes_be(len(message_bytes)) + message_bytes


def _parse_payload(payload: bytes) -> bytes:
    if len(payload) < HEADER_LEN_BYTES:
        raise StegoError("Полезная нагрузка слишком короткая — заголовок не помещается.")
    if payload[:4] != MAGIC:
        raise StegoError("Не найден маркер STG1 — файл не похож на стегоконтейнер этого формата.")
    msg_len = _u32_from_bytes_be(payload[4:8])
    if len(payload) < HEADER_LEN_BYTES + msg_len:
        raise StegoError("Полезная нагрузка повреждена: длина из заголовка больше фактических данных.")
    return payload[8:8 + msg_len]


def _extract_bits_from_spaces(stego_bytes: bytes, num_bits: int) -> list[int]:
    bits: list[int] = []
    i = 0
    n = len(stego_bytes)

    while i < n and len(bits) < num_bits:
        if stego_bytes[i] == SPACE:
            if i + 1 < n and stego_bytes[i + 1] == SPACE:
                bits.append(0)
                i += 2
                continue
            bits.append(1)
        i += 1

    if len(bits) < num_bits:
        raise StegoError(f"Не удалось извлечь нужное число бит: {len(bits)} из {num_bits}.")
    return bits


def encrypt_file(
    message_path: str | Path,
    container_path: str | Path,
    stego_path: str | Path,
    *,
    normalize_spaces: bool = True,
) -> dict:
    msg = _read_bytes(message_path)
    if len(msg) == 0:
        raise StegoError("Файл сообщения пустой (0 байт).")

    con = _read_bytes(container_path)
    if _is_probably_utf16_or_binary(con):
        raise StegoError("Контейнер похож на UTF-16/бинарный. Сохраните контейнер как UTF-8 (обычный текст).")

    con_used = normalize_container_spaces(con) if normalize_spaces else con

    payload = _build_payload(msg)
    payload_bits = _to_bits_msb_first(payload)
    required_slots = len(payload_bits)

    available_slots = _capacity_bits(con_used)
    if required_slots > available_slots:
        raise StegoError(
            "Количество интервалов недостаточно для скрытия информации!\n"
            f"Интервалов (пробелов) в контейнере: {available_slots}\n"
            f"Требуется бит (с заголовком): {required_slots}\n"
            f"Сообщение: {len(msg)} байт, заголовок: {HEADER_LEN_BYTES} байт"
        )

    out = bytearray()
    bit_idx = 0

    for b in con_used:
        out.append(b)
        if b == SPACE and bit_idx < required_slots:
            if payload_bits[bit_idx] == 0:
                out.append(SPACE)
            bit_idx += 1

    if bit_idx != required_slots:
        raise StegoError(f"Внутренняя ошибка: встроено {bit_idx} бит из {required_slots}.")

    _write_bytes(stego_path, bytes(out))

    return {
        "message_path": str(message_path),
        "container_path": str(container_path),
        "stego_path": str(stego_path),
        "message_bytes": len(msg),
        "payload_bytes": len(payload),
        "payload_bits": required_slots,
        "container_spaces_capacity_bits": available_slots,
        "normalize_spaces": normalize_spaces,
        "header_bits": HEADER_LEN_BITS,
    }


def decrypt_file(stego_path: str | Path, message_out_path: str | Path) -> dict:
    stg = _read_bytes(stego_path)
    if _is_probably_utf16_or_binary(stg):
        raise StegoError("Файл stego выглядит как UTF-16/бинарный, это не ожидается для данного метода.")

    # 1) заголовок
    header_bits = _extract_bits_from_spaces(stg, HEADER_LEN_BITS)
    header_bytes = _bits_to_bytes_msb_first(header_bits)
    if header_bytes[:4] != MAGIC:
        raise StegoError("Не найден маркер STG1 — файл не похож на стегоконтейнер этого формата.")

    msg_len = _u32_from_bytes_be(header_bytes[4:8])

    # 2) всё payload
    total_payload_bits = (HEADER_LEN_BYTES + msg_len) * 8
    all_bits = _extract_bits_from_spaces(stg, total_payload_bits)
    payload_bytes = _bits_to_bytes_msb_first(all_bits)

    msg = _parse_payload(payload_bytes)
    _write_bytes(message_out_path, msg)

    return {
        "stego_path": str(stego_path),
        "message_out_path": str(message_out_path),
        "message_bytes": len(msg),
        "payload_bits": total_payload_bits,
        "header_bits": HEADER_LEN_BITS,
    }


def decrypt_to_bytes(stego_path: str | Path) -> Tuple[bytes, dict]:
    """Извлечь сообщение в память (для кнопки проверки), без записи в файл."""
    stg = _read_bytes(stego_path)
    if _is_probably_utf16_or_binary(stg):
        raise StegoError("Файл stego выглядит как UTF-16/бинарный, это не ожидается для данного метода.")

    header_bits = _extract_bits_from_spaces(stg, HEADER_LEN_BITS)
    header_bytes = _bits_to_bytes_msb_first(header_bits)
    if header_bytes[:4] != MAGIC:
        raise StegoError("Не найден маркер STG1 — файл не похож на стегоконтейнер этого формата.")

    msg_len = _u32_from_bytes_be(header_bytes[4:8])
    total_payload_bits = (HEADER_LEN_BYTES + msg_len) * 8

    all_bits = _extract_bits_from_spaces(stg, total_payload_bits)
    payload_bytes = _bits_to_bytes_msb_first(all_bits)
    msg = _parse_payload(payload_bytes)

    meta = {
        "stego_path": str(stego_path),
        "message_bytes": len(msg),
        "payload_bits": total_payload_bits,
        "header_bits": HEADER_LEN_BITS,
    }
    return msg, meta


# -------------------- Stats packers (for GUI) --------------------

def get_message_stats(message_path: str | Path) -> dict:
    data = _read_bytes(message_path)
    payload = _build_payload(data)
    enc, preview = _try_decode_preview(data)
    likely_binary = _is_probably_utf16_or_binary(data)
    return {
        "Путь": str(message_path),
        "Размер (байт)": str(len(data)),
        "Размер (бит)": str(len(data) * 8),
        "SHA-256": _sha256_hex(data),
        "Похоже на UTF-16/бинарный": str(likely_binary),
        "Кодировка предпросмотра": (enc if enc else "—"),
        "Payload (байт, с заголовком)": str(len(payload)),
        "Payload (бит, с заголовком)": str(len(payload) * 8),
        "Требуемая ёмкость (пробелов/бит)": str(len(payload) * 8),
        "Предпросмотр": preview,
    }


def get_container_stats(container_path: str | Path, normalize_spaces: bool) -> dict:
    raw = _read_bytes(container_path)
    raw_an = analyze_bytes(raw)

    if _is_probably_utf16_or_binary(raw):
        # всё равно покажем базовые цифры, но отметим проблему
        norm = raw
        norm_an = analyze_bytes(norm)
    else:
        norm = normalize_container_spaces(raw) if normalize_spaces else raw
        norm_an = analyze_bytes(norm)

    # объединяем в одну "табличку" с префиксами
    stats = {
        "Путь": str(container_path),
        "Размер (байт)": str(len(raw)),
        "Похоже на UTF-16/бинарный": str(raw_an["utf16_or_binary_likely"]),
        "Нормализация пробелов": ("ВКЛ" if normalize_spaces else "ВЫКЛ"),
        "— СЫРОЙ КОНТЕЙНЕР —": "",
        "Пробелы всего (сыро)": str(raw_an["spaces_total"]),
        "Ёмкость (бит, сыро)": str(raw_an["capacity_bits_theoretical"]),
        "Серии пробелов (сыро)": str(raw_an["space_runs_total"]),
        "Серии len=1 (сыро)": str(raw_an["space_runs_len_1"]),
        "Серии len=2 (сыро)": str(raw_an["space_runs_len_2"]),
        "Серии len>=3 (сыро)": str(raw_an["space_runs_len_3_plus"]),
        "Макс серия (сыро)": str(raw_an["space_run_max_len"]),
        "Подозрительность 0..1 (сыро)": str(raw_an["stego_suspicion_score_0_1"]),
        "— НОРМАЛИЗОВАННЫЙ —": "",
        "Пробелы всего (норм.)": str(norm_an["spaces_total"]),
        "Ёмкость (бит, норм.)": str(norm_an["capacity_bits_theoretical"]),
        "Серии пробелов (норм.)": str(norm_an["space_runs_total"]),
        "Серии len=1 (норм.)": str(norm_an["space_runs_len_1"]),
        "Серии len=2 (норм.)": str(norm_an["space_runs_len_2"]),
        "Серии len>=3 (норм.)": str(norm_an["space_runs_len_3_plus"]),
        "Макс серия (норм.)": str(norm_an["space_run_max_len"]),
        "Подозрительность 0..1 (норм.)": str(norm_an["stego_suspicion_score_0_1"]),
    }
    return stats


def get_stego_stats(stego_path: str | Path) -> dict:
    data = _read_bytes(stego_path)
    an = analyze_bytes(data)

    # пробуем прочитать заголовок/длину
    header_info = {
        "Маркер STG1 найден": "нет",
        "Длина сообщения из заголовка (байт)": "—",
        "Полная длина payload (бит)": "—",
    }
    try:
        header_bits = _extract_bits_from_spaces(data, HEADER_LEN_BITS)
        header_bytes = _bits_to_bytes_msb_first(header_bits)
        if header_bytes[:4] == MAGIC:
            header_info["Маркер STG1 найден"] = "да"
            msg_len = _u32_from_bytes_be(header_bytes[4:8])
            header_info["Длина сообщения из заголовка (байт)"] = str(msg_len)
            header_info["Полная длина payload (бит)"] = str((HEADER_LEN_BYTES + msg_len) * 8)
    except Exception:
        # молча — это лишь диагностическая инфа
        pass

    stats = {
        "Путь": str(stego_path),
        "Размер (байт)": str(len(data)),
        "Похоже на UTF-16/бинарный": str(an["utf16_or_binary_likely"]),
        "Пробелы всего": str(an["spaces_total"]),
        "Ёмкость (бит)": str(an["capacity_bits_theoretical"]),
        "Серии пробелов": str(an["space_runs_total"]),
        "Серии len=1": str(an["space_runs_len_1"]),
        "Серии len=2": str(an["space_runs_len_2"]),
        "Серии len>=3": str(an["space_runs_len_3_plus"]),
        "Макс серия": str(an["space_run_max_len"]),
        "Подозрительность 0..1": str(an["stego_suspicion_score_0_1"]),
        "— ЗАГОЛОВОК —": "",
        **header_info,
    }
    return stats


# -------------------- GUI widgets --------------------

class KeyValueTable(ttk.Frame):
    """Простая 'таблица' параметр->значение на Treeview, удобно обновлять."""

    def __init__(self, parent, *, height: int = 10) -> None:
        super().__init__(parent)

        self.tree = ttk.Treeview(self, columns=("k", "v"), show="headings", height=height)
        self.tree.heading("k", text="Параметр")
        self.tree.heading("v", text="Значение")
        self.tree.column("k", width=250, anchor="w")
        self.tree.column("v", width=520, anchor="w")

        vsb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

    def set_data(self, data: dict) -> None:
        # очистка
        for item in self.tree.get_children():
            self.tree.delete(item)

        # вставка построчно
        for k, v in data.items():
            # визуальные разделители (строки вида "— ... —")
            if isinstance(k, str) and k.startswith("—") and k.endswith("—"):
                self.tree.insert("", "end", values=(k, v))
            else:
                self.tree.insert("", "end", values=(k, v))


class StegoApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("StegoLab Suite - Whitespace Text Steganography")
        self.geometry("1280x1280")

        self._build_ui()

    def _build_ui(self) -> None:
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=10, pady=10)

        self._build_tab_embed(nb)
        self._build_tab_extract(nb)
        self._build_tab_analyze(nb)

    # ---------- Common helpers ----------

    def _log(self, widget: tk.Text, msg: str) -> None:
        widget.insert("end", msg + "\n")
        widget.see("end")

    def _filetypes_text(self):
        return [
            ("Текстовые файлы", "*.txt *.md *.log *.csv *.json *.xml *.yaml *.yml *.ini *.cfg *.html *.htm"),
            ("Все файлы", "*.*"),
        ]

    # ---------- Tab: Embed ----------

    def _build_tab_embed(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb)
        nb.add(tab, text="Встроить")

        self.msg_path_var = tk.StringVar()
        self.con_path_var = tk.StringVar()
        self.stego_out_var = tk.StringVar()
        self.normalize_var = tk.BooleanVar(value=True)

        # file rows
        self._build_file_row(tab, 0, "Файл сообщения:", self.msg_path_var, self._browse_msg)
        self._build_file_row(tab, 1, "Файл контейнера:", self.con_path_var, self._browse_container)
        self._build_save_row(tab, 2, "Файл stego (выход):", self.stego_out_var, self._save_stego)

        chk = ttk.Checkbutton(
            tab,
            text="Нормализовать пробелы контейнера (сжать серии до 1)",
            variable=self.normalize_var,
            command=self._update_embed_stats,
        )
        chk.grid(row=3, column=0, columnspan=3, sticky="w", pady=6)

        # stats frames
        stats_frame = ttk.Frame(tab)
        stats_frame.grid(row=4, column=0, columnspan=3, sticky="nsew", pady=(8, 8))
        tab.grid_rowconfigure(4, weight=1)
        tab.grid_columnconfigure(1, weight=1)

        lf_msg = ttk.LabelFrame(stats_frame, text="Статистика: сообщение")
        lf_con = ttk.LabelFrame(stats_frame, text="Статистика: контейнер")
        lf_stg = ttk.LabelFrame(stats_frame, text="Статистика: стегоконтейнер")

        lf_msg.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        lf_con.grid(row=0, column=1, sticky="nsew", padx=(0, 8))
        lf_stg.grid(row=1, column=0, columnspan=2, sticky="nsew", pady=(8, 0))

        stats_frame.grid_columnconfigure(0, weight=1)
        stats_frame.grid_columnconfigure(1, weight=1)
        stats_frame.grid_rowconfigure(0, weight=1)
        stats_frame.grid_rowconfigure(1, weight=1)

        self.tbl_msg = KeyValueTable(lf_msg, height=10)
        self.tbl_msg.pack(fill="both", expand=True, padx=6, pady=6)

        self.tbl_con = KeyValueTable(lf_con, height=10)
        self.tbl_con.pack(fill="both", expand=True, padx=6, pady=6)

        self.tbl_stg = KeyValueTable(lf_stg, height=10)
        self.tbl_stg.pack(fill="both", expand=True, padx=6, pady=6)

        # buttons
        btns = ttk.Frame(tab)
        btns.grid(row=5, column=0, columnspan=3, sticky="w", pady=(0, 6))

        ttk.Button(btns, text="Обновить статистику", command=self._update_embed_stats).grid(row=0, column=0, padx=(0, 8))
        ttk.Button(btns, text="Встроить", command=self._do_embed).grid(row=0, column=1, padx=(0, 8))
        ttk.Button(btns, text="Проверить извлечение", command=self._verify_extraction).grid(row=0, column=2, padx=(0, 8))

        # log
        self.embed_log = tk.Text(tab, height=10, wrap="word")
        self.embed_log.grid(row=6, column=0, columnspan=3, sticky="nsew")
        tab.grid_rowconfigure(6, weight=1)

        # auto update
        self.msg_path_var.trace_add("write", lambda *_: self._update_embed_stats())
        self.con_path_var.trace_add("write", lambda *_: self._update_embed_stats())
        self.stego_out_var.trace_add("write", lambda *_: self._update_embed_stats())

        # initial blank tables
        self.tbl_msg.set_data({"—": "Выберите файл сообщения"})
        self.tbl_con.set_data({"—": "Выберите файл контейнера"})
        self.tbl_stg.set_data({"—": "Пока нет stеgo-файла (создайте его кнопкой «Встроить»)"})

    def _build_file_row(self, parent, row: int, label: str, var: tk.StringVar, browse_cmd) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=6)
        ent = ttk.Entry(parent, textvariable=var)
        ent.grid(row=row, column=1, sticky="ew", padx=(8, 8))
        ttk.Button(parent, text="Выбрать…", command=browse_cmd).grid(row=row, column=2, sticky="w")
        parent.grid_columnconfigure(1, weight=1)

    def _build_save_row(self, parent, row: int, label: str, var: tk.StringVar, save_cmd) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", pady=6)
        ent = ttk.Entry(parent, textvariable=var)
        ent.grid(row=row, column=1, sticky="ew", padx=(8, 8))
        ttk.Button(parent, text="Сохранить как…", command=save_cmd).grid(row=row, column=2, sticky="w")
        parent.grid_columnconfigure(1, weight=1)

    def _browse_msg(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите файл сообщения (текст)",
            filetypes=self._filetypes_text(),
        )
        if path:
            self.msg_path_var.set(path)

    def _browse_container(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите файл контейнера (UTF-8 текст)",
            filetypes=self._filetypes_text(),
        )
        if path:
            self.con_path_var.set(path)

    def _save_stego(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Сохранить stego как…",
            defaultextension=".txt",
            filetypes=[("Текстовые файлы", "*.txt"), ("Все файлы", "*.*")],
        )
        if path:
            self.stego_out_var.set(path)

    def _update_embed_stats(self) -> None:
        # message stats
        mp = self.msg_path_var.get().strip()
        if mp:
            try:
                self.tbl_msg.set_data(get_message_stats(mp))
            except Exception as e:
                self.tbl_msg.set_data({"Ошибка чтения сообщения": str(e)})
        else:
            self.tbl_msg.set_data({"—": "Выберите файл сообщения"})

        # container stats
        cp = self.con_path_var.get().strip()
        if cp:
            try:
                self.tbl_con.set_data(get_container_stats(cp, self.normalize_var.get()))
            except Exception as e:
                self.tbl_con.set_data({"Ошибка чтения контейнера": str(e)})
        else:
            self.tbl_con.set_data({"—": "Выберите файл контейнера"})

        # stego stats
        sp = self.stego_out_var.get().strip()
        if sp and Path(sp).exists():
            try:
                self.tbl_stg.set_data(get_stego_stats(sp))
            except Exception as e:
                self.tbl_stg.set_data({"Ошибка чтения stego": str(e)})
        else:
            self.tbl_stg.set_data({"—": "Пока нет stеgo-файла (создайте его кнопкой «Встроить»)"})

    def _do_embed(self) -> None:
        self.embed_log.delete("1.0", "end")
        mp = self.msg_path_var.get().strip()
        cp = self.con_path_var.get().strip()
        sp = self.stego_out_var.get().strip()

        if not mp or not cp or not sp:
            messagebox.showerror("Ошибка", "Заполните пути: сообщение, контейнер, stego (выход).")
            return

        try:
            meta = encrypt_file(mp, cp, sp, normalize_spaces=self.normalize_var.get())
            self._log(self.embed_log, "✅ Встраивание выполнено успешно.")
            self._log(self.embed_log, json.dumps(meta, ensure_ascii=False, indent=2))

            # обновим таблицу stego
            self._update_embed_stats()

        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self._log(self.embed_log, f"❌ Ошибка: {e}")

    def _verify_extraction(self) -> None:
        """
        Проверка: извлекаем из stego и сравниваем с исходным сообщением (по SHA-256 и байтам).
        """
        mp = self.msg_path_var.get().strip()
        sp = self.stego_out_var.get().strip()

        if not mp:
            messagebox.showerror("Ошибка", "Сначала выберите файл сообщения.")
            return
        if not sp or not Path(sp).exists():
            messagebox.showerror("Ошибка", "Сначала создайте stego-файл (или укажите существующий путь).")
            return

        try:
            src = _read_bytes(mp)
            ext, meta = decrypt_to_bytes(sp)

            src_hash = _sha256_hex(src)
            ext_hash = _sha256_hex(ext)

            ok = (src == ext)
            self._log(self.embed_log, "\n=== Проверка извлечения ===")
            self._log(self.embed_log, json.dumps(meta, ensure_ascii=False, indent=2))
            self._log(self.embed_log, f"Исходное сообщение: {len(src)} байт, SHA-256={src_hash}")
            self._log(self.embed_log, f"Извлечённое сообщение: {len(ext)} байт, SHA-256={ext_hash}")
            self._log(self.embed_log, "✅ Совпадает побайтово: ДА" if ok else "❌ Совпадает побайтово: НЕТ")

            # предпросмотр извлеченного
            enc, preview = _try_decode_preview(ext)
            self._log(self.embed_log, f"Кодировка предпросмотра извлеченного: {enc if enc else '—'}")
            self._log(self.embed_log, "--- Предпросмотр извлеченного ---")
            self._log(self.embed_log, preview)

            if ok:
                messagebox.showinfo("Проверка извлечения", "OK: извлечённое сообщение полностью совпадает с исходным.")
            else:
                messagebox.showwarning("Проверка извлечения", "FAIL: извлечённое сообщение НЕ совпадает с исходным.")

        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self._log(self.embed_log, f"❌ Ошибка проверки: {e}")

    # ---------- Tab: Extract ----------

    def _build_tab_extract(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb)
        nb.add(tab, text="Извлечь")

        self.stego_in_var = tk.StringVar()
        self.msg_out_var = tk.StringVar()

        self._build_file_row(tab, 0, "Файл stego:", self.stego_in_var, self._browse_stego_in)
        self._build_save_row(tab, 1, "Файл сообщения (выход):", self.msg_out_var, self._save_msg_out)

        btns = ttk.Frame(tab)
        btns.grid(row=2, column=0, columnspan=3, sticky="w", pady=6)
        ttk.Button(btns, text="Извлечь в файл", command=self._do_extract).grid(row=0, column=0, padx=(0, 8))
        ttk.Button(btns, text="Показать статистику stego", command=self._show_stego_stats_in_extract).grid(row=0, column=1, padx=(0, 8))

        self.extract_log = tk.Text(tab, height=26, wrap="word")
        self.extract_log.grid(row=3, column=0, columnspan=3, sticky="nsew", pady=(8, 0))
        tab.grid_columnconfigure(1, weight=1)
        tab.grid_rowconfigure(3, weight=1)

    def _browse_stego_in(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите stego-файл",
            filetypes=self._filetypes_text(),
        )
        if path:
            self.stego_in_var.set(path)

    def _save_msg_out(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Сохранить извлечённое сообщение как…",
            defaultextension=".txt",
            filetypes=[("Текстовые файлы", "*.txt"), ("Все файлы", "*.*")],
        )
        if path:
            self.msg_out_var.set(path)

    def _do_extract(self) -> None:
        self.extract_log.delete("1.0", "end")
        stg_p = self.stego_in_var.get().strip()
        out_p = self.msg_out_var.get().strip()

        if not stg_p or not out_p:
            messagebox.showerror("Ошибка", "Заполните пути: stego-файл и выходной файл сообщения.")
            return

        try:
            meta = decrypt_file(stg_p, out_p)
            self._log(self.extract_log, "✅ Извлечение выполнено успешно.")
            self._log(self.extract_log, json.dumps(meta, ensure_ascii=False, indent=2))

            msg = _read_bytes(out_p)
            enc, preview = _try_decode_preview(msg)
            self._log(self.extract_log, f"\nКодировка предпросмотра: {enc if enc else '—'}")
            self._log(self.extract_log, "--- Предпросмотр извлеченного ---")
            self._log(self.extract_log, preview)

        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self._log(self.extract_log, f"❌ Ошибка: {e}")

    def _show_stego_stats_in_extract(self) -> None:
        stg_p = self.stego_in_var.get().strip()
        if not stg_p:
            messagebox.showerror("Ошибка", "Выберите stego-файл.")
            return
        try:
            info = get_stego_stats(stg_p)
            self._log(self.extract_log, "\n=== Статистика stego ===")
            self._log(self.extract_log, json.dumps(info, ensure_ascii=False, indent=2))
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    # ---------- Tab: Analyze ----------

    def _build_tab_analyze(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb)
        nb.add(tab, text="Анализ")

        self.an_file_var = tk.StringVar()

        self._build_file_row(tab, 0, "Файл для анализа:", self.an_file_var, self._browse_an_file)

        btns = ttk.Frame(tab)
        btns.grid(row=1, column=0, columnspan=3, sticky="w", pady=6)
        ttk.Button(btns, text="Анализировать", command=self._do_analyze).grid(row=0, column=0, padx=(0, 8))

        self.an_log = tk.Text(tab, height=28, wrap="word")
        self.an_log.grid(row=2, column=0, columnspan=3, sticky="nsew", pady=(8, 0))
        tab.grid_columnconfigure(1, weight=1)
        tab.grid_rowconfigure(2, weight=1)

    def _browse_an_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Выберите файл для анализа",
            filetypes=self._filetypes_text(),
        )
        if path:
            self.an_file_var.set(path)

    def _do_analyze(self) -> None:
        self.an_log.delete("1.0", "end")
        p = self.an_file_var.get().strip()
        if not p:
            messagebox.showerror("Ошибка", "Выберите файл для анализа.")
            return
        try:
            info = analyze_file(p)
            self._log(self.an_log, json.dumps(info, ensure_ascii=False, indent=2))
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            self._log(self.an_log, f"❌ Ошибка: {e}")


# -------------------- CLI --------------------

def _cmd_encrypt(args: argparse.Namespace) -> int:
    meta = encrypt_file(args.message, args.container, args.out, normalize_spaces=not args.no_normalize)
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    meta = decrypt_file(args.stego, args.out)
    print(json.dumps(meta, ensure_ascii=False, indent=2))
    return 0


def _cmd_analyze(args: argparse.Namespace) -> int:
    info = analyze_file(args.file)
    print(json.dumps(info, ensure_ascii=False, indent=2) if args.json else json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def _cmd_gui(_: argparse.Namespace) -> int:
    app = StegoApp()
    app.mainloop()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="stego_spaces",
        description="Стего в тексте через изменение интервалов (1 пробел = 1, 2 пробела = 0).",
    )
    sub = p.add_subparsers(dest="cmd", required=False)

    p_enc = sub.add_parser("encrypt", help="Скрыть сообщение в контейнере и получить stego-файл.")
    p_enc.add_argument("-m", "--message", required=True, help="Файл со скрываемым сообщением (текст).")
    p_enc.add_argument("-c", "--container", required=True, help="Файл-контейнер (UTF-8 текст).")
    p_enc.add_argument("-o", "--out", required=True, help="Куда сохранить stego-файл.")
    p_enc.add_argument("--no-normalize", action="store_true", help="Не нормализовать пробелы контейнера.")
    p_enc.set_defaults(func=_cmd_encrypt)

    p_dec = sub.add_parser("decrypt", help="Извлечь сообщение из stego (длина определяется автоматически).")
    p_dec.add_argument("-s", "--stego", required=True, help="Файл stego.")
    p_dec.add_argument("-o", "--out", required=True, help="Куда сохранить извлеченное сообщение.")
    p_dec.set_defaults(func=_cmd_decrypt)

    p_an = sub.add_parser("analyze", help="Статистический анализ файла на признаки стего (по пробелам).")
    p_an.add_argument("-f", "--file", required=True, help="Файл для анализа.")
    p_an.add_argument("--json", action="store_true", help="Вывести результат в JSON.")
    p_an.set_defaults(func=_cmd_analyze)

    p_gui = sub.add_parser("gui", help="Запустить графический интерфейс.")
    p_gui.set_defaults(func=_cmd_gui)

    return p


def main() -> int:
    parser = build_parser()

    # Если запустили без аргументов — сразу GUI (удобнее для лабораторной)
    if len(sys.argv) == 1:
        app = StegoApp()
        app.mainloop()
        return 0

    args = parser.parse_args()
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 0

    try:
        return int(args.func(args))
    except StegoError as e:
        print(f"Ошибка: {e}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
