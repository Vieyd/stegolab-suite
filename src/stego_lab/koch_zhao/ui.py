from __future__ import annotations

import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Callable, Dict, Optional

import numpy as np

from .image_utils import (
    block_indices_to_mask,
    combined_overlay,
    difference_image,
    make_tk_image,
    overlay_mask,
    signed_heatmap,
)
from .core import (
    DEFAULT_P,
    DEFAULT_W1,
    DEFAULT_W2,
    ExtractResult,
    StegoError,
    analyze_raster_kz,
    embed_file,
    extract_file,
    get_embedding_stats,
    get_extraction_stats,
    get_message_stats,
    get_raster_stats,
    get_raster_info,
    load_raster_rgb,
    verify_roundtrip,
)
from stego_lab.metrics.image_quality import MetricsError, compute_image_metrics, metrics_to_strings


FILE_TYPES = [
    ("Растровые изображения", "*.bmp *.png *.jpg *.jpeg *.tif *.tiff"),
    ("Все файлы", "*.*"),
]
SAVE_IMAGE_TYPES = [
    ("BMP", "*.bmp"),
    ("PNG", "*.png"),
    ("JPEG", "*.jpg"),
    ("TIFF", "*.tif"),
    ("Все файлы", "*.*"),
]


class PreviewCanvas(ttk.Frame):
    def __init__(self, parent) -> None:
        super().__init__(parent)
        self.canvas = tk.Canvas(self, bg="#111111", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self._current_array: Optional[np.ndarray] = None
        self._pixel_art = False
        self._tk_img = None
        self.canvas.bind("<Configure>", self._redraw)

    def set_array(self, array: Optional[np.ndarray], *, pixel_art: bool = False) -> None:
        self._current_array = array
        self._pixel_art = pixel_art
        self._redraw()

    def _redraw(self, event=None) -> None:
        self.canvas.delete("all")
        w = max(100, self.canvas.winfo_width())
        h = max(100, self.canvas.winfo_height())
        if self._current_array is None:
            self.canvas.create_text(
                w // 2,
                h // 2,
                text="Нет изображения для просмотра",
                fill="#bbbbbb",
                font=("Segoe UI", 11),
            )
            return
        self._tk_img = make_tk_image(self._current_array, (w, h), pixel_art=self._pixel_art)
        self.canvas.create_image(w // 2, h // 2, image=self._tk_img, anchor="center")


class CopyableTextFrame(ttk.LabelFrame):
    def __init__(self, parent, title: str, height: int = 12) -> None:
        super().__init__(parent, text=title)
        top = ttk.Frame(self)
        top.pack(fill="x", padx=6, pady=(6, 0))
        ttk.Button(top, text="Копировать всё", command=self.copy_all).pack(side="right")

        self.text = ScrolledText(self, height=height, wrap="word", font=("Consolas", 10))
        self.text.pack(fill="both", expand=True, padx=6, pady=6)
        self.text.bind("<Key>", lambda e: "break")

    def set_text(self, content: str) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", content)
        self.text.configure(state="disabled")

    def set_dict(self, data: Dict[str, str]) -> None:
        lines = []
        for k, v in data.items():
            lines.append(f"{k}: {v}")
        self.set_text("\n".join(lines) if lines else "—")

    def copy_all(self) -> None:
        content = self.text.get("1.0", "end-1c")
        self.clipboard_clear()
        self.clipboard_append(content)


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("StegoLab Suite - Koch-Zhao Raster Steganography")
        self.geometry("1460x900")
        self.minsize(1920, 1080)
        self._setup_style()
        self._build_ui()
        self._init_state()

    # -------------------- style --------------------
    def _setup_style(self) -> None:
        self.configure(bg="#1e1e1e")
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        bg = "#1e1e1e"
        panel = "#252526"
        text_bg = "#1f1f1f"
        fg = "#e6e6e6"
        muted = "#b8b8b8"
        accent = "#3a7afe"
        style.configure("TFrame", background=bg)
        style.configure("TLabelframe", background=bg, foreground=fg)
        style.configure("TLabelframe.Label", background=bg, foreground=fg)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("TButton", background=panel, foreground=fg, padding=6)
        style.map("TButton", background=[("active", accent)])
        style.configure("TEntry", fieldbackground=text_bg, foreground=fg)
        style.configure("TCombobox", fieldbackground=text_bg, foreground=fg)
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure("TNotebook.Tab", background=panel, foreground=fg, padding=(10, 8))
        style.map("TNotebook.Tab", background=[("selected", accent)])
        style.configure("TSpinbox", fieldbackground=text_bg, foreground=fg)
        self.option_add("*Text.background", text_bg)
        self.option_add("*Text.foreground", fg)
        self.option_add("*Text.insertBackground", fg)
        self.option_add("*Text.selectBackground", accent)
        self.option_add("*Text.selectForeground", "white")
        self.option_add("*Canvas.background", "#111111")

    # -------------------- state --------------------
    def _init_state(self) -> None:
        self.embed_container_array = None
        self.embed_stego_array = None
        self.embed_used_blocks = None
        self.embed_changed_blocks = None
        self.extract_stego_array = None
        self.extract_used_blocks = None
        self.analysis_container_array = None
        self.analysis_stego_array = None
        self.analysis_container_diffs = None
        self.analysis_stego_diffs = None

    # -------------------- ui --------------------
    def _build_ui(self) -> None:
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.tab_embed = ttk.Frame(nb)
        self.tab_extract = ttk.Frame(nb)
        self.tab_analysis = ttk.Frame(nb)
        nb.add(self.tab_embed, text="Встраивание")
        nb.add(self.tab_extract, text="Извлечение")
        nb.add(self.tab_analysis, text="Анализ и метрики")

        self._build_embed_tab()
        self._build_extract_tab()
        self._build_analysis_tab()

    # -------------------- helpers --------------------
    def _browse_open(self, var: tk.StringVar, filetypes, title: str) -> None:
        path = filedialog.askopenfilename(title=title, filetypes=filetypes)
        if path:
            var.set(path)

    def _browse_save(self, var: tk.StringVar, filetypes, title: str, def_ext: str) -> None:
        path = filedialog.asksaveasfilename(title=title, filetypes=filetypes, defaultextension=def_ext)
        if path:
            var.set(path)

    def _log(self, widget: ScrolledText, message: str) -> None:
        widget.configure(state="normal")
        widget.insert("end", message + "\n")
        widget.see("end")
        widget.configure(state="disabled")

    def _reset_log(self, widget: ScrolledText) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.configure(state="disabled")

    def _dict_to_pretty_json(self, data: Dict[str, str]) -> str:
        return json.dumps(data, ensure_ascii=False, indent=2)

    # -------------------- embed tab --------------------
    def _build_embed_tab(self) -> None:
        tab = self.tab_embed
        tab.columnconfigure(0, weight=2)
        tab.columnconfigure(1, weight=3)
        tab.rowconfigure(1, weight=1)
        tab.rowconfigure(2, weight=1)

        controls = ttk.LabelFrame(tab, text="Параметры встраивания")
        controls.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        controls.columnconfigure(1, weight=1)
        controls.columnconfigure(4, weight=1)

        self.embed_container_var = tk.StringVar()
        self.embed_message_var = tk.StringVar()
        self.embed_output_var = tk.StringVar()
        self.embed_key_var = tk.StringVar()
        self.embed_p_var = tk.DoubleVar(value=DEFAULT_P)
        self.embed_preview_mode = tk.StringVar(value="Стегоконтейнер")

        self._add_path_row(controls, 0, "Контейнер:", self.embed_container_var,
                           lambda: self._browse_open(self.embed_container_var, FILE_TYPES, "Выберите контейнер"))
        self._add_path_row(controls, 1, "Сообщение:", self.embed_message_var,
                           lambda: self._browse_open(self.embed_message_var, [("Все файлы", "*.*")], "Выберите файл сообщения"))
        self._add_path_row(controls, 2, "Сохранить как:", self.embed_output_var,
                           lambda: self._browse_save(self.embed_output_var, SAVE_IMAGE_TYPES, "Сохранить стегоконтейнер", ".bmp"))

        ttk.Label(controls, text="Стегоключ:").grid(row=3, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.embed_key_var).grid(row=3, column=1, sticky="ew", padx=6, pady=6)
        ttk.Label(controls, text="Порог P:").grid(row=3, column=2, sticky="w", padx=6, pady=6)
        ttk.Spinbox(controls, from_=1, to=255, increment=1, textvariable=self.embed_p_var, width=8).grid(row=3, column=3, sticky="w", padx=6, pady=6)
        ttk.Button(controls, text="Проверить ёмкость", command=self._refresh_embed_stats).grid(row=3, column=4, sticky="ew", padx=6, pady=6)
        ttk.Button(controls, text="Встроить", command=self._embed_message).grid(row=3, column=5, sticky="ew", padx=6, pady=6)
        ttk.Button(controls, text="Проверить извлечение", command=self._verify_embed).grid(row=3, column=6, sticky="ew", padx=6, pady=6)

        stats_row = ttk.Frame(tab)
        stats_row.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        for i in range(3):
            stats_row.columnconfigure(i, weight=1)
        stats_row.rowconfigure(0, weight=1)

        self.embed_message_stats = CopyableTextFrame(stats_row, "Сообщение", height=14)
        self.embed_container_stats = CopyableTextFrame(stats_row, "Контейнер", height=14)
        self.embed_stego_stats = CopyableTextFrame(stats_row, "Стегоконтейнер", height=14)
        self.embed_message_stats.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        self.embed_container_stats.grid(row=0, column=1, sticky="nsew", padx=4)
        self.embed_stego_stats.grid(row=0, column=2, sticky="nsew", padx=(4, 0))

        journal_frame = ttk.LabelFrame(tab, text="Журнал")
        journal_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        self.embed_log = ScrolledText(journal_frame, wrap="word", font=("Consolas", 10))
        self.embed_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.embed_log.configure(state="disabled")

        preview_frame = ttk.LabelFrame(tab, text="Просмотр")
        preview_frame.grid(row=1, column=1, rowspan=2, sticky="nsew", padx=6, pady=6)
        preview_frame.rowconfigure(1, weight=1)
        preview_frame.columnconfigure(0, weight=1)
        mode_bar = ttk.Frame(preview_frame)
        mode_bar.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ttk.Label(mode_bar, text="Режим:").pack(side="left")
        embed_modes = [
            "Контейнер",
            "Стегоконтейнер",
            "Разность",
            "Использованные блоки",
            "Изменённые блоки",
            "Overlay used/changed",
            "DCT контейнера (Δ)",
            "DCT стегоконтейнера (Δ)",
        ]
        self.embed_mode_combo = ttk.Combobox(mode_bar, state="readonly", values=embed_modes, textvariable=self.embed_preview_mode)
        self.embed_mode_combo.pack(side="left", padx=8)
        self.embed_mode_combo.bind("<<ComboboxSelected>>", lambda e: self._update_embed_preview())
        self.embed_preview = PreviewCanvas(preview_frame)
        self.embed_preview.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        self.embed_container_var.trace_add("write", lambda *_: self._refresh_embed_stats())
        self.embed_message_var.trace_add("write", lambda *_: self._refresh_embed_stats())

    def _add_path_row(self, parent, row: int, label: str, var: tk.StringVar, browse_cmd: Callable[[], None]) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(parent, textvariable=var).grid(row=row, column=1, columnspan=5, sticky="ew", padx=6, pady=6)
        ttk.Button(parent, text="...", width=4, command=browse_cmd).grid(row=row, column=6, sticky="ew", padx=6, pady=6)

    def _refresh_embed_stats(self) -> None:
        mp = self.embed_message_var.get().strip()
        cp = self.embed_container_var.get().strip()
        self.embed_message_stats.set_text("—")
        self.embed_container_stats.set_text("—")
        if mp and Path(mp).exists():
            try:
                self.embed_message_stats.set_dict(get_message_stats(mp))
            except Exception as exc:
                self.embed_message_stats.set_text(str(exc))
        if cp and Path(cp).exists():
            try:
                info = get_raster_stats(cp)
                self.embed_container_array = load_raster_rgb(cp)
                self.embed_container_stats.set_dict(info)
                self.analysis_container_diffs = None
            except Exception as exc:
                self.embed_container_stats.set_text(str(exc))
        self._update_embed_preview()

    def _embed_message(self) -> None:
        self._reset_log(self.embed_log)
        mp = self.embed_message_var.get().strip()
        cp = self.embed_container_var.get().strip()
        op = self.embed_output_var.get().strip()
        key = self.embed_key_var.get()
        p = float(self.embed_p_var.get())
        if not mp or not cp or not op:
            messagebox.showerror("Ошибка", "Укажите сообщение, контейнер и выходной файл.")
            return
        try:
            result = embed_file(mp, cp, op, key, p)
            self.embed_stego_array = load_raster_rgb(op)
            self.embed_used_blocks = result.used_block_indices
            self.embed_changed_blocks = result.changed_block_indices
            self.embed_stego_stats.set_dict(get_embedding_stats(result))
            _, self.analysis_container_diffs = analyze_raster_kz(cp, p)
            self.embed_stego_diffs, _ = analyze_raster_kz(op, p)
            self._log(self.embed_log, "Встраивание выполнено успешно.")
            self._log(self.embed_log, self._dict_to_pretty_json(get_embedding_stats(result)))
            self._update_embed_preview()
        except Exception as exc:
            messagebox.showerror("Ошибка встраивания", str(exc))
            self._log(self.embed_log, f"Ошибка: {exc}")

    def _verify_embed(self) -> None:
        mp = self.embed_message_var.get().strip()
        op = self.embed_output_var.get().strip()
        key = self.embed_key_var.get()
        if not mp or not op or not Path(op).exists():
            messagebox.showerror("Ошибка", "Сначала выполните встраивание.")
            return
        try:
            data = verify_roundtrip(mp, op, key)
            self._log(self.embed_log, "Проверка извлечения завершена.")
            self._log(self.embed_log, self._dict_to_pretty_json(data))
            if data.get("Побайтовое совпадение") == "ДА":
                messagebox.showinfo("Проверка", "Извлечённое сообщение полностью совпадает с исходным.")
            else:
                messagebox.showwarning("Проверка", "Извлечённое сообщение не совпадает с исходным.")
        except Exception as exc:
            messagebox.showerror("Ошибка проверки", str(exc))
            self._log(self.embed_log, f"Ошибка: {exc}")

    def _update_embed_preview(self) -> None:
        mode = self.embed_preview_mode.get()
        pixel_art = False
        arr = None
        try:
            if mode == "Контейнер":
                arr = self.embed_container_array
            elif mode == "Стегоконтейнер":
                arr = self.embed_stego_array
            elif mode == "Разность" and self.embed_container_array is not None and self.embed_stego_array is not None:
                arr = difference_image(self.embed_container_array, self.embed_stego_array, amplify=24)
            elif mode == "Использованные блоки" and self.embed_stego_array is not None and self.embed_used_blocks is not None:
                mask = block_indices_to_mask(self.embed_used_blocks, self.embed_stego_array.shape)
                arr = overlay_mask(self.embed_stego_array, mask, color=(255, 160, 0), alpha=0.55)
            elif mode == "Изменённые блоки" and self.embed_stego_array is not None and self.embed_changed_blocks is not None:
                mask = block_indices_to_mask(self.embed_changed_blocks, self.embed_stego_array.shape)
                arr = overlay_mask(self.embed_stego_array, mask, color=(255, 64, 64), alpha=0.60)
            elif mode == "Overlay used/changed" and self.embed_stego_array is not None and self.embed_used_blocks is not None:
                used_mask = block_indices_to_mask(self.embed_used_blocks, self.embed_stego_array.shape)
                changed_mask = block_indices_to_mask(self.embed_changed_blocks or [], self.embed_stego_array.shape)
                arr = combined_overlay(self.embed_stego_array, used_mask, changed_mask)
            elif mode == "DCT контейнера (Δ)" and self.embed_container_var.get().strip() and Path(self.embed_container_var.get().strip()).exists():
                diffs, _ = analyze_raster_kz(self.embed_container_var.get().strip(), float(self.embed_p_var.get()))
                arr = signed_heatmap(diffs)
                pixel_art = True
            elif mode == "DCT стегоконтейнера (Δ)" and self.embed_output_var.get().strip() and Path(self.embed_output_var.get().strip()).exists():
                diffs, _ = analyze_raster_kz(self.embed_output_var.get().strip(), float(self.embed_p_var.get()))
                arr = signed_heatmap(diffs)
                pixel_art = True
        except Exception:
            arr = None
        self.embed_preview.set_array(arr, pixel_art=pixel_art)

    # -------------------- extract tab --------------------
    def _build_extract_tab(self) -> None:
        tab = self.tab_extract
        tab.columnconfigure(0, weight=2)
        tab.columnconfigure(1, weight=3)
        tab.rowconfigure(1, weight=1)
        tab.rowconfigure(2, weight=1)

        controls = ttk.LabelFrame(tab, text="Параметры извлечения")
        controls.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        controls.columnconfigure(1, weight=1)

        self.extract_stego_var = tk.StringVar()
        self.extract_output_var = tk.StringVar()
        self.extract_key_var = tk.StringVar()
        self.extract_preview_mode = tk.StringVar(value="Стегоконтейнер")

        self._add_path_row(controls, 0, "Стегоконтейнер:", self.extract_stego_var,
                           lambda: self._browse_open(self.extract_stego_var, FILE_TYPES, "Выберите стегоконтейнер"))
        self._add_path_row(controls, 1, "Сохранить файл:", self.extract_output_var,
                           lambda: self._browse_save(self.extract_output_var, [("Все файлы", "*.*")], "Сохранить извлечённый файл", ""))
        ttk.Label(controls, text="Стегоключ:").grid(row=2, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.extract_key_var).grid(row=2, column=1, columnspan=4, sticky="ew", padx=6, pady=6)
        ttk.Button(controls, text="Извлечь", command=self._extract_message).grid(row=2, column=5, sticky="ew", padx=6, pady=6)

        self.extract_info = CopyableTextFrame(tab, "Информация об извлечении", height=14)
        self.extract_info.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        journal_frame = ttk.LabelFrame(tab, text="Журнал")
        journal_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        self.extract_log = ScrolledText(journal_frame, wrap="word", font=("Consolas", 10))
        self.extract_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.extract_log.configure(state="disabled")

        preview_frame = ttk.LabelFrame(tab, text="Просмотр")
        preview_frame.grid(row=1, column=1, rowspan=2, sticky="nsew", padx=6, pady=6)
        preview_frame.rowconfigure(1, weight=1)
        preview_frame.columnconfigure(0, weight=1)
        mode_bar = ttk.Frame(preview_frame)
        mode_bar.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ttk.Label(mode_bar, text="Режим:").pack(side="left")
        extract_modes = ["Стегоконтейнер", "Использованные блоки", "DCT стегоконтейнера (Δ)"]
        self.extract_mode_combo = ttk.Combobox(mode_bar, state="readonly", values=extract_modes, textvariable=self.extract_preview_mode)
        self.extract_mode_combo.pack(side="left", padx=8)
        self.extract_mode_combo.bind("<<ComboboxSelected>>", lambda e: self._update_extract_preview())
        self.extract_preview = PreviewCanvas(preview_frame)
        self.extract_preview.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

    def _extract_message(self) -> None:
        self._reset_log(self.extract_log)
        sp = self.extract_stego_var.get().strip()
        op = self.extract_output_var.get().strip()
        key = self.extract_key_var.get()
        if not sp or not op:
            messagebox.showerror("Ошибка", "Укажите стегоконтейнер и путь для сохранения извлечённого файла.")
            return
        try:
            result: ExtractResult = extract_file(sp, op, key)
            self.extract_stego_array = load_raster_rgb(sp)
            self.extract_used_blocks = result.used_block_indices
            self.extract_info.set_dict(get_extraction_stats(result, op))
            self._log(self.extract_log, "Извлечение выполнено успешно.")
            self._log(self.extract_log, self._dict_to_pretty_json(get_extraction_stats(result, op)))
            self._update_extract_preview()
        except Exception as exc:
            messagebox.showerror("Ошибка извлечения", str(exc))
            self._log(self.extract_log, f"Ошибка: {exc}")

    def _update_extract_preview(self) -> None:
        mode = self.extract_preview_mode.get()
        arr = None
        pixel_art = False
        try:
            if mode == "Стегоконтейнер":
                arr = self.extract_stego_array
            elif mode == "Использованные блоки" and self.extract_stego_array is not None and self.extract_used_blocks is not None:
                mask = block_indices_to_mask(self.extract_used_blocks, self.extract_stego_array.shape)
                arr = overlay_mask(self.extract_stego_array, mask, color=(255, 160, 0), alpha=0.55)
            elif mode == "DCT стегоконтейнера (Δ)" and self.extract_stego_var.get().strip() and Path(self.extract_stego_var.get().strip()).exists():
                diffs, _ = analyze_raster_kz(self.extract_stego_var.get().strip(), DEFAULT_P)
                arr = signed_heatmap(diffs)
                pixel_art = True
        except Exception:
            arr = None
        self.extract_preview.set_array(arr, pixel_art=pixel_art)

    # -------------------- analysis tab --------------------
    def _build_analysis_tab(self) -> None:
        tab = self.tab_analysis
        tab.columnconfigure(0, weight=2)
        tab.columnconfigure(1, weight=3)
        tab.rowconfigure(1, weight=1)
        tab.rowconfigure(2, weight=1)

        controls = ttk.LabelFrame(tab, text="Параметры анализа")
        controls.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        controls.columnconfigure(1, weight=1)

        self.analysis_container_var = tk.StringVar()
        self.analysis_stego_var = tk.StringVar()
        self.analysis_key_var = tk.StringVar()
        self.analysis_p_var = tk.DoubleVar(value=DEFAULT_P)
        self.analysis_preview_mode = tk.StringVar(value="Стегоконтейнер")

        self._add_path_row(controls, 0, "Контейнер (опц.):", self.analysis_container_var,
                           lambda: self._browse_open(self.analysis_container_var, FILE_TYPES, "Выберите исходный контейнер"))
        self._add_path_row(controls, 1, "Стегоконтейнер:", self.analysis_stego_var,
                           lambda: self._browse_open(self.analysis_stego_var, FILE_TYPES, "Выберите стегоконтейнер"))
        ttk.Label(controls, text="Стегоключ (опц.):").grid(row=2, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.analysis_key_var).grid(row=2, column=1, columnspan=2, sticky="ew", padx=6, pady=6)
        ttk.Label(controls, text="Порог P:").grid(row=2, column=3, sticky="w", padx=6, pady=6)
        ttk.Spinbox(controls, from_=1, to=255, increment=1, textvariable=self.analysis_p_var, width=8).grid(row=2, column=4, sticky="w", padx=6, pady=6)
        ttk.Button(controls, text="Анализировать", command=self._run_analysis).grid(row=2, column=6, sticky="ew", padx=6, pady=6)

        stats_row = ttk.Frame(tab)
        stats_row.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        for i in range(3):
            stats_row.columnconfigure(i, weight=1)

        self.analysis_metrics_stats = CopyableTextFrame(stats_row, "Метрики контейнер ↔ стегоконтейнер", height=14)
        self.analysis_container_stats = CopyableTextFrame(stats_row, "KZ-статистика контейнера", height=14)
        self.analysis_stego_stats = CopyableTextFrame(stats_row, "KZ-статистика стегоконтейнера", height=14)
        self.analysis_metrics_stats.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        self.analysis_container_stats.grid(row=0, column=1, sticky="nsew", padx=4)
        self.analysis_stego_stats.grid(row=0, column=2, sticky="nsew", padx=(4, 0))

        journal_frame = ttk.LabelFrame(tab, text="Журнал")
        journal_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        self.analysis_log = ScrolledText(journal_frame, wrap="word", font=("Consolas", 10))
        self.analysis_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.analysis_log.configure(state="disabled")

        preview_frame = ttk.LabelFrame(tab, text="Просмотр")
        preview_frame.grid(row=1, column=1, rowspan=2, sticky="nsew", padx=6, pady=6)
        preview_frame.rowconfigure(1, weight=1)
        preview_frame.columnconfigure(0, weight=1)
        mode_bar = ttk.Frame(preview_frame)
        mode_bar.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ttk.Label(mode_bar, text="Режим:").pack(side="left")
        analysis_modes = [
            "Контейнер",
            "Стегоконтейнер",
            "Разность",
            "DCT контейнера (Δ)",
            "DCT стегоконтейнера (Δ)",
            "Извлечённые блоки по ключу",
        ]
        self.analysis_mode_combo = ttk.Combobox(mode_bar, state="readonly", values=analysis_modes, textvariable=self.analysis_preview_mode)
        self.analysis_mode_combo.pack(side="left", padx=8)
        self.analysis_mode_combo.bind("<<ComboboxSelected>>", lambda e: self._update_analysis_preview())
        self.analysis_preview = PreviewCanvas(preview_frame)
        self.analysis_preview.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

    def _run_analysis(self) -> None:
        self._reset_log(self.analysis_log)
        cp = self.analysis_container_var.get().strip()
        sp = self.analysis_stego_var.get().strip()
        key = self.analysis_key_var.get()
        p = float(self.analysis_p_var.get())
        if not sp:
            messagebox.showerror("Ошибка", "Выберите стегоконтейнер для анализа.")
            return
        try:
            self.analysis_stego_array = load_raster_rgb(sp)
            self.analysis_stego_diffs, stego_stats = analyze_raster_kz(sp, p)
            self.analysis_stego_stats.set_dict(stego_stats)
            self._log(self.analysis_log, "Анализ стегоконтейнера выполнен успешно.")
            self._log(self.analysis_log, self._dict_to_pretty_json(stego_stats))

            if cp and Path(cp).exists():
                self.analysis_container_array = load_raster_rgb(cp)
                self.analysis_container_diffs, container_stats = analyze_raster_kz(cp, p)
                self.analysis_container_stats.set_dict(container_stats)
                self._log(self.analysis_log, self._dict_to_pretty_json(container_stats))
                try:
                    metrics = metrics_to_strings(compute_image_metrics(self.analysis_container_array, self.analysis_stego_array))
                    self.analysis_metrics_stats.set_dict(metrics)
                    self._log(self.analysis_log, self._dict_to_pretty_json(metrics))
                except MetricsError as exc:
                    self.analysis_metrics_stats.set_text(str(exc))
            else:
                self.analysis_container_array = None
                self.analysis_container_diffs = None
                self.analysis_container_stats.set_text("—")
                self.analysis_metrics_stats.set_text("Для расчёта метрик выберите также исходный контейнер.")

            if key:
                try:
                    temp_out = Path(sp).with_suffix(".analysis.tmp")
                    result = extract_file(sp, temp_out, key)
                    temp_out.unlink(missing_ok=True)
                    info = get_extraction_stats(result)
                    self._log(self.analysis_log, "Проверка извлечения по ключу:")
                    self._log(self.analysis_log, self._dict_to_pretty_json(info))
                    self.analysis_extracted_blocks = result.used_block_indices
                except Exception as exc:
                    self.analysis_extracted_blocks = None
                    self._log(self.analysis_log, f"Проверка извлечения по ключу не удалась: {exc}")
            else:
                self.analysis_extracted_blocks = None

            self._update_analysis_preview()
        except Exception as exc:
            messagebox.showerror("Ошибка анализа", str(exc))
            self._log(self.analysis_log, f"Ошибка: {exc}")

    def _update_analysis_preview(self) -> None:
        mode = self.analysis_preview_mode.get()
        arr = None
        pixel_art = False
        try:
            if mode == "Контейнер":
                arr = self.analysis_container_array
            elif mode == "Стегоконтейнер":
                arr = self.analysis_stego_array
            elif mode == "Разность" and self.analysis_container_array is not None and self.analysis_stego_array is not None:
                arr = difference_image(self.analysis_container_array, self.analysis_stego_array, amplify=24)
            elif mode == "DCT контейнера (Δ)" and self.analysis_container_diffs is not None:
                arr = signed_heatmap(self.analysis_container_diffs)
                pixel_art = True
            elif mode == "DCT стегоконтейнера (Δ)" and self.analysis_stego_diffs is not None:
                arr = signed_heatmap(self.analysis_stego_diffs)
                pixel_art = True
            elif mode == "Извлечённые блоки по ключу" and self.analysis_stego_array is not None and getattr(self, 'analysis_extracted_blocks', None) is not None:
                mask = block_indices_to_mask(self.analysis_extracted_blocks, self.analysis_stego_array.shape)
                arr = overlay_mask(self.analysis_stego_array, mask, color=(255, 160, 0), alpha=0.55)
        except Exception:
            arr = None
        self.analysis_preview.set_array(arr, pixel_art=pixel_art)


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
