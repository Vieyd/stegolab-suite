from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Dict, Optional

import numpy as np

from .image_utils import (
    block_indices_to_mask,
    combined_overlay,
    make_tk_image,
    overlay_mask,
    signed_heatmap,
)
from .core import (
    DEFAULT_P,
    StegoError,
    analyze_raster_kz,
    embed_file,
    extract_file,
    get_embedding_stats,
    get_extraction_stats,
    get_message_stats,
    get_raster_stats,
    load_raster_rgb,
    try_extract_preview,
)

RASTER_FILE_TYPES = [
    ("Растровые изображения", "*.jpg *.jpeg *.bmp *.png *.tif *.tiff"),
    ("JPEG-контейнеры", "*.jpg *.jpeg"),
    ("Все файлы", "*.*"),
]
JPEG_FILE_TYPES = [
    ("JPEG-контейнеры", "*.jpg *.jpeg"),
    ("Растровые изображения", "*.jpg *.jpeg *.bmp *.png *.tif *.tiff"),
    ("Все файлы", "*.*"),
]
SAVE_JPEG_TYPES = [
    ("JPEG", "*.jpg *.jpeg"),
    ("Все файлы", "*.*"),
]
SAVE_ALL_TYPES = [
    ("Все файлы", "*.*"),
    ("BIN", "*.bin"),
    ("TXT", "*.txt"),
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
        self.set_text("\n".join(f"{k}: {v}" for k, v in data.items()) if data else "—")

    def copy_all(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.text.get("1.0", "end-1c"))


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("StegoLab Suite - JPEG Koch-Zhao Steganography")
        self.geometry("1580x940")
        self.minsize(1280, 800)
        self._setup_style()
        self._build_ui()
        self._init_state()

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

    def _init_state(self) -> None:
        self.embed_container_array = None
        self.embed_stego_array = None
        self.embed_used_blocks = None
        self.embed_changed_blocks = None
        self.embed_stego_path = None

        self.extract_container_array = None
        self.extract_used_blocks = None

        self.analysis_container_array = None
        self.analysis_diffs = None
        self.analysis_strong_mask_blocks = None
        self.analysis_preview_extract = None

    def _build_ui(self) -> None:
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)
        self.tab_embed = ttk.Frame(nb)
        self.tab_extract = ttk.Frame(nb)
        self.tab_analysis = ttk.Frame(nb)
        nb.add(self.tab_embed, text="Встраивание")
        nb.add(self.tab_extract, text="Извлечение")
        nb.add(self.tab_analysis, text="Анализ и стеганоанализ")
        self._build_embed_tab()
        self._build_extract_tab()
        self._build_analysis_tab()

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

    def _add_path_row(self, parent, row: int, label: str, var: tk.StringVar, button_cmd) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(parent, textvariable=var).grid(row=row, column=1, columnspan=4, sticky="ew", padx=6, pady=6)
        ttk.Button(parent, text="...", width=4, command=button_cmd).grid(row=row, column=5, sticky="ew", padx=6, pady=6)

    # ---------- Embed ----------
    def _build_embed_tab(self) -> None:
        tab = self.tab_embed
        tab.columnconfigure(0, weight=2)
        tab.columnconfigure(1, weight=3)
        tab.rowconfigure(1, weight=1)
        tab.rowconfigure(2, weight=1)

        controls = ttk.LabelFrame(tab, text="Параметры встраивания")
        controls.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        controls.columnconfigure(1, weight=1)

        self.embed_message_var = tk.StringVar()
        self.embed_container_var = tk.StringVar()
        self.embed_output_var = tk.StringVar()
        self.embed_key_var = tk.StringVar()
        self.embed_p_var = tk.DoubleVar(value=DEFAULT_P)
        self.embed_preview_mode = tk.StringVar(value="Контейнер")

        self._add_path_row(controls, 0, "Сообщение:", self.embed_message_var,
                           lambda: self._browse_open(self.embed_message_var, [("Все файлы", "*.*")], "Выберите сообщение"))
        self._add_path_row(controls, 1, "Контейнер:", self.embed_container_var,
                           lambda: self._browse_open(self.embed_container_var, RASTER_FILE_TYPES, "Выберите контейнер"))
        self._add_path_row(controls, 2, "Сохранить JPEG как:", self.embed_output_var,
                           lambda: self._browse_save(self.embed_output_var, SAVE_JPEG_TYPES, "Сохранить JPEG-стегоконтейнер", ".jpg"))
        ttk.Label(controls, text="Стегоключ:").grid(row=3, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.embed_key_var).grid(row=3, column=1, sticky="ew", padx=6, pady=6)
        ttk.Label(controls, text="Порог P:").grid(row=3, column=2, sticky="w", padx=6, pady=6)
        ttk.Spinbox(controls, from_=1, to=255, increment=1, textvariable=self.embed_p_var, width=8).grid(row=3, column=3, sticky="w", padx=6, pady=6)
        ttk.Button(controls, text="Обновить", command=self._refresh_embed_info).grid(row=3, column=4, sticky="ew", padx=6, pady=6)
        ttk.Button(controls, text="Встроить", command=self._embed_message).grid(row=3, column=5, sticky="ew", padx=6, pady=6)

        left = ttk.Frame(tab)
        left.grid(row=1, column=0, rowspan=2, sticky="nsew", padx=6, pady=6)
        left.columnconfigure(0, weight=1)
        left.rowconfigure(0, weight=2)
        left.rowconfigure(1, weight=1)

        stats_row = ttk.Frame(left)
        stats_row.grid(row=0, column=0, sticky="nsew")
        for i in range(3):
            stats_row.columnconfigure(i, weight=1)
        stats_row.rowconfigure(0, weight=1)
        self.embed_msg_stats = CopyableTextFrame(stats_row, "Сообщение", height=14)
        self.embed_container_stats = CopyableTextFrame(stats_row, "Контейнер", height=14)
        self.embed_stego_stats = CopyableTextFrame(stats_row, "Стегоконтейнер", height=14)
        self.embed_msg_stats.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        self.embed_container_stats.grid(row=0, column=1, sticky="nsew", padx=4)
        self.embed_stego_stats.grid(row=0, column=2, sticky="nsew", padx=(4, 0))

        journal_frame = ttk.LabelFrame(left, text="Журнал")
        journal_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        self.embed_log = ScrolledText(journal_frame, wrap="word", font=("Consolas", 10))
        self.embed_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.embed_log.configure(state="disabled")

        preview_box = ttk.LabelFrame(tab, text="Просмотр")
        preview_box.grid(row=1, column=1, rowspan=2, sticky="nsew", padx=6, pady=6)
        preview_box.columnconfigure(0, weight=1)
        preview_box.rowconfigure(1, weight=1)
        top = ttk.Frame(preview_box)
        top.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ttk.Label(top, text="Режим:").pack(side="left")
        ttk.Combobox(
            top,
            textvariable=self.embed_preview_mode,
            state="readonly",
            values=["Контейнер", "Стегоконтейнер", "Использованные блоки", "Изменённые блоки", "Карта Δ (stego)", "Совмещённая карта"],
            width=28,
        ).pack(side="left", padx=6)
        ttk.Button(top, text="Обновить", command=self._update_embed_preview).pack(side="left", padx=6)
        self.embed_preview = PreviewCanvas(preview_box)
        self.embed_preview.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        self.embed_message_var.trace_add("write", lambda *_: self._refresh_embed_info())
        self.embed_container_var.trace_add("write", lambda *_: self._refresh_embed_info())

    def _refresh_embed_info(self) -> None:
        self.embed_msg_stats.set_text("—")
        self.embed_container_stats.set_text("—")
        self.embed_stego_stats.set_text("—")
        self.embed_container_array = None
        self.embed_stego_array = None
        self.embed_used_blocks = None
        self.embed_changed_blocks = None
        self.embed_stego_path = None

        msg = self.embed_message_var.get().strip()
        con = self.embed_container_var.get().strip()
        if msg:
            try:
                self.embed_msg_stats.set_dict(get_message_stats(msg))
            except Exception as exc:
                self.embed_msg_stats.set_dict({"Ошибка": str(exc)})
        if con:
            try:
                self.embed_container_array = load_raster_rgb(con)
                self.embed_container_stats.set_dict(get_raster_stats(con))
            except Exception as exc:
                self.embed_container_stats.set_dict({"Ошибка": str(exc)})
        self._update_embed_preview()

    def _embed_message(self) -> None:
        self._reset_log(self.embed_log)
        msg = self.embed_message_var.get().strip()
        con = self.embed_container_var.get().strip()
        out = self.embed_output_var.get().strip()
        key = self.embed_key_var.get().strip()
        if not msg or not con or not out or not key:
            messagebox.showerror("Ошибка", "Укажите сообщение, контейнер, путь сохранения JPEG и стегоключ.")
            return
        try:
            result = embed_file(msg, con, out, key, float(self.embed_p_var.get()))
            self.embed_container_array = load_raster_rgb(con)
            self.embed_stego_array = load_raster_rgb(out)
            self.embed_used_blocks = result.used_block_indices
            self.embed_changed_blocks = result.changed_block_indices
            self.embed_stego_path = out
            self.embed_msg_stats.set_dict(get_message_stats(msg))
            self.embed_container_stats.set_dict(get_raster_stats(con))
            stego_stats = get_embedding_stats(result)
            stego_stats.update(get_raster_stats(out))
            self.embed_stego_stats.set_dict(stego_stats)
            self._log(self.embed_log, "Встраивание выполнено успешно.")
            for frame in (self.embed_msg_stats, self.embed_container_stats, self.embed_stego_stats):
                content = frame.text.get("1.0", "end-1c").strip()
                if content and content != "—":
                    self._log(self.embed_log, content)
                    self._log(self.embed_log, "")
            self._update_embed_preview()
        except Exception as exc:
            messagebox.showerror("Ошибка встраивания", str(exc))
            self._log(self.embed_log, f"Ошибка: {exc}")

    def _update_embed_preview(self) -> None:
        mode = self.embed_preview_mode.get()
        if mode == "Контейнер":
            self.embed_preview.set_array(self.embed_container_array)
            return
        if mode == "Стегоконтейнер":
            self.embed_preview.set_array(self.embed_stego_array or self.embed_container_array)
            return
        base = self.embed_stego_array if self.embed_stego_array is not None else self.embed_container_array
        if base is None:
            self.embed_preview.set_array(None)
            return
        if mode == "Использованные блоки":
            if self.embed_used_blocks is None:
                self.embed_preview.set_array(base)
                return
            used_mask = block_indices_to_mask(self.embed_used_blocks, base.shape)
            self.embed_preview.set_array(overlay_mask(base, used_mask, color=(255, 160, 0), alpha=0.35))
            return
        if mode == "Изменённые блоки":
            if self.embed_changed_blocks is None:
                self.embed_preview.set_array(base)
                return
            changed_mask = block_indices_to_mask(self.embed_changed_blocks, base.shape)
            self.embed_preview.set_array(overlay_mask(base, changed_mask, color=(255, 64, 64), alpha=0.45))
            return
        if self.embed_stego_path is None:
            self.embed_preview.set_array(base)
            return
        try:
            diffs, strong_blocks, _ = analyze_raster_kz(self.embed_stego_path, float(self.embed_p_var.get()))
            if mode == "Карта Δ (stego)":
                self.embed_preview.set_array(signed_heatmap(diffs), pixel_art=True)
            else:
                strong_mask = np.kron(strong_blocks.astype(np.uint8), np.ones((8, 8), dtype=np.uint8)).astype(bool)
                used_mask = block_indices_to_mask(self.embed_used_blocks if self.embed_used_blocks is not None else [], base.shape)
                self.embed_preview.set_array(combined_overlay(base, used_mask=used_mask, strong_mask=strong_mask))
        except Exception:
            self.embed_preview.set_array(base)

    # ---------- Extract ----------
    def _build_extract_tab(self) -> None:
        tab = self.tab_extract
        tab.columnconfigure(0, weight=2)
        tab.columnconfigure(1, weight=3)
        tab.rowconfigure(1, weight=1)
        tab.rowconfigure(2, weight=1)

        controls = ttk.LabelFrame(tab, text="Параметры извлечения")
        controls.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=6)
        controls.columnconfigure(1, weight=1)

        self.extract_container_var = tk.StringVar()
        self.extract_output_var = tk.StringVar()
        self.extract_key_var = tk.StringVar()
        self.extract_p_var = tk.DoubleVar(value=DEFAULT_P)
        self.extract_preview_mode = tk.StringVar(value="JPEG-контейнер")

        self._add_path_row(controls, 0, "JPEG-контейнер:", self.extract_container_var,
                           lambda: self._browse_open(self.extract_container_var, JPEG_FILE_TYPES, "Выберите JPEG-контейнер"))
        self._add_path_row(controls, 1, "Сохранить сообщение как:", self.extract_output_var,
                           lambda: self._browse_save(self.extract_output_var, SAVE_ALL_TYPES, "Сохранить извлечённое сообщение", ".bin"))
        ttk.Label(controls, text="Стегоключ:").grid(row=2, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.extract_key_var).grid(row=2, column=1, sticky="ew", padx=6, pady=6)
        ttk.Label(controls, text="Порог P:").grid(row=2, column=2, sticky="w", padx=6, pady=6)
        ttk.Spinbox(controls, from_=1, to=255, increment=1, textvariable=self.extract_p_var, width=8).grid(row=2, column=3, sticky="w", padx=6, pady=6)
        ttk.Button(controls, text="Анализ JPEG", command=self._refresh_extract_info).grid(row=2, column=4, sticky="ew", padx=6, pady=6)
        ttk.Button(controls, text="Извлечь", command=self._extract_message).grid(row=2, column=5, sticky="ew", padx=6, pady=6)

        info_frame = CopyableTextFrame(tab, "Информация об извлечении", height=15)
        info_frame.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        self.extract_info_frame = info_frame

        journal_frame = ttk.LabelFrame(tab, text="Журнал")
        journal_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        self.extract_log = ScrolledText(journal_frame, wrap="word", font=("Consolas", 10))
        self.extract_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.extract_log.configure(state="disabled")

        preview_box = ttk.LabelFrame(tab, text="Просмотр")
        preview_box.grid(row=1, column=1, rowspan=2, sticky="nsew", padx=6, pady=6)
        preview_box.columnconfigure(0, weight=1)
        preview_box.rowconfigure(1, weight=1)
        top = ttk.Frame(preview_box)
        top.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ttk.Label(top, text="Режим:").pack(side="left")
        ttk.Combobox(
            top,
            textvariable=self.extract_preview_mode,
            state="readonly",
            values=["JPEG-контейнер", "Использованные блоки", "Карта Δ", "Сильные блоки", "Совмещённая карта"],
            width=28,
        ).pack(side="left", padx=6)
        ttk.Button(top, text="Обновить", command=self._update_extract_preview).pack(side="left", padx=6)
        self.extract_preview = PreviewCanvas(preview_box)
        self.extract_preview.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        self.extract_container_var.trace_add("write", lambda *_: self._refresh_extract_info())

    def _refresh_extract_info(self) -> None:
        path = self.extract_container_var.get().strip()
        self.extract_info_frame.set_text("—")
        self.extract_container_array = None
        self.extract_used_blocks = None
        if not path:
            self._update_extract_preview()
            return
        try:
            self.extract_container_array = load_raster_rgb(path)
            info = get_raster_stats(path)
            preview_result, error = try_extract_preview(path, self.extract_key_var.get().strip()) if self.extract_key_var.get().strip() else (None, None)
            merged = dict(info)
            if preview_result is not None:
                self.extract_used_blocks = preview_result.used_block_indices
                merged.update({
                    "Пробное извлечение": "успешно",
                    "Предполагаемый размер сообщения (байт)": str(preview_result.message_size_bytes),
                    "Предполагаемо использовано блоков": str(len(preview_result.used_block_indices)),
                    "CRC32 пробного извлечения": f"0x{preview_result.extracted_crc32:08X}",
                })
            elif error and self.extract_key_var.get().strip():
                merged["Пробное извлечение"] = f"ошибка: {error}"
            self.extract_info_frame.set_dict(merged)
        except Exception as exc:
            self.extract_info_frame.set_dict({"Ошибка": str(exc)})
        self._update_extract_preview()

    def _extract_message(self) -> None:
        self._reset_log(self.extract_log)
        container = self.extract_container_var.get().strip()
        output = self.extract_output_var.get().strip()
        key = self.extract_key_var.get().strip()
        if not container or not output or not key:
            messagebox.showerror("Ошибка", "Укажите JPEG-контейнер, путь сохранения и стегоключ.")
            return
        try:
            result = extract_file(container, output, key)
            info = get_extraction_stats(result, output)
            file_info = get_message_stats(output)
            merged = dict(info)
            merged.update(file_info)
            self.extract_info_frame.set_dict(merged)
            self.extract_container_array = load_raster_rgb(container)
            self.extract_used_blocks = result.used_block_indices
            self._log(self.extract_log, "Извлечение выполнено успешно.")
            for k, v in merged.items():
                self._log(self.extract_log, f"{k}: {v}")
            self._update_extract_preview()
        except Exception as exc:
            messagebox.showerror("Ошибка извлечения", str(exc))
            self._log(self.extract_log, f"Ошибка: {exc}")

    def _update_extract_preview(self) -> None:
        mode = self.extract_preview_mode.get()
        arr = self.extract_container_array
        if arr is None:
            self.extract_preview.set_array(None)
            return
        if mode == "JPEG-контейнер":
            self.extract_preview.set_array(arr)
            return
        if mode == "Использованные блоки":
            if self.extract_used_blocks is None:
                self.extract_preview.set_array(arr)
                return
            used_mask = block_indices_to_mask(self.extract_used_blocks, arr.shape)
            self.extract_preview.set_array(overlay_mask(arr, used_mask, color=(255, 160, 0), alpha=0.35))
            return
        try:
            diffs, strong_blocks, _ = analyze_raster_kz(self.extract_container_var.get().strip(), float(self.extract_p_var.get()))
            if mode == "Карта Δ":
                self.extract_preview.set_array(signed_heatmap(diffs), pixel_art=True)
            elif mode == "Сильные блоки":
                strong_mask = np.kron(strong_blocks.astype(np.uint8), np.ones((8, 8), dtype=np.uint8)).astype(bool)
                self.extract_preview.set_array(overlay_mask(arr, strong_mask, color=(255, 64, 64), alpha=0.45))
            else:
                strong_mask = np.kron(strong_blocks.astype(np.uint8), np.ones((8, 8), dtype=np.uint8)).astype(bool)
                used_mask = block_indices_to_mask(self.extract_used_blocks if self.extract_used_blocks is not None else [], arr.shape)
                self.extract_preview.set_array(combined_overlay(arr, used_mask=used_mask, strong_mask=strong_mask))
        except Exception:
            self.extract_preview.set_array(arr)

    # ---------- Analysis ----------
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
        self.analysis_key_var = tk.StringVar()
        self.analysis_p_var = tk.DoubleVar(value=DEFAULT_P)
        self.analysis_preview_mode = tk.StringVar(value="Карта Δ")

        self._add_path_row(controls, 0, "JPEG-контейнер:", self.analysis_container_var,
                           lambda: self._browse_open(self.analysis_container_var, JPEG_FILE_TYPES, "Выберите JPEG-контейнер для анализа"))
        ttk.Label(controls, text="Стегоключ:").grid(row=1, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.analysis_key_var).grid(row=1, column=1, sticky="ew", padx=6, pady=6)
        ttk.Label(controls, text="Порог P:").grid(row=1, column=2, sticky="w", padx=6, pady=6)
        ttk.Spinbox(controls, from_=1, to=255, increment=1, textvariable=self.analysis_p_var, width=8).grid(row=1, column=3, sticky="w", padx=6, pady=6)
        ttk.Button(controls, text="Анализировать", command=self._analyze_container).grid(row=1, column=5, sticky="ew", padx=6, pady=6)

        stats_row = ttk.Frame(tab)
        stats_row.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        for i in range(3):
            stats_row.columnconfigure(i, weight=1)
        stats_row.rowconfigure(0, weight=1)

        self.analysis_container_stats = CopyableTextFrame(stats_row, "JPEG-контейнер", height=14)
        self.analysis_kz_stats = CopyableTextFrame(stats_row, "Koch–Zhao статистика", height=14)
        self.analysis_extract_stats = CopyableTextFrame(stats_row, "Пробное декодирование", height=14)
        self.analysis_container_stats.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        self.analysis_kz_stats.grid(row=0, column=1, sticky="nsew", padx=4)
        self.analysis_extract_stats.grid(row=0, column=2, sticky="nsew", padx=(4, 0))

        journal_frame = ttk.LabelFrame(tab, text="Журнал")
        journal_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        self.analysis_log = ScrolledText(journal_frame, wrap="word", font=("Consolas", 10))
        self.analysis_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.analysis_log.configure(state="disabled")

        preview_box = ttk.LabelFrame(tab, text="Просмотр")
        preview_box.grid(row=1, column=1, rowspan=2, sticky="nsew", padx=6, pady=6)
        preview_box.columnconfigure(0, weight=1)
        preview_box.rowconfigure(1, weight=1)
        top = ttk.Frame(preview_box)
        top.grid(row=0, column=0, sticky="ew", padx=6, pady=6)
        ttk.Label(top, text="Режим:").pack(side="left")
        ttk.Combobox(
            top,
            textvariable=self.analysis_preview_mode,
            state="readonly",
            values=["JPEG-контейнер", "Карта Δ", "Сильные блоки", "Использованные блоки", "Совмещённая карта"],
            width=28,
        ).pack(side="left", padx=6)
        ttk.Button(top, text="Обновить", command=self._update_analysis_preview).pack(side="left", padx=6)
        self.analysis_preview = PreviewCanvas(preview_box)
        self.analysis_preview.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)

        self.analysis_container_var.trace_add("write", lambda *_: self._analyze_container(auto=True))

    def _analyze_container(self, auto: bool = False) -> None:
        if not auto:
            self._reset_log(self.analysis_log)
        path = self.analysis_container_var.get().strip()
        self.analysis_container_stats.set_text("—")
        self.analysis_kz_stats.set_text("—")
        self.analysis_extract_stats.set_text("—")
        self.analysis_container_array = None
        self.analysis_diffs = None
        self.analysis_strong_mask_blocks = None
        self.analysis_preview_extract = None
        if not path:
            self._update_analysis_preview()
            return
        try:
            self.analysis_container_array = load_raster_rgb(path)
            self.analysis_container_stats.set_dict(get_raster_stats(path))
            diffs, strong_blocks, kz_stats = analyze_raster_kz(path, float(self.analysis_p_var.get()))
            self.analysis_diffs = diffs
            self.analysis_strong_mask_blocks = strong_blocks
            self.analysis_kz_stats.set_dict(kz_stats)
            key = self.analysis_key_var.get().strip()
            if key:
                result, error = try_extract_preview(path, key)
                if result is not None:
                    self.analysis_preview_extract = result
                    self.analysis_extract_stats.set_dict({
                        "Пробное декодирование": "успешно",
                        "Размер сообщения (байт)": str(result.message_size_bytes),
                        "Извлечено бит": str(result.total_bits),
                        "Использовано блоков": str(len(result.used_block_indices)),
                        "CRC32": f"0x{result.extracted_crc32:08X}",
                    })
                else:
                    self.analysis_extract_stats.set_dict({"Пробное декодирование": f"ошибка: {error}"})
            if not auto:
                self._log(self.analysis_log, "Анализ JPEG-контейнера выполнен успешно.")
                for frame in (self.analysis_container_stats, self.analysis_kz_stats, self.analysis_extract_stats):
                    content = frame.text.get("1.0", "end-1c").strip()
                    if content and content != "—":
                        self._log(self.analysis_log, content)
                        self._log(self.analysis_log, "")
        except Exception as exc:
            if not auto:
                messagebox.showerror("Ошибка анализа", str(exc))
                self._log(self.analysis_log, f"Ошибка: {exc}")
            else:
                self.analysis_container_stats.set_dict({"Ошибка": str(exc)})
        self._update_analysis_preview()

    def _update_analysis_preview(self) -> None:
        mode = self.analysis_preview_mode.get()
        arr = self.analysis_container_array
        if arr is None:
            self.analysis_preview.set_array(None)
            return
        if mode == "JPEG-контейнер":
            self.analysis_preview.set_array(arr)
            return
        if mode == "Карта Δ":
            if self.analysis_diffs is None:
                self.analysis_preview.set_array(arr)
            else:
                self.analysis_preview.set_array(signed_heatmap(self.analysis_diffs), pixel_art=True)
            return
        if mode == "Сильные блоки":
            if self.analysis_strong_mask_blocks is None:
                self.analysis_preview.set_array(arr)
            else:
                strong_mask = np.kron(self.analysis_strong_mask_blocks.astype(np.uint8), np.ones((8, 8), dtype=np.uint8)).astype(bool)
                self.analysis_preview.set_array(overlay_mask(arr, strong_mask, color=(255, 64, 64), alpha=0.45))
            return
        if mode == "Использованные блоки":
            if self.analysis_preview_extract is None:
                self.analysis_preview.set_array(arr)
            else:
                used_mask = block_indices_to_mask(self.analysis_preview_extract.used_block_indices, arr.shape)
                self.analysis_preview.set_array(overlay_mask(arr, used_mask, color=(255, 160, 0), alpha=0.35))
            return
        used_mask = None
        strong_mask = None
        if self.analysis_preview_extract is not None:
            used_mask = block_indices_to_mask(self.analysis_preview_extract.used_block_indices, arr.shape)
        if self.analysis_strong_mask_blocks is not None:
            strong_mask = np.kron(self.analysis_strong_mask_blocks.astype(np.uint8), np.ones((8, 8), dtype=np.uint8)).astype(bool)
        self.analysis_preview.set_array(combined_overlay(arr, used_mask=used_mask, strong_mask=strong_mask))


def main() -> None:
    app = App()
    app.mainloop()
