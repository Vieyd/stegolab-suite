from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, Optional

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import numpy as np

from .image_utils import (
    channel_indices_to_pixel_mask,
    difference_image,
    lsb_plane_image,
    make_tk_image,
    mask_to_rgb,
    overlay_mask,
)
from stego_lab.metrics.image_quality import MetricsError, compute_image_metrics, metrics_to_strings
from .core import (
    StegoError,
    embed_file,
    extract_bytes_from_array,
    extract_file,
    get_bmp_info,
    get_container_stats,
    get_message_stats,
    load_bmp_rgb,
    lsb_stats,
    read_file_bytes,
    sha256_bytes,
)


BG = "#121417"
SURFACE = "#1b1f24"
SURFACE_2 = "#242a31"
FG = "#e8eaed"
MUTED = "#9aa4af"
ACCENT = "#4f8cff"
ACCENT_2 = "#2c6bed"
BORDER = "#30363d"
ENTRY_BG = "#0f1115"


class CopyableText(tk.Text):
    def __init__(self, parent, *, wrap: str = "word", height: int = 10, font=None) -> None:
        super().__init__(
            parent,
            wrap=wrap,
            height=height,
            bg=SURFACE,
            fg=FG,
            insertbackground=FG,
            selectbackground=ACCENT_2,
            selectforeground=FG,
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=BORDER,
            highlightcolor=ACCENT,
            padx=8,
            pady=8,
            font=font,
        )
        self.menu = tk.Menu(self, tearoff=0, bg=SURFACE_2, fg=FG, activebackground=ACCENT_2, activeforeground=FG)
        self.menu.add_command(label="Копировать", command=self.copy_selection)
        self.menu.add_command(label="Выделить всё", command=self.select_all)
        self.menu.add_command(label="Копировать всё", command=self.copy_all)

        self.bind("<Button-3>", self._show_menu)
        self.bind("<Control-a>", self._on_ctrl_a)
        self.bind("<Control-A>", self._on_ctrl_a)
        self.bind("<Control-c>", self._on_ctrl_c)
        self.bind("<Control-C>", self._on_ctrl_c)

    def _show_menu(self, event) -> None:
        self.menu.tk_popup(event.x_root, event.y_root)

    def _on_ctrl_a(self, event):
        self.select_all()
        return "break"

    def _on_ctrl_c(self, event):
        self.copy_selection()
        return "break"

    def set_text(self, text: str) -> None:
        self.configure(state="normal")
        self.delete("1.0", "end")
        self.insert("1.0", text)
        self.configure(state="disabled")

    def append_text(self, text: str) -> None:
        self.configure(state="normal")
        self.insert("end", text)
        self.see("end")
        self.configure(state="disabled")

    def select_all(self) -> None:
        self.tag_add("sel", "1.0", "end-1c")
        self.mark_set("insert", "1.0")
        self.see("insert")

    def copy_selection(self) -> None:
        try:
            text = self.get("sel.first", "sel.last")
        except tk.TclError:
            text = self.get("1.0", "end-1c")
        self.clipboard_clear()
        self.clipboard_append(text)

    def copy_all(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.get("1.0", "end-1c"))


class KeyValueTable(ttk.Frame):
    def __init__(self, parent, height: int = 10) -> None:
        super().__init__(parent)
        toolbar = ttk.Frame(self)
        toolbar.grid(row=0, column=0, sticky="ew", padx=4, pady=(4, 0))
        ttk.Button(toolbar, text="Копировать всё", command=self.copy_all).pack(side="right")

        frame = ttk.Frame(self)
        frame.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)

        self.text = CopyableText(frame, wrap="none", height=height, font=("Consolas", 10))
        ybar = ttk.Scrollbar(frame, orient="vertical", command=self.text.yview)
        xbar = ttk.Scrollbar(frame, orient="horizontal", command=self.text.xview)
        self.text.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)

        self.text.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self._raw_text = ""

    def set_data(self, data: Dict[str, str]) -> None:
        if not data:
            self._raw_text = ""
            self.text.set_text("")
            return

        max_key = max(len(str(k)) for k in data.keys())
        lines = []
        for key, value in data.items():
            lines.append(f"{str(key):<{max_key}} : {value}")
        self._raw_text = "\n".join(lines)
        self.text.set_text(self._raw_text)

    def copy_all(self) -> None:
        self.text.copy_all()


class ImagePane(ttk.Frame):
    def __init__(self, parent, title: str) -> None:
        super().__init__(parent)
        self.label_title = ttk.Label(self, text=title)
        self.label_title.pack(anchor="w", padx=6, pady=(6, 2))

        self.container = tk.Frame(self, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        self.container.pack(fill="both", expand=True, padx=6, pady=6)

        self.image_label = tk.Label(
            self.container,
            text="Нет изображения",
            anchor="center",
            bg=SURFACE,
            fg=FG,
        )
        self.image_label.place(relx=0.5, rely=0.5, anchor="center")

        self.source_array: Optional[np.ndarray] = None
        self.caption: Optional[str] = None
        self.diagnostic = False
        self.photo = None

        self.container.bind("<Configure>", self._on_resize)

    def _on_resize(self, _event=None) -> None:
        if self.source_array is not None:
            self._render_image()

    def _render_image(self) -> None:
        if self.source_array is None:
            return
        w = max(120, self.container.winfo_width())
        h = max(120, self.container.winfo_height())
        self.photo = make_tk_image(
            self.source_array,
            max_size=(w, h),
            diagnostic=self.diagnostic,
            fill_factor=0.90,
        )
        self.image_label.configure(image=self.photo, text="")

    def set_image(self, array: np.ndarray, caption: Optional[str] = None, *, diagnostic: bool = False) -> None:
        self.source_array = array
        self.diagnostic = diagnostic
        if caption:
            self.label_title.configure(text=caption)
        self.after_idle(self._render_image)

    def set_text(self, text: str, caption: Optional[str] = None) -> None:
        self.source_array = None
        self.photo = None
        self.image_label.configure(image="", text=text)
        if caption:
            self.label_title.configure(text=caption)


class Lab2App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("StegoLab Suite - BMP LSB Steganography")
        self.geometry("1460x940")
        self.minsize(1220, 760)

        self._configure_dark_theme()
        self._init_state()
        self._build_ui()

    # -------------------- theme/state --------------------

    def _configure_dark_theme(self) -> None:
        self.configure(bg=BG)
        style = ttk.Style(self)
        style.theme_use("clam")

        style.configure(".", background=BG, foreground=FG, fieldbackground=ENTRY_BG)
        style.configure("TFrame", background=BG)
        style.configure("TLabelframe", background=BG, foreground=FG, bordercolor=BORDER)
        style.configure("TLabelframe.Label", background=BG, foreground=FG)
        style.configure("TLabel", background=BG, foreground=FG)
        style.configure(
            "TButton",
            background=ACCENT,
            foreground=FG,
            borderwidth=0,
            focusthickness=0,
            padding=(10, 6),
        )
        style.map("TButton", background=[("active", ACCENT_2), ("pressed", ACCENT_2)])
        style.configure("TEntry", fieldbackground=ENTRY_BG, foreground=FG, bordercolor=BORDER)
        style.configure("TCheckbutton", background=BG, foreground=FG)
        style.configure("TRadiobutton", background=BG, foreground=FG)
        style.configure("TNotebook", background=BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=SURFACE, foreground=FG, padding=(12, 8))
        style.map("TNotebook.Tab", background=[("selected", ACCENT), ("active", SURFACE_2)])
        style.configure("TScrollbar", background=SURFACE_2, troughcolor=BG)

    def _init_state(self) -> None:
        self.embed_container_arr: Optional[np.ndarray] = None
        self.embed_stego_arr: Optional[np.ndarray] = None
        self.embed_used_indices: Optional[np.ndarray] = None
        self.embed_changed_indices: Optional[np.ndarray] = None

        self.analysis_container_arr: Optional[np.ndarray] = None
        self.analysis_stego_arr: Optional[np.ndarray] = None

    # -------------------- build ui --------------------

    def _build_ui(self) -> None:
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=10, pady=10)

        self._build_embed_tab(notebook)
        self._build_extract_tab(notebook)
        self._build_analysis_tab(notebook)

    def _build_embed_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook)
        notebook.add(tab, text="Встраивание")

        self.embed_container_var = tk.StringVar()
        self.embed_message_var = tk.StringVar()
        self.embed_output_var = tk.StringVar()
        self.embed_key_var = tk.StringVar()

        controls = ttk.LabelFrame(tab, text="Файлы и параметры")
        controls.pack(fill="x", padx=6, pady=6)
        self._make_file_row(controls, 0, "BMP-контейнер:", self.embed_container_var, self._browse_embed_container)
        self._make_file_row(controls, 1, "Файл сообщения:", self.embed_message_var, self._browse_embed_message, all_files=True)
        self._make_save_row(controls, 2, "Стегоконтейнер (.bmp):", self.embed_output_var, self._save_embed_output, bmp_only=True)
        ttk.Label(controls, text="Стегоключ:").grid(row=3, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.embed_key_var).grid(row=3, column=1, sticky="ew", padx=6, pady=6)
        controls.grid_columnconfigure(1, weight=1)

        btns = ttk.Frame(tab)
        btns.pack(fill="x", padx=6, pady=(0, 6))
        ttk.Button(btns, text="Обновить статистику", command=self._refresh_embed_stats).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Встроить", command=self._do_embed).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Проверить извлечение", command=self._verify_embed_roundtrip).pack(side="left")

        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, padx=6, pady=6)
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)

        left = ttk.Frame(body)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(0, weight=1)
        left.grid_rowconfigure(1, weight=1)

        stats_frame = ttk.Frame(left)
        stats_frame.grid(row=0, column=0, sticky="nsew", pady=(0, 6))
        for i in range(3):
            stats_frame.grid_columnconfigure(i, weight=1)
        stats_frame.grid_rowconfigure(0, weight=1)

        lf_msg = ttk.LabelFrame(stats_frame, text="Статистика сообщения")
        lf_con = ttk.LabelFrame(stats_frame, text="Статистика контейнера")
        lf_stg = ttk.LabelFrame(stats_frame, text="Статистика стегоконтейнера")
        lf_msg.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        lf_con.grid(row=0, column=1, sticky="nsew", padx=(0, 6))
        lf_stg.grid(row=0, column=2, sticky="nsew")

        self.embed_msg_table = KeyValueTable(lf_msg, height=12)
        self.embed_msg_table.pack(fill="both", expand=True, padx=4, pady=4)
        self.embed_con_table = KeyValueTable(lf_con, height=12)
        self.embed_con_table.pack(fill="both", expand=True, padx=4, pady=4)
        self.embed_stego_table = KeyValueTable(lf_stg, height=12)
        self.embed_stego_table.pack(fill="both", expand=True, padx=4, pady=4)

        log_frame = ttk.LabelFrame(left, text="Журнал")
        log_frame.grid(row=1, column=0, sticky="nsew")
        self.embed_log = CopyableText(log_frame, height=12)
        self.embed_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.embed_log.configure(state="disabled")

        lf_prev = ttk.LabelFrame(body, text="Просмотр")
        lf_prev.grid(row=0, column=1, sticky="nsew")
        preview_notebook = ttk.Notebook(lf_prev)
        preview_notebook.pack(fill="both", expand=True, padx=6, pady=6)
        self.embed_preview_container = ImagePane(preview_notebook, "Контейнер")
        self.embed_preview_stego = ImagePane(preview_notebook, "Стегоконтейнер")
        self.embed_preview_used = ImagePane(preview_notebook, "Использованные позиции")
        self.embed_preview_changed = ImagePane(preview_notebook, "Измененные позиции")
        self.embed_preview_diff = ImagePane(preview_notebook, "Разность")
        self.embed_preview_mask = ImagePane(preview_notebook, "Маска использованных пикселей")
        preview_notebook.add(self.embed_preview_container, text="Контейнер")
        preview_notebook.add(self.embed_preview_stego, text="Stego")
        preview_notebook.add(self.embed_preview_used, text="Overlay used")
        preview_notebook.add(self.embed_preview_changed, text="Overlay changed")
        preview_notebook.add(self.embed_preview_diff, text="Diff")
        preview_notebook.add(self.embed_preview_mask, text="Mask")

    def _build_extract_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook)
        notebook.add(tab, text="Извлечение")

        self.extract_stego_var = tk.StringVar()
        self.extract_key_var = tk.StringVar()
        self.extract_output_var = tk.StringVar()

        controls = ttk.LabelFrame(tab, text="Файлы и параметры")
        controls.pack(fill="x", padx=6, pady=6)
        self._make_file_row(controls, 0, "Стегоконтейнер (.bmp):", self.extract_stego_var, self._browse_extract_stego)
        self._make_save_row(controls, 1, "Куда сохранить сообщение:", self.extract_output_var, self._save_extract_output, bmp_only=False)
        ttk.Label(controls, text="Стегоключ:").grid(row=2, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(controls, textvariable=self.extract_key_var).grid(row=2, column=1, sticky="ew", padx=6, pady=6)
        controls.grid_columnconfigure(1, weight=1)

        btns = ttk.Frame(tab)
        btns.pack(fill="x", padx=6, pady=(0, 6))
        ttk.Button(btns, text="Извлечь в файл", command=self._do_extract).pack(side="left", padx=(0, 8))
        ttk.Button(btns, text="Показать позиции", command=self._preview_extract_positions).pack(side="left")

        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, padx=6, pady=6)
        body.grid_columnconfigure(0, weight=2)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)

        left = ttk.Frame(body)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        left.grid_columnconfigure(0, weight=1)
        left.grid_rowconfigure(0, weight=1)
        left.grid_rowconfigure(1, weight=1)

        lf_info = ttk.LabelFrame(left, text="Информация об извлечении")
        lf_info.grid(row=0, column=0, sticky="nsew", pady=(0, 6))
        self.extract_info_table = KeyValueTable(lf_info, height=14)
        self.extract_info_table.pack(fill="both", expand=True, padx=4, pady=4)
        self.extract_info_table.set_data({"Состояние": "Выберите BMP и стегоключ"})

        log_frame = ttk.LabelFrame(left, text="Журнал")
        log_frame.grid(row=1, column=0, sticky="nsew")
        self.extract_log = CopyableText(log_frame, height=12)
        self.extract_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.extract_log.configure(state="disabled")

        lf_prev = ttk.LabelFrame(body, text="Просмотр")
        lf_prev.grid(row=0, column=1, sticky="nsew")
        self.extract_preview_note = ttk.Notebook(lf_prev)
        self.extract_preview_note.pack(fill="both", expand=True, padx=6, pady=6)
        self.extract_preview_stego = ImagePane(self.extract_preview_note, "Stego")
        self.extract_preview_used = ImagePane(self.extract_preview_note, "Позиции сообщения")
        self.extract_preview_mask = ImagePane(self.extract_preview_note, "Маска")
        self.extract_preview_note.add(self.extract_preview_stego, text="Stego")
        self.extract_preview_note.add(self.extract_preview_used, text="Overlay used")
        self.extract_preview_note.add(self.extract_preview_mask, text="Mask")

    def _build_analysis_tab(self, notebook: ttk.Notebook) -> None:
        tab = ttk.Frame(notebook)
        notebook.add(tab, text="Анализ и метрики")

        self.analysis_container_var = tk.StringVar()
        self.analysis_stego_var = tk.StringVar()

        controls = ttk.LabelFrame(tab, text="Файлы")
        controls.pack(fill="x", padx=6, pady=6)
        self._make_file_row(controls, 0, "Исходный контейнер (.bmp):", self.analysis_container_var, self._browse_analysis_container)
        self._make_file_row(controls, 1, "Стегоконтейнер (.bmp):", self.analysis_stego_var, self._browse_analysis_stego)
        controls.grid_columnconfigure(1, weight=1)

        btns = ttk.Frame(tab)
        btns.pack(fill="x", padx=6, pady=(0, 6))
        ttk.Button(btns, text="Выполнить анализ", command=self._do_analysis).pack(side="left")

        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, padx=6, pady=6)
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)
        body.grid_rowconfigure(1, weight=1)

        stats_frame = ttk.Frame(body)
        stats_frame.grid(row=0, column=0, columnspan=2, sticky="nsew", pady=(0, 6))
        for i in range(3):
            stats_frame.grid_columnconfigure(i, weight=1)
        stats_frame.grid_rowconfigure(0, weight=1)

        lf_metrics = ttk.LabelFrame(stats_frame, text="Метрики контейнер / стегоконтейнер")
        lf_lsb_c = ttk.LabelFrame(stats_frame, text="LSB-статистика контейнера")
        lf_lsb_s = ttk.LabelFrame(stats_frame, text="LSB-статистика стегоконтейнера")
        lf_metrics.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        lf_lsb_c.grid(row=0, column=1, sticky="nsew", padx=(0, 6))
        lf_lsb_s.grid(row=0, column=2, sticky="nsew")

        self.metrics_table = KeyValueTable(lf_metrics, height=12)
        self.metrics_table.pack(fill="both", expand=True, padx=4, pady=4)
        self.metrics_table.set_data({"Состояние": "Выберите 2 BMP-файла"})
        self.lsb_container_table = KeyValueTable(lf_lsb_c, height=12)
        self.lsb_container_table.pack(fill="both", expand=True, padx=4, pady=4)
        self.lsb_stego_table = KeyValueTable(lf_lsb_s, height=12)
        self.lsb_stego_table.pack(fill="both", expand=True, padx=4, pady=4)

        log_frame = ttk.LabelFrame(body, text="Журнал")
        log_frame.grid(row=1, column=0, sticky="nsew", padx=(0, 6))
        self.analysis_log = CopyableText(log_frame, height=12)
        self.analysis_log.pack(fill="both", expand=True, padx=6, pady=6)
        self.analysis_log.configure(state="disabled")

        lf_prev = ttk.LabelFrame(body, text="Просмотр")
        lf_prev.grid(row=1, column=1, sticky="nsew")
        prev_note = ttk.Notebook(lf_prev)
        prev_note.pack(fill="both", expand=True, padx=6, pady=6)
        self.analysis_preview_container = ImagePane(prev_note, "Контейнер")
        self.analysis_preview_stego = ImagePane(prev_note, "Stego")
        self.analysis_preview_diff = ImagePane(prev_note, "Разность")
        self.analysis_preview_lsb_c = ImagePane(prev_note, "LSB-контейнер")
        self.analysis_preview_lsb_s = ImagePane(prev_note, "LSB-stego")
        prev_note.add(self.analysis_preview_container, text="Контейнер")
        prev_note.add(self.analysis_preview_stego, text="Stego")
        prev_note.add(self.analysis_preview_diff, text="Diff")
        prev_note.add(self.analysis_preview_lsb_c, text="LSB container")
        prev_note.add(self.analysis_preview_lsb_s, text="LSB stego")

    # -------------------- controls helpers --------------------

    def _make_file_row(self, parent, row: int, label: str, var: tk.StringVar, command, all_files: bool = False) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(parent, textvariable=var).grid(row=row, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(parent, text="Выбрать…", command=command).grid(row=row, column=2, sticky="w", padx=6, pady=6)

    def _make_save_row(self, parent, row: int, label: str, var: tk.StringVar, command, bmp_only: bool) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(parent, textvariable=var).grid(row=row, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(parent, text="Сохранить как…", command=command).grid(row=row, column=2, sticky="w", padx=6, pady=6)

    def _bmp_filetypes(self):
        return [("BMP изображения", "*.bmp")]

    def _all_filetypes(self):
        return [("Все файлы", "*.*")]

    # -------------------- browse/save --------------------

    def _browse_embed_container(self) -> None:
        path = filedialog.askopenfilename(title="Выбор BMP-контейнера", filetypes=self._bmp_filetypes())
        if path:
            self.embed_container_var.set(path)
            self._refresh_embed_stats()

    def _browse_embed_message(self) -> None:
        path = filedialog.askopenfilename(title="Выбор файла сообщения", filetypes=self._all_filetypes())
        if path:
            self.embed_message_var.set(path)
            self._refresh_embed_stats()

    def _save_embed_output(self) -> None:
        path = filedialog.asksaveasfilename(title="Сохранить stego BMP", defaultextension=".bmp", filetypes=self._bmp_filetypes())
        if path:
            self.embed_output_var.set(path)

    def _browse_extract_stego(self) -> None:
        path = filedialog.askopenfilename(title="Выбор стегоконтейнера BMP", filetypes=self._bmp_filetypes())
        if path:
            self.extract_stego_var.set(path)
            self._preview_extract_positions()

    def _save_extract_output(self) -> None:
        path = filedialog.asksaveasfilename(title="Сохранить извлеченный файл", filetypes=self._all_filetypes())
        if path:
            self.extract_output_var.set(path)

    def _browse_analysis_container(self) -> None:
        path = filedialog.askopenfilename(title="Выбор исходного BMP", filetypes=self._bmp_filetypes())
        if path:
            self.analysis_container_var.set(path)

    def _browse_analysis_stego(self) -> None:
        path = filedialog.askopenfilename(title="Выбор стегоконтейнера BMP", filetypes=self._bmp_filetypes())
        if path:
            self.analysis_stego_var.set(path)

    # -------------------- util --------------------

    def _append_log(self, widget: CopyableText, text: str) -> None:
        widget.append_text(text + "\n")

    def _clear_log(self, widget: CopyableText) -> None:
        widget.set_text("")

    def _preview_text_from_bytes(self, data: bytes, limit: int = 1000) -> str:
        for enc in ("utf-8", "utf-8-sig", "cp1251", "latin-1"):
            try:
                text = data.decode(enc)
                if len(text) > limit:
                    text = text[:limit] + "\n...\n(обрезано)"
                return f"Текстовый предпросмотр ({enc}):\n{text}"
            except UnicodeDecodeError:
                continue
        return "Двоичный файл: текстовый предпросмотр недоступен."

    def _set_embed_stego_stats_placeholder(self) -> None:
        self.embed_stego_table.set_data({"Состояние": "Стегоконтейнер еще не создан"})
        self.embed_preview_stego.set_text("Нет стегоконтейнера")
        self.embed_preview_used.set_text("Нет данных")
        self.embed_preview_changed.set_text("Нет данных")
        self.embed_preview_diff.set_text("Нет данных")
        self.embed_preview_mask.set_text("Нет данных")

    # -------------------- embed tab --------------------

    def _refresh_embed_stats(self) -> None:
        container_path = self.embed_container_var.get().strip()
        message_path = self.embed_message_var.get().strip()
        key = self.embed_key_var.get()

        if message_path and Path(message_path).exists():
            try:
                msg_stats = get_message_stats(message_path)
                msg_bytes = len(read_file_bytes(message_path))
                self.embed_msg_table.set_data(msg_stats)
            except Exception as exc:
                self.embed_msg_table.set_data({"Ошибка": str(exc)})
                msg_bytes = 0
        else:
            self.embed_msg_table.set_data({"Состояние": "Выберите файл сообщения"})
            msg_bytes = 0

        if container_path and Path(container_path).exists():
            try:
                self.embed_container_arr = load_bmp_rgb(container_path)
                stats = get_container_stats(container_path)
                info = get_bmp_info(container_path)
                needed_bits = info.capacity_size_bits + 32 + msg_bytes * 8
                stats["Требуется бит для текущего сообщения"] = str(needed_bits) if msg_bytes else "—"
                if msg_bytes:
                    stats["Запас / нехватка (бит)"] = str(info.capacity_bits - needed_bits)
                stats["Ключ задан"] = "да" if key else "нет"
                self.embed_con_table.set_data(stats)
                self.embed_preview_container.set_image(self.embed_container_arr, "Исходный контейнер")
            except Exception as exc:
                self.embed_con_table.set_data({"Ошибка": str(exc)})
                self.embed_preview_container.set_text("Не удалось загрузить контейнер")
        else:
            self.embed_container_arr = None
            self.embed_con_table.set_data({"Состояние": "Выберите BMP-контейнер"})
            self.embed_preview_container.set_text("Нет изображения")

        if not self.embed_output_var.get().strip() or not Path(self.embed_output_var.get().strip()).exists():
            self._set_embed_stego_stats_placeholder()

    def _do_embed(self) -> None:
        self._clear_log(self.embed_log)
        container_path = self.embed_container_var.get().strip()
        message_path = self.embed_message_var.get().strip()
        output_path = self.embed_output_var.get().strip()
        key = self.embed_key_var.get()

        if not container_path or not message_path or not output_path:
            messagebox.showerror("Ошибка", "Выберите контейнер, сообщение и путь сохранения стегоконтейнера.")
            return
        if not key:
            messagebox.showwarning("Предупреждение", "Стегоключ пустой. Будет использован детерминированный пустой ключ.")

        try:
            result = embed_file(message_path, container_path, output_path, key)
            self.embed_stego_arr = result.stego_array
            self.embed_used_indices = result.used_channel_indices
            self.embed_changed_indices = result.changed_channel_indices

            used_mask = channel_indices_to_pixel_mask(result.used_channel_indices, result.stego_array.shape)
            changed_mask = channel_indices_to_pixel_mask(result.changed_channel_indices, result.stego_array.shape)

            self.embed_preview_stego.set_image(result.stego_array, "Стегоконтейнер")
            self.embed_preview_used.set_image(overlay_mask(result.stego_array, used_mask), "Использованные позиции", diagnostic=True)
            self.embed_preview_changed.set_image(overlay_mask(result.stego_array, changed_mask, color=(255, 170, 0)), "Измененные позиции", diagnostic=True)
            self.embed_preview_mask.set_image(mask_to_rgb(used_mask), "Маска использованных пикселей", diagnostic=True)
            if self.embed_container_arr is not None:
                self.embed_preview_diff.set_image(difference_image(self.embed_container_arr, result.stego_array), "Разность контейнер / stego", diagnostic=True)

            stego_lsb = lsb_stats(result.stego_array)
            embed_rate = result.total_bits / result.capacity_bits if result.capacity_bits else 0.0
            changed_pixels = int(np.count_nonzero(changed_mask))
            used_pixels = int(np.count_nonzero(used_mask))
            self.embed_stego_table.set_data(
                {
                    "Путь": output_path,
                    "Размер сообщения (байт)": str(result.message_size_bytes),
                    "Всего встроено бит": str(result.total_bits),
                    "Ёмкость контейнера (бит)": str(result.capacity_bits),
                    "Доля заполнения": f"{embed_rate:.6f}",
                    "Использовано пикселей": str(used_pixels),
                    "Изменено пикселей": str(changed_pixels),
                    "Изменено каналов RGB": str(int(result.changed_channel_indices.size)),
                    "Бит длины сообщения": str(result.capacity_size_bits),
                    "LSB нулей": str(stego_lsb["overall_zero_count"]),
                    "LSB единиц": str(stego_lsb["overall_one_count"]),
                    "Доля единиц LSB": f'{stego_lsb["overall_one_ratio"]:.6f}',
                }
            )

            self._append_log(self.embed_log, "Встраивание выполнено успешно.")
            self._append_log(
                self.embed_log,
                json.dumps(
                    {
                        "message_size_bytes": result.message_size_bytes,
                        "total_bits": result.total_bits,
                        "capacity_bits": result.capacity_bits,
                        "changed_channels": int(result.changed_channel_indices.size),
                        "output_path": output_path,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            )
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.embed_log, f"Ошибка: {exc}")

    def _verify_embed_roundtrip(self) -> None:
        output_path = self.embed_output_var.get().strip()
        message_path = self.embed_message_var.get().strip()
        key = self.embed_key_var.get()

        if not output_path or not Path(output_path).exists():
            messagebox.showerror("Ошибка", "Сначала создайте стегоконтейнер.")
            return
        if not message_path or not Path(message_path).exists():
            messagebox.showerror("Ошибка", "Не выбран исходный файл сообщения.")
            return

        try:
            original = read_file_bytes(message_path)
            extracted = extract_bytes_from_array(load_bmp_rgb(output_path), key)
            same = original == extracted.message_bytes
            original_hash = sha256_bytes(original)
            extracted_hash = sha256_bytes(extracted.message_bytes)
            self._append_log(self.embed_log, "\n=== Контрольная проверка извлечения ===")
            self._append_log(self.embed_log, f"Исходный SHA-256:    {original_hash}")
            self._append_log(self.embed_log, f"Извлеченный SHA-256: {extracted_hash}")
            self._append_log(self.embed_log, f"Совпадение побайтово: {'ДА' if same else 'НЕТ'}")
            self._append_log(self.embed_log, self._preview_text_from_bytes(extracted.message_bytes))
            if same:
                messagebox.showinfo("Проверка", "Извлеченное сообщение полностью совпадает с исходным.")
            else:
                messagebox.showwarning("Проверка", "Извлеченное сообщение не совпадает с исходным.")
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.embed_log, f"Ошибка проверки: {exc}")

    # -------------------- extract tab --------------------

    def _preview_extract_positions(self) -> None:
        stego_path = self.extract_stego_var.get().strip()
        key = self.extract_key_var.get()
        if not stego_path or not Path(stego_path).exists():
            return
        try:
            stego_arr = load_bmp_rgb(stego_path)
            result = extract_bytes_from_array(stego_arr, key)
            used_mask = channel_indices_to_pixel_mask(result.used_channel_indices, stego_arr.shape)
            self.extract_preview_stego.set_image(stego_arr, "Стегоконтейнер")
            self.extract_preview_used.set_image(overlay_mask(stego_arr, used_mask), "Позиции сообщения по ключу", diagnostic=True)
            self.extract_preview_mask.set_image(mask_to_rgb(used_mask), "Маска использованных пикселей", diagnostic=True)
            self.extract_info_table.set_data(
                {
                    "Размер сообщения (байт)": str(result.message_size_bytes),
                    "Всего извлекается бит": str(result.total_bits),
                    "Ёмкость контейнера (бит)": str(result.capacity_bits),
                    "Бит длины сообщения": str(result.capacity_size_bits),
                    "Путь": stego_path,
                }
            )
        except Exception as exc:
            self.extract_info_table.set_data({"Ошибка": str(exc)})

    def _do_extract(self) -> None:
        self._clear_log(self.extract_log)
        stego_path = self.extract_stego_var.get().strip()
        output_path = self.extract_output_var.get().strip()
        key = self.extract_key_var.get()

        if not stego_path or not output_path:
            messagebox.showerror("Ошибка", "Выберите стегоконтейнер и путь для сохранения сообщения.")
            return

        try:
            result = extract_file(stego_path, output_path, key)
            self._append_log(self.extract_log, "Извлечение выполнено успешно.")
            self._append_log(
                self.extract_log,
                json.dumps(
                    {
                        "message_size_bytes": result.message_size_bytes,
                        "total_bits": result.total_bits,
                        "output_path": output_path,
                        "sha256": sha256_bytes(result.message_bytes),
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            )
            self._append_log(self.extract_log, self._preview_text_from_bytes(result.message_bytes))
            self.extract_info_table.set_data(
                {
                    "Размер сообщения (байт)": str(result.message_size_bytes),
                    "SHA-256": sha256_bytes(result.message_bytes),
                    "Путь сохранения": output_path,
                    "Всего извлечено бит": str(result.total_bits),
                }
            )
            self._preview_extract_positions()
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.extract_log, f"Ошибка: {exc}")

    # -------------------- analysis tab --------------------

    def _do_analysis(self) -> None:
        self._clear_log(self.analysis_log)
        container_path = self.analysis_container_var.get().strip()
        stego_path = self.analysis_stego_var.get().strip()

        if not container_path or not stego_path:
            messagebox.showerror("Ошибка", "Выберите исходный контейнер и стегоконтейнер.")
            return

        try:
            container = load_bmp_rgb(container_path)
            stego = load_bmp_rgb(stego_path)
            self.analysis_container_arr = container
            self.analysis_stego_arr = stego

            metrics = compute_image_metrics(container, stego)
            self.metrics_table.set_data(metrics_to_strings(metrics))

            lsb_c = lsb_stats(container)
            lsb_s = lsb_stats(stego)
            self.lsb_container_table.set_data({
                "LSB нулей": str(lsb_c["overall_zero_count"]),
                "LSB единиц": str(lsb_c["overall_one_count"]),
                "Доля единиц": f'{lsb_c["overall_one_ratio"]:.6f}',
                "Chi-square": f'{lsb_c["chi_square_overall"]:.6f}',
                "R one ratio": f'{lsb_c["R_one_ratio"]:.6f}',
                "G one ratio": f'{lsb_c["G_one_ratio"]:.6f}',
                "B one ratio": f'{lsb_c["B_one_ratio"]:.6f}',
            })
            self.lsb_stego_table.set_data({
                "LSB нулей": str(lsb_s["overall_zero_count"]),
                "LSB единиц": str(lsb_s["overall_one_count"]),
                "Доля единиц": f'{lsb_s["overall_one_ratio"]:.6f}',
                "Chi-square": f'{lsb_s["chi_square_overall"]:.6f}',
                "R one ratio": f'{lsb_s["R_one_ratio"]:.6f}',
                "G one ratio": f'{lsb_s["G_one_ratio"]:.6f}',
                "B one ratio": f'{lsb_s["B_one_ratio"]:.6f}',
            })

            self.analysis_preview_container.set_image(container, "Исходный контейнер")
            self.analysis_preview_stego.set_image(stego, "Стегоконтейнер")
            self.analysis_preview_diff.set_image(difference_image(container, stego), "Диагностическая разность", diagnostic=True)
            self.analysis_preview_lsb_c.set_image(lsb_plane_image(container), "Плоскость LSB контейнера", diagnostic=True)
            self.analysis_preview_lsb_s.set_image(lsb_plane_image(stego), "Плоскость LSB стегоконтейнера", diagnostic=True)

            self._append_log(self.analysis_log, "Анализ выполнен успешно.")
            self._append_log(self.analysis_log, json.dumps(metrics_to_strings(metrics), ensure_ascii=False, indent=2))
            self._append_log(
                self.analysis_log,
                "Пояснение: L2 меньше 1 считается высоким результатом, меньше 10 — приемлемым; чем меньше MSE/AD/NAD, тем лучше."
            )
        except (StegoError, MetricsError, ValueError) as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.analysis_log, f"Ошибка: {exc}")


def run() -> None:
    app = Lab2App()
    app.mainloop()
