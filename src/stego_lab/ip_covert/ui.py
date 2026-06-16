from __future__ import annotations

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .core import (
    DEFAULT_DST_IP,
    DEFAULT_DPORT,
    DEFAULT_SRC_IP,
    DEFAULT_SPORT,
    analyze_pcap,
    decode_from_pcap,
    generate_pcap,
    pretty_json_like,
)

FIXED_VARIANT = 1
FIXED_VARIANT_LABEL = "1 — ToS + len"


class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("StegoLab Suite - Offline IP Covert Channel")
        self.geometry("1380x900")
        self.minsize(1200, 760)
        self._configure_style()
        self._build_ui()

    def _configure_style(self) -> None:
        self.configure(bg="#1e1e1e")
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        bg = "#1e1e1e"
        panel = "#252526"
        fg = "#e6e6e6"
        accent = "#4f7f73"
        field = "#2d2d30"
        border = "#6d6d6d"

        style.configure(".", background=bg, foreground=fg, fieldbackground=field)
        style.configure("TFrame", background=bg)
        style.configure("TLabel", background=bg, foreground=fg)
        style.configure("TNotebook", background=bg, borderwidth=0)
        style.configure("TNotebook.Tab", background=panel, foreground=fg, padding=(12, 6))
        style.map("TNotebook.Tab", background=[("selected", accent)])
        style.configure("TLabelframe", background=bg, foreground=fg, bordercolor=border)
        style.configure("TLabelframe.Label", background=bg, foreground=fg)
        style.configure("TButton", background=panel, foreground=fg, bordercolor=border)
        style.map("TButton", background=[("active", accent), ("pressed", accent)])
        style.configure("TEntry", fieldbackground=field, foreground=fg)
        style.configure("TCombobox", fieldbackground=field, foreground=fg)

    def _build_ui(self) -> None:
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.client_tab = ttk.Frame(nb)
        self.server_tab = ttk.Frame(nb)
        self.analysis_tab = ttk.Frame(nb)

        nb.add(self.client_tab, text="Клиент")
        nb.add(self.server_tab, text="Сервер/Сниффер")
        nb.add(self.analysis_tab, text="Анализ канала")

        self._build_client_tab()
        self._build_server_tab()
        self._build_analysis_tab()

    def _make_text(self, parent, height=8):
        return tk.Text(parent, wrap="word", height=height, bg="#1b1b1b", fg="#e6e6e6", insertbackground="#e6e6e6")

    def _copy_text_widget(self, widget: tk.Text) -> None:
        text = widget.get("1.0", "end").strip()
        self.clipboard_clear()
        self.clipboard_append(text)

    def _browse_open(self, var: tk.StringVar, title: str, filetypes) -> None:
        path = filedialog.askopenfilename(title=title, filetypes=filetypes)
        if path:
            var.set(path)

    def _browse_save(self, var: tk.StringVar, title: str, defaultext: str, filetypes) -> None:
        path = filedialog.asksaveasfilename(title=title, defaultextension=defaultext, filetypes=filetypes)
        if path:
            var.set(path)

    def _write_text(self, widget: tk.Text, text: str) -> None:
        widget.delete("1.0", "end")
        widget.insert("1.0", text)

    def _append_log(self, widget: tk.Text, text: str) -> None:
        widget.insert("end", text + "\n")
        widget.see("end")

    def _build_client_tab(self) -> None:
        tab = self.client_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=2)
        tab.grid_rowconfigure(2, weight=1)

        top = ttk.LabelFrame(tab, text="Параметры клиента (формирование PCAP)")
        top.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        top.grid_columnconfigure(1, weight=1)

        self.client_msg_var = tk.StringVar()
        self.client_out_var = tk.StringVar()
        self.client_src_var = tk.StringVar(value=DEFAULT_SRC_IP)
        self.client_dst_var = tk.StringVar(value=DEFAULT_DST_IP)
        self.client_sport_var = tk.StringVar(value=str(DEFAULT_SPORT))
        self.client_dport_var = tk.StringVar(value=str(DEFAULT_DPORT))
        self.client_pps_var = tk.StringVar(value="100")

        row = 0
        ttk.Label(top, text="Файл сообщения:").grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(top, textvariable=self.client_msg_var).grid(row=row, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(top, text="...", command=lambda: self._browse_open(
            self.client_msg_var, "Выберите сообщение", [("Все файлы", "*.*")]
        )).grid(row=row, column=2, padx=6, pady=6)

        row += 1
        ttk.Label(top, text="Сохранить PCAP как:").grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(top, textvariable=self.client_out_var).grid(row=row, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(top, text="...", command=lambda: self._browse_save(
            self.client_out_var, "Сохранить PCAP", ".pcap", [("PCAP", "*.pcap"), ("Все файлы", "*.*")]
        )).grid(row=row, column=2, padx=6, pady=6)

        row += 1
        ttk.Label(top, text="Вариант:").grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Label(top, text=FIXED_VARIANT_LABEL).grid(row=row, column=1, sticky="w", padx=6, pady=6)

        row += 1
        params = ttk.Frame(top)
        params.grid(row=row, column=0, columnspan=3, sticky="ew")
        for i in range(6):
            params.grid_columnconfigure(i, weight=1)
        ttk.Label(params, text="SRC IP").grid(row=0, column=0, padx=4, pady=4, sticky="w")
        ttk.Entry(params, textvariable=self.client_src_var).grid(row=1, column=0, padx=4, pady=4, sticky="ew")
        ttk.Label(params, text="DST IP").grid(row=0, column=1, padx=4, pady=4, sticky="w")
        ttk.Entry(params, textvariable=self.client_dst_var).grid(row=1, column=1, padx=4, pady=4, sticky="ew")
        ttk.Label(params, text="SRC Port").grid(row=0, column=2, padx=4, pady=4, sticky="w")
        ttk.Entry(params, textvariable=self.client_sport_var).grid(row=1, column=2, padx=4, pady=4, sticky="ew")
        ttk.Label(params, text="DST Port").grid(row=0, column=3, padx=4, pady=4, sticky="w")
        ttk.Entry(params, textvariable=self.client_dport_var).grid(row=1, column=3, padx=4, pady=4, sticky="ew")
        ttk.Label(params, text="Пакетов/сек").grid(row=0, column=4, padx=4, pady=4, sticky="w")
        ttk.Entry(params, textvariable=self.client_pps_var).grid(row=1, column=4, padx=4, pady=4, sticky="ew")
        ttk.Button(params, text="Сформировать PCAP", command=self._run_client).grid(
            row=1, column=5, padx=4, pady=4, sticky="ew"
        )

        info_frame = ttk.LabelFrame(tab, text="Информация о формировании")
        info_frame.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        info_frame.grid_rowconfigure(0, weight=1)
        info_frame.grid_columnconfigure(0, weight=1)
        self.client_info = self._make_text(info_frame, height=18)
        self.client_info.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        ttk.Button(info_frame, text="Копировать всё", command=lambda: self._copy_text_widget(self.client_info)).grid(
            row=1, column=0, sticky="e", padx=6, pady=6
        )

        log_frame = ttk.LabelFrame(tab, text="Журнал клиента")
        log_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        log_frame.grid_rowconfigure(0, weight=1)
        log_frame.grid_columnconfigure(0, weight=1)
        self.client_log = self._make_text(log_frame, height=12)
        self.client_log.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

    def _run_client(self) -> None:
        try:
            result = generate_pcap(
                self.client_msg_var.get().strip(),
                self.client_out_var.get().strip(),
                FIXED_VARIANT,
                src_ip=self.client_src_var.get().strip(),
                dst_ip=self.client_dst_var.get().strip(),
                sport=int(self.client_sport_var.get().strip()),
                dport=int(self.client_dport_var.get().strip()),
                packet_rate_pps=float(self.client_pps_var.get().strip()),
            )
            self._write_text(self.client_info, pretty_json_like(result))
            self._append_log(self.client_log, "PCAP успешно сформирован.")
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.client_log, f"Ошибка: {exc}")

    def _build_server_tab(self) -> None:
        tab = self.server_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        top = ttk.LabelFrame(tab, text="Параметры сервера/сниффера")
        top.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        top.grid_columnconfigure(1, weight=1)

        self.server_pcap_var = tk.StringVar()
        self.server_out_var = tk.StringVar()

        row = 0
        ttk.Label(top, text="PCAP-файл:").grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(top, textvariable=self.server_pcap_var).grid(row=row, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(top, text="...", command=lambda: self._browse_open(
            self.server_pcap_var, "Выберите PCAP", [("PCAP", "*.pcap"), ("Все файлы", "*.*")]
        )).grid(row=row, column=2, padx=6, pady=6)

        row += 1
        ttk.Label(top, text="Сохранить сообщение как:").grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(top, textvariable=self.server_out_var).grid(row=row, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(top, text="...", command=lambda: self._browse_save(
            self.server_out_var, "Сохранить сообщение", ".bin", [("Все файлы", "*.*")]
        )).grid(row=row, column=2, padx=6, pady=6)

        row += 1
        ttk.Label(top, text="Вариант:").grid(row=row, column=0, sticky="w", padx=6, pady=6)
        ttk.Label(top, text=FIXED_VARIANT_LABEL).grid(row=row, column=1, sticky="w", padx=6, pady=6)
        btns = ttk.Frame(top)
        btns.grid(row=row, column=2, columnspan=2, sticky="e", padx=6, pady=6)
        ttk.Button(btns, text="Пробный анализ", command=self._run_server_analyze).pack(side="left", padx=4)
        ttk.Button(btns, text="Извлечь сообщение", command=self._run_server_extract).pack(side="left", padx=4)

        info_frame = ttk.LabelFrame(tab, text="Информация сервера")
        info_frame.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        info_frame.grid_rowconfigure(0, weight=1)
        info_frame.grid_columnconfigure(0, weight=1)
        self.server_info = self._make_text(info_frame, height=18)
        self.server_info.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        ttk.Button(info_frame, text="Копировать всё", command=lambda: self._copy_text_widget(self.server_info)).grid(
            row=1, column=0, sticky="e", padx=6, pady=6
        )

        log_frame = ttk.LabelFrame(tab, text="Журнал сервера")
        log_frame.grid(row=2, column=0, sticky="nsew", padx=6, pady=6)
        log_frame.grid_rowconfigure(0, weight=1)
        log_frame.grid_columnconfigure(0, weight=1)
        self.server_log = self._make_text(log_frame, height=12)
        self.server_log.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

    def _run_server_analyze(self) -> None:
        try:
            result = analyze_pcap(
                self.server_pcap_var.get().strip(),
                FIXED_VARIANT,
            )
            self._write_text(self.server_info, pretty_json_like(result))
            self._append_log(self.server_log, "Пробный анализ выполнен.")
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.server_log, f"Ошибка: {exc}")

    def _run_server_extract(self) -> None:
        try:
            result = decode_from_pcap(
                self.server_pcap_var.get().strip(),
                FIXED_VARIANT,
                self.server_out_var.get().strip(),
            )
            self._write_text(self.server_info, pretty_json_like(result))
            self._append_log(self.server_log, "Сообщение успешно извлечено.")
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.server_log, f"Ошибка: {exc}")

    def _build_analysis_tab(self) -> None:
        tab = self.analysis_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        top = ttk.LabelFrame(tab, text="Параметры анализа канала")
        top.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        top.grid_columnconfigure(1, weight=1)

        self.analysis_pcap_var = tk.StringVar()

        ttk.Label(top, text="PCAP-файл:").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        ttk.Entry(top, textvariable=self.analysis_pcap_var).grid(row=0, column=1, sticky="ew", padx=6, pady=6)
        ttk.Button(top, text="...", command=lambda: self._browse_open(
            self.analysis_pcap_var, "Выберите PCAP", [("PCAP", "*.pcap"), ("Все файлы", "*.*")]
        )).grid(row=0, column=2, padx=6, pady=6)

        ttk.Label(top, text="Вариант:").grid(row=1, column=0, sticky="w", padx=6, pady=6)
        ttk.Label(top, text=FIXED_VARIANT_LABEL).grid(row=1, column=1, sticky="w", padx=6, pady=6)
        ttk.Button(top, text="Анализировать", command=self._run_analysis).grid(row=1, column=2, padx=6, pady=6)

        body = ttk.Frame(tab)
        body.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(0, weight=1)
        body.grid_rowconfigure(1, weight=1)

        info_frame = ttk.LabelFrame(body, text="Статистика скрытого канала")
        info_frame.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        info_frame.grid_rowconfigure(0, weight=1)
        info_frame.grid_columnconfigure(0, weight=1)
        self.analysis_info = self._make_text(info_frame, height=18)
        self.analysis_info.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)
        ttk.Button(info_frame, text="Копировать всё", command=lambda: self._copy_text_widget(self.analysis_info)).grid(
            row=1, column=0, sticky="e", padx=6, pady=6
        )

        log_frame = ttk.LabelFrame(body, text="Журнал анализа")
        log_frame.grid(row=1, column=0, sticky="nsew", padx=6, pady=6)
        log_frame.grid_rowconfigure(0, weight=1)
        log_frame.grid_columnconfigure(0, weight=1)
        self.analysis_log = self._make_text(log_frame, height=12)
        self.analysis_log.grid(row=0, column=0, sticky="nsew", padx=6, pady=6)

    def _run_analysis(self) -> None:
        try:
            result = analyze_pcap(
                self.analysis_pcap_var.get().strip(),
                FIXED_VARIANT,
            )
            self._write_text(self.analysis_info, pretty_json_like(result))
            self._append_log(self.analysis_log, "Анализ канала выполнен.")
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc))
            self._append_log(self.analysis_log, f"Ошибка: {exc}")


def main() -> None:
    app = App()
    app.mainloop()
