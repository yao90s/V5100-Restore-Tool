"""Windows desktop entry point for the V5100 USB restore tool."""
import argparse
import os
import queue
import re
import shutil
import sys
import tempfile
import threading
import tkinter as tk
import zipfile
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import usb_flash
from secur_key import head_plain


PROGRESS = re.compile(r"\.\.\.(\d+)/(\d+) 单元")
IMAGE_TYPES = {
    b"v5100_cn": {
        "20051011": "V5100 普通版 · 大陆版",
        "20050808": "V5100 普通版 · 台版",
    },
    b"v5100+": {"20051102": "V5100 Plus · 15 位序列号"},
}


@contextmanager
def open_image(path):
    if path.suffix.lower() != ".zip":
        with path.open("rb") as stream:
            yield stream, os.fstat(stream.fileno()).st_size
        return
    with zipfile.ZipFile(path) as archive:
        entries = [entry for entry in archive.infolist() if entry.filename == "secur.data"]
        if len(entries) != 1:
            raise ValueError("ZIP 根目录需要有且仅有一个 secur.data。")
        entry = entries[0]
        with archive.open(entry) as stream:
            yield stream, entry.file_size


def inspect_image(stream, size):
    raw = stream.read(64)
    if len(raw) != 64:
        raise ValueError("镜像文件头不完整。")
    head = head_plain(raw)
    product = head[:16].rstrip(b"\0")
    if product not in IMAGE_TYPES:
        raise ValueError("无法识别镜像。请选择 V5100 的出厂 secur.data 或对应 Release ZIP。")
    version = head[16:32].rstrip(b"\0").decode("ascii")
    if len(version) != 8 or not version.isdecimal():
        raise ValueError("镜像版本字段无效。")
    count = usb_flash._image_record_count(head, size)
    name = IMAGE_TYPES[product].get(version, "V5100 Plus" if product == b"v5100+" else "V5100 普通版")
    return product, version, count, name


def restore_image(path, info, dry):
    if usb_flash._BACKEND is None:
        raise RuntimeError("无法加载 libusb 运行库。")
    with open_image(path) as (stream, size):
        if inspect_image(stream, size) != info:
            raise ValueError("镜像已变化，请重新选择。")
    product, version, count, name = info
    print("%s · %s · %d 条记录" % (name, version, count))
    print("镜像 %s" % path)
    restore = usb_flash.flash_plus if product == b"v5100+" else usb_flash.flash
    if path.suffix.lower() != ".zip":
        return restore(path, dry=dry, check_model=True)
    print("正在解压镜像并校验 ZIP……", flush=True)
    with tempfile.TemporaryDirectory(prefix="V5100-image-") as directory:
        image = Path(directory) / "secur.data"
        with open_image(path) as (stream, size), image.open("wb") as output:
            shutil.copyfileobj(stream, output, length=1024 * 1024)
        return restore(image, dry=dry, check_model=True)


class WindowLog:
    def __init__(self, stream, events):
        self.stream = stream
        self.events = events

    def write(self, text):
        self.events.put(text)
        return self.stream.write(text)

    def flush(self):
        self.stream.flush()


class RestoreWindow:
    def __init__(self, root):
        self.root = root
        self.path = None
        self.info = None
        self.busy = False
        self.events = queue.Queue()
        self.path_text = tk.StringVar(value="请选择恢复镜像")
        self.image_text = tk.StringVar(value="支持 Release 的 ZIP 或解出的 secur.data")
        self.status = tk.StringVar(value="等待选择镜像")
        self.log_text = tk.StringVar(value="")
        self.log_path = None

        root.title("V5100 USB 还原")
        root.geometry("790x625")
        root.minsize(680, 540)
        root.configure(bg="#f3f6f8")
        root.protocol("WM_DELETE_WINDOW", self.close)

        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10), background="#f3f6f8", foreground="#172a38")
        style.configure("TButton", padding=(14, 8))
        style.configure("Primary.TButton", background="#0d5c73", foreground="white", bordercolor="#0d5c73")
        style.map("Primary.TButton", background=[("disabled", "#9bb1bb"), ("active", "#0b4960")],
                  foreground=[("disabled", "#ffffff")])
        style.configure("TProgressbar", background="#168193", troughcolor="#d7e3e8", borderwidth=0)
        style.configure("Muted.TLabel", foreground="#536873", background="#f3f6f8")

        header = tk.Frame(root, background="#123346", padx=25, pady=17)
        header.pack(fill="x")
        tk.Label(header, text="V5100 USB 还原", bg="#123346", fg="white",
                 font=("Microsoft YaHei UI", 20, "bold")).pack(anchor="w")
        tk.Label(header, text="V5100 和 V5100 Plus", bg="#123346", fg="#cde1eb",
                 font=("Microsoft YaHei UI", 10)).pack(anchor="w", pady=(3, 0))

        body = ttk.Frame(root, padding=(24, 17, 24, 16))
        body.pack(fill="both", expand=True)
        selection = ttk.Frame(body)
        selection.pack(fill="x")
        selection.columnconfigure(0, weight=1)
        ttk.Label(selection, text="恢复镜像").grid(row=0, column=0, sticky="w", pady=(0, 5))
        ttk.Entry(selection, textvariable=self.path_text, state="readonly").grid(
            row=1, column=0, sticky="ew", ipady=6)
        self.choose = ttk.Button(selection, text="选择镜像…", command=self.choose_image)
        self.choose.grid(row=1, column=1, padx=(10, 0))
        ttk.Label(body, textvariable=self.image_text).pack(fill="x", pady=(8, 14))

        actions = ttk.Frame(body)
        actions.pack(fill="x")
        self.check = ttk.Button(actions, text="离线检查", command=lambda: self.start(True), state="disabled")
        self.check.pack(side="left")
        self.flash = ttk.Button(actions, text="开始还原", style="Primary.TButton",
                                command=lambda: self.start(False), state="disabled")
        self.flash.pack(side="left", padx=(10, 0))
        ttk.Label(body, text="开始前，请让设备进入 USB 还原模式并配置 WinUSB 驱动。",
                  style="Muted.TLabel", wraplength=610).pack(fill="x", pady=(11, 13))
        ttk.Label(body, textvariable=self.status).pack(fill="x")
        self.progress = ttk.Progressbar(body, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(6, 13))

        ttk.Label(body, text="运行日志").pack(anchor="w", pady=(0, 5))
        log_panel = ttk.Frame(body)
        log_panel.pack(fill="both", expand=True)
        self.log = tk.Text(log_panel, state="disabled", wrap="word", height=7, relief="flat", padx=10, pady=8,
                           bg="#ffffff", fg="#172a38", font=("Microsoft YaHei UI", 9),
                           highlightthickness=1, highlightbackground="#cfdae1")
        self.log.pack(side="left", fill="both", expand=True)
        scrollbar = ttk.Scrollbar(log_panel, orient="vertical", command=self.log.yview)
        scrollbar.pack(side="right", fill="y")
        self.log.configure(yscrollcommand=scrollbar.set)

        footer = ttk.Frame(body)
        footer.pack(fill="x", pady=(7, 0))
        ttk.Label(footer, textvariable=self.log_text, style="Muted.TLabel", wraplength=560).pack(side="left")
        self.open_log = ttk.Button(footer, text="打开日志", state="disabled", command=self.open_log_file)
        self.open_log.pack(side="right")
        root.after(70, self.poll)

    def choose_image(self):
        selected = filedialog.askopenfilename(
            parent=self.root, title="选择恢复镜像",
            filetypes=[("还原镜像", "*.zip *.data *.tw"), ("所有文件", "*.*")])
        if not selected:
            return
        path = Path(selected)
        try:
            with open_image(path) as (stream, size):
                info = inspect_image(stream, size)
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as exc:
            messagebox.showerror("无法读取镜像", str(exc), parent=self.root)
            return
        self.path, self.info = path, info
        _, version, count, name = info
        self.path_text.set(str(path))
        self.image_text.set("%s · 版本 %s · %d 条记录" % (name, version, count))
        self.status.set("镜像已识别，可以离线检查或开始还原")
        self.progress.configure(value=0)
        self.check.state(["!disabled"])
        self.flash.state(["!disabled"])

    def start(self, dry):
        if self.busy or self.path is None:
            return
        if not dry and not messagebox.askyesno(
                "确认还原",
                "使用 %s 镜像？\n\n还原会擦除设备上的系统与用户数据。" % self.info[3],
                icon="warning", parent=self.root):
            return
        logs = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "V5100Restore" / "Logs"
        try:
            logs.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror("无法创建日志目录", str(exc), parent=self.root)
            return
        label = "check" if dry else "restore"
        self.log_path = logs / ("%s-%s.log" % (label, datetime.now().strftime("%Y%m%d-%H%M%S-%f")))
        self.log_text.set(self.log_path.name)
        self.busy = True
        self.status.set("正在离线检查…" if dry else "正在准备还原…")
        self.progress.configure(value=0, mode="indeterminate")
        self.progress.start(12)
        for button in (self.choose, self.check, self.flash, self.open_log):
            button.state(["disabled"])
        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        threading.Thread(target=self.run, args=(self.path, self.info, dry, self.log_path), daemon=True).start()

    def run(self, path, info, dry, log_path):
        result = 1
        try:
            with log_path.open("w", encoding="utf-8-sig", buffering=1) as f:
                output = WindowLog(f, self.events)
                with redirect_stdout(output), redirect_stderr(output):
                    try:
                        result = restore_image(path, info, dry)
                    except Exception as exc:
                        print("操作失败：%s" % exc)
        except OSError as exc:
            self.events.put("无法写入日志：%s\n" % exc)
        self.events.put((dry, result))

    def poll(self):
        lines = []
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            if isinstance(event, str):
                lines.append(event)
                if match := PROGRESS.search(event):
                    done, total = map(int, match.groups())
                    self.progress.stop()
                    self.progress.configure(mode="determinate", maximum=total, value=done)
                    self.status.set("正在写入 · %d / %d" % (done, total))
            else:
                dry, result = event
                self.busy = False
                self.progress.stop()
                self.progress.configure(mode="determinate")
                if result == 0:
                    self.progress.configure(value=self.progress["maximum"])
                    self.status.set("离线检查通过" if dry else "还原完成，请按设备 RESET 重新开机")
                else:
                    self.status.set("操作未完成，请查看运行日志")
                for button in (self.choose, self.check, self.flash):
                    button.state(["!disabled"])
                if self.log_path.is_file():
                    self.open_log.state(["!disabled"])
        if lines:
            self.log.configure(state="normal")
            self.log.insert("end", "".join(lines))
            self.log.see("end")
            self.log.configure(state="disabled")
        self.root.after(70, self.poll)

    def open_log_file(self):
        try:
            os.startfile(self.log_path)
        except OSError as exc:
            messagebox.showerror("无法打开日志", str(exc), parent=self.root)

    def close(self):
        if self.busy:
            messagebox.showinfo("正在运行", "请等待当前操作完成后再关闭窗口。", parent=self.root)
        else:
            self.root.destroy()


def main():
    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser()
        parser.add_argument("--check", required=True, type=Path)
        parser.add_argument("--log", required=True, type=Path)
        args = parser.parse_args()
        with args.log.open("w", encoding="utf-8-sig") as log:
            with redirect_stdout(log), redirect_stderr(log):
                try:
                    with open_image(args.check) as (stream, size):
                        info = inspect_image(stream, size)
                    return restore_image(args.check, info, dry=True)
                except Exception as exc:
                    print("检查失败：%s" % exc)
                    return 1
    root = tk.Tk()
    RestoreWindow(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
