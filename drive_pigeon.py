"""Windows C: storage review. Run with Python 3.10+."""
import ctypes
import heapq
import os
import queue
import shutil
import stat
import threading
import time
import tkinter as tk
import uuid
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

DRIVE = Path("C:/")
MIB = 1024 ** 2
MIN_LARGE = 100 * MIB
TEMP_AGE = 7 * 86400
RESULT_LIMIT = 300
SKIP_ATTRIBUTES = (
    stat.FILE_ATTRIBUTE_REPARSE_POINT
    | stat.FILE_ATTRIBUTE_OFFLINE
    | 0x00040000  # FILE_ATTRIBUTE_RECALL_ON_OPEN
    | 0x00400000  # FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS
)
PROTECTED_TEMP_ATTRIBUTES = stat.FILE_ATTRIBUTE_HIDDEN | stat.FILE_ATTRIBUTE_SYSTEM


@dataclass(frozen=True)
class File:
    path: Path
    size: int
    modified: float
    fingerprint: tuple


def attributes(info):
    return getattr(info, "st_file_attributes", 0)


def fingerprint(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def eligible_temp(info, now):
    created = getattr(info, "st_birthtime", info.st_ctime) if os.name == "nt" else info.st_mtime
    return (
        stat.S_ISREG(info.st_mode)
        and not attributes(info) & (SKIP_ATTRIBUTES | PROTECTED_TEMP_ATTRIBUTES)
        and max(info.st_mtime, created) <= now - TEMP_AGE
    )


def user_temp(drive):
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        return None
    temp = Path(local_app_data) / "Temp"
    if temp.is_relative_to(drive) and temp.is_relative_to(Path.home()) and ".." not in temp.parts:
        return temp
    return None


def scan(drive, temp, cancelled, report):
    pending = [(drive, None, False)]
    folders = defaultdict(int)
    largest = []
    old_temp = []
    count = skipped = temp_count = temp_bytes = 0
    now = time.time()
    last_report = 0.0

    def record(heap, path, info):
        if len(heap) == RESULT_LIMIT and info.st_size <= heap[0][0]:
            return
        item = File(path, info.st_size, info.st_mtime, fingerprint(info))
        entry = (info.st_size, count, item)
        if len(heap) == RESULT_LIMIT:
            heapq.heapreplace(heap, entry)
        else:
            heapq.heappush(heap, entry)

    while pending and not cancelled.is_set():
        directory, bucket, in_temp = pending.pop()
        stamp = time.monotonic()
        if stamp - last_report >= 0.25:
            report(f"Scanning {directory}  ·  {count:,} files")
            last_report = stamp
        try:
            # Recheck directories queued earlier in case a link replaced one.
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or attributes(info) & SKIP_ATTRIBUTES:
                skipped += 1
                continue
            with os.scandir(directory) as entries:
                for entry in entries:
                    if cancelled.is_set():
                        break
                    if bucket is None and entry.name.casefold() in {
                        "$recycle.bin", "system volume information",
                    }:
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except OSError:
                        skipped += 1
                        continue
                    if entry.is_symlink() or attributes(info) & SKIP_ATTRIBUTES:
                        skipped += 1
                        continue
                    path = Path(entry.path)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append((path, bucket or path, in_temp or path == temp))
                    elif stat.S_ISREG(info.st_mode):
                        count += 1
                        folders[bucket or path] += info.st_size
                        if info.st_size >= MIN_LARGE:
                            record(largest, path, info)
                        if in_temp and eligible_temp(info, now):
                            try:
                                # Windows DirEntry metadata omits the file identity.
                                info = path.lstat()
                            except OSError:
                                skipped += 1
                                continue
                            if eligible_temp(info, now) and info.st_nlink == 1:
                                temp_count += 1
                                temp_bytes += info.st_size
                                record(old_temp, path, info)
        except OSError:
            skipped += 1

    return (
        sorted(folders.items(), key=lambda row: row[1], reverse=True),
        [row[2] for row in sorted(largest, reverse=True)],
        [row[2] for row in sorted(old_temp, reverse=True)],
        count, skipped, temp_count, temp_bytes,
    )


def can_recycle(item, drive, temp):
    if temp is None or not item.path.is_relative_to(temp) or item.path == temp:
        return False
    try:
        for parent in item.path.parents:
            if parent == drive:
                break
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or attributes(info) & SKIP_ATTRIBUTES:
                return False
        else:
            return False
        info = item.path.lstat()
        return (
            eligible_temp(info, time.time())
            and info.st_nlink == 1
            and fingerprint(info) == item.fingerprint
        )
    except OSError:
        return False


class GUID(ctypes.Structure):
    _fields_ = [("value", ctypes.c_ubyte * 16)]

    @classmethod
    def parse(cls, value):
        return cls.from_buffer_copy(uuid.UUID(value).bytes_le)


def recycle(items, drive, temp, owner):
    """Queue Windows Shell recycle operations. Leave the shell's dialogs enabled."""
    from ctypes import wintypes

    ole = ctypes.OleDLL("ole32")
    shell = ctypes.OleDLL("shell32")
    pointer = ctypes.c_void_p
    guid_ref = ctypes.POINTER(GUID)
    file_operation_class = GUID.parse("3ad05575-8857-4850-9277-11b85bdb8e09")
    file_operation_interface = GUID.parse("947aab5f-0a5c-4c13-b4d6-4bf7836fc9f8")
    shell_item_interface = GUID.parse("43826d1e-e718-42ee-bc55-a1e261c37bfe")
    ole.CoInitializeEx.argtypes = (pointer, wintypes.DWORD)
    ole.CoCreateInstance.argtypes = (
        guid_ref, pointer, wintypes.DWORD, guid_ref, ctypes.POINTER(pointer),
    )
    shell.SHCreateItemFromParsingName.argtypes = (
        wintypes.LPCWSTR, pointer, guid_ref, ctypes.POINTER(pointer),
    )

    def method(obj, index, result, *arguments):
        vtable = ctypes.cast(obj, ctypes.POINTER(ctypes.POINTER(pointer))).contents
        return ctypes.WINFUNCTYPE(result, pointer, *arguments)(vtable[index])

    def call(obj, index, signature, *values):
        result = method(obj, index, ctypes.c_long, *signature)(obj, *values)
        if result < 0:
            raise OSError(f"Windows Shell error 0x{result & 0xFFFFFFFF:08X}")

    def release(obj):
        method(obj, 2, wintypes.ULONG)(obj)

    operation = pointer()
    ole.CoInitializeEx(None, 2)  # COINIT_APARTMENTTHREADED
    try:
        ole.CoCreateInstance(
            ctypes.byref(file_operation_class), None, 1,
            ctypes.byref(file_operation_interface), ctypes.byref(operation),
        )
        # IFileOperation vtable slots include the three IUnknown methods.
        # Recycle on delete, retain undo and warn if recycling is unavailable.
        FOFX_RECYCLEONDELETE = 0x00080000
        FOF_ALLOWUNDO = 0x0040
        FOF_WANTNUKEWARNING = 0x4000
        flags = FOFX_RECYCLEONDELETE | FOF_ALLOWUNDO | FOF_WANTNUKEWARNING
        call(operation, 5, (wintypes.DWORD,), flags)  # SetOperationFlags
        call(operation, 9, (wintypes.HWND,), owner)  # SetOwnerWindow
        queued = 0
        for item in items:
            if not can_recycle(item, drive, temp):
                continue
            shell_item = pointer()
            try:
                shell.SHCreateItemFromParsingName(
                    str(item.path), None,
                    ctypes.byref(shell_item_interface), ctypes.byref(shell_item),
                )
                call(operation, 18, (pointer, pointer), shell_item, None)  # DeleteItem
                queued += 1
            except OSError:
                continue
            finally:
                if shell_item:
                    release(shell_item)
        if queued:
            aborted = wintypes.BOOL()
            try:
                call(operation, 21, ())  # PerformOperations
            finally:
                call(
                    operation, 22, (ctypes.POINTER(wintypes.BOOL),),
                    ctypes.byref(aborted),
                )  # GetAnyOperationsAborted
            if aborted.value:
                return "Windows stopped or skipped part of the recycle request."
        return f"Submitted {queued:,} file(s) to Windows. Skipped {len(items) - queued:,}."
    finally:
        if operation:
            release(operation)
        ole.CoUninitialize()


def size_label(size):
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if size < 1024 or unit == "PB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


class DrivePigeon:
    def __init__(self, root):
        self.root = root
        self.temp = user_temp(DRIVE)
        self.events = queue.Queue()
        self.cancelled = threading.Event()
        self.busy = None
        self.rows = {}
        self.tables = []
        self.capacity = tk.StringVar()
        self.status = tk.StringVar(value="Scan C: to see what is taking up space.")
        self.temp_note = tk.StringVar(value="Review temp files at least 7 days old.")
        root.title("Drive Pigeon")
        root.geometry("1080x660")
        root.minsize(740, 440)
        root.option_add("*Font", ("Segoe UI", 10))
        root.protocol("WM_DELETE_WINDOW", self.close)

        main = ttk.Frame(root, padding=20)
        main.pack(fill="both", expand=True)
        ttk.Label(main, text="Windows Drive (C:)", font=("Segoe UI", 22, "bold")).pack(anchor="w")
        ttk.Label(main, textvariable=self.capacity).pack(anchor="w", pady=(3, 7))
        self.meter = ttk.Progressbar(main, maximum=100)
        self.meter.pack(fill="x")

        toolbar = ttk.Frame(main)
        toolbar.pack(fill="x", pady=14)
        self.scan_button = ttk.Button(toolbar, text="Scan C:", command=self.start_scan)
        self.scan_button.pack(side="left")
        self.stop_button = ttk.Button(toolbar, text="Stop scan", command=self.stop_scan)
        self.stop_button.pack(side="left", padx=(8, 0))
        for label, uri in (
            ("Windows storage", "ms-settings:storagesense"),
            ("Installed apps", "ms-settings:appsfeatures"),
        ):
            ttk.Button(toolbar, text=label, command=lambda path=uri: self.open_path(path)).pack(
                side="right", padx=(8, 0),
            )

        self.tabs = ttk.Notebook(main)
        self.tabs.pack(fill="both", expand=True)
        self.add_table("Drive breakdown", ("Size", "Location"), (95, 700), "browse")
        self.add_table("Large files", ("Size", "Modified", "Location"), (95, 110, 595), "browse")
        self.add_table("Old temp files", ("Size", "Modified", "Location"), (95, 110, 595), "extended")
        self.tabs.bind("<<NotebookTabChanged>>", self.update_actions)

        actions = ttk.Frame(main)
        actions.pack(fill="x", pady=(12, 6))
        self.folder_button = ttk.Button(actions, text="Open folder", command=self.open_folder)
        self.folder_button.pack(side="left")
        self.recycle_button = ttk.Button(actions, text="Recycle selected temp files", command=self.confirm_recycle)
        self.recycle_button.pack(side="left", padx=(8, 0))
        ttk.Label(main, textvariable=self.status, wraplength=690).pack(anchor="w")
        self.refresh_capacity()
        self.update_actions()
        root.after(100, self.poll_events)

    def add_table(self, title, columns, widths, selection):
        page = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(page, text=title)
        notes = {
            "Drive breakdown": "Top-level folders and files, sorted by scanned file size.",
            "Large files": "Up to 300 of the largest files, starting at 100 MB. Open a folder to review or move files.",
            "Old temp files": "",
        }
        if title == "Old temp files":
            ttk.Label(page, textvariable=self.temp_note).pack(anchor="w", pady=(0, 8))
        else:
            ttk.Label(page, text=notes[title]).pack(anchor="w", pady=(0, 8))
        grid = ttk.Frame(page)
        grid.pack(fill="both", expand=True)
        table = ttk.Treeview(grid, columns=columns, show="headings", selectmode=selection)
        for column, width in zip(columns, widths):
            table.heading(column, text=column)
            table.column(column, width=width, minwidth=75, stretch=column == "Location")
        vertical = ttk.Scrollbar(grid, orient="vertical", command=table.yview)
        horizontal = ttk.Scrollbar(grid, orient="horizontal", command=table.xview)
        table.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        grid.columnconfigure(0, weight=1)
        grid.rowconfigure(0, weight=1)
        table.grid(row=0, column=0, sticky="nsew")
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal.grid(row=1, column=0, sticky="ew")
        table.bind("<<TreeviewSelect>>", self.update_actions)
        self.tables.append(table)
        self.rows[table] = {}

    def refresh_capacity(self):
        try:
            capacity = shutil.disk_usage(DRIVE)
            percent = capacity.used / capacity.total * 100
            self.capacity.set(f"{size_label(capacity.free)} free of {size_label(capacity.total)}  ·  {percent:.0f}% used")
            self.meter["value"] = percent
        except OSError as error:
            self.capacity.set(f"C: capacity unavailable. {error}")

    def selected(self):
        table = self.tables[self.tabs.index("current")]
        return [self.rows[table][key] for key in table.selection()]

    def update_actions(self, _event=None):
        selected = self.selected()
        self.scan_button.configure(state="normal" if self.busy is None else "disabled")
        self.stop_button.configure(state="normal" if self.busy == "scan" else "disabled")
        self.folder_button.configure(state="normal" if len(selected) == 1 else "disabled")
        can_clean = self.busy is None and bool(selected) and self.tabs.index("current") == 2
        self.recycle_button.configure(state="normal" if can_clean else "disabled")

    def start_scan(self, notice=""):
        self.busy = "scan"
        self.cancelled.clear()
        self.status.set(f"{notice} Scanning C:…".strip())
        self.temp_note.set("Review temp files at least 7 days old.")
        for table in self.tables:
            table.delete(*table.get_children())
            self.rows[table].clear()
        self.refresh_capacity()
        self.update_actions()

        def run():
            try:
                result = scan(DRIVE, self.temp, self.cancelled, self.post_progress)
            except Exception as error:
                self.events.put(("error", str(error)))
            else:
                self.events.put(("scan", (result, self.cancelled.is_set(), notice)))

        threading.Thread(target=run, daemon=True).start()

    def post_progress(self, message):
        self.events.put(("progress", message))

    def stop_scan(self):
        self.cancelled.set()
        self.status.set("Stopping scan…")

    def display_scan(self, result, cancelled, notice):
        folders, large, temp, count, skipped, temp_count, temp_bytes = result
        for path, size in folders:
            table = self.tables[0]
            key = table.insert("", "end", values=(size_label(size), str(path)))
            self.rows[table][key] = path
        for table, files in zip(self.tables[1:], (large, temp)):
            for item in files:
                modified = datetime.fromtimestamp(item.modified).strftime("%Y-%m-%d")
                key = table.insert("", "end", values=(size_label(item.size), modified, str(item.path)))
                self.rows[table][key] = item
        if self.temp:
            self.temp_note.set(
                f"Showing {len(temp):,} of {temp_count:,} old temp files "
                f"({size_label(temp_bytes)} total found). Ctrl-click to select several."
            )
        else:
            self.temp_note.set("The local temp folder must be inside your user profile on C:.")
        summary = "Scan stopped. Partial results." if cancelled else "Scan complete."
        self.status.set(f"{notice} {summary} {count:,} files scanned. {skipped:,} entries skipped.".strip())
        self.refresh_capacity()

    def poll_events(self):
        try:
            while True:
                event, payload = self.events.get_nowait()
                if event == "progress":
                    if not self.cancelled.is_set():
                        self.status.set(payload)
                elif event == "recycled":
                    self.start_scan(payload)
                else:
                    self.busy = None
                    if event == "scan":
                        self.display_scan(*payload)
                    else:
                        self.status.set(f"Operation failed. {payload}")
                    self.update_actions()
        except queue.Empty:
            self.root.after(100, self.poll_events)

    def open_path(self, path):
        try:
            os.startfile(path)
        except OSError as error:
            messagebox.showerror("Could not open location", str(error), parent=self.root)

    def open_folder(self):
        selected = self.selected()
        if len(selected) != 1:
            return
        item = selected[0]
        path = item.path if isinstance(item, File) else item
        self.open_path(path if path.is_dir() else path.parent)

    def confirm_recycle(self):
        items = self.selected()
        if self.busy is not None or self.tabs.index("current") != 2 or not items:
            return
        selected_size = size_label(sum(item.size for item in items))
        confirmed = messagebox.askyesno(
            "Recycle old temp files",
            f"Send {len(items):,} selected file(s) ({selected_size}) to the Recycle Bin?\n\n"
            "The Recycle Bin still uses disk space until emptied. "
            "If Windows offers permanent deletion, choose Cancel to keep the file.",
            parent=self.root,
        )
        if not confirmed:
            return
        owner = self.root.winfo_id()
        self.busy = "recycle"
        self.status.set("Waiting for Windows to finish the recycle request…")
        self.update_actions()

        def run():
            try:
                notice = recycle(items, DRIVE, self.temp, owner)
            except Exception as error:
                notice = f"Recycle request failed. {error}"
            self.events.put(("recycled", notice))

        threading.Thread(target=run, daemon=True).start()

    def close(self):
        if self.busy == "recycle":
            messagebox.showinfo("Recycle request in progress", "Finish the Windows dialog first.", parent=self.root)
            return
        self.cancelled.set()
        self.root.destroy()


def main():
    if os.name != "nt":
        raise SystemExit("Drive Pigeon runs on Windows 10 or 11.")
    root = tk.Tk()
    DrivePigeon(root)
    root.mainloop()


if __name__ == "__main__":
    main()
