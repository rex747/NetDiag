# -*- coding: utf-8 -*-
"""
NetDiag GUI — диагностика локальной сети (Windows 10/11).
Python 3.9+, только стандартная библиотека. iperf3.exe — опционально (вкладка "Скорость").
Запуск: python net_diag.py
"""

import csv
import io
import os
import re
import socket
import subprocess
import sys
import threading
import time
import queue
import ctypes
from ctypes import wintypes
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

if os.name != "nt":
    print("Программа работает только в Windows.")
    sys.exit(1)

def resource_path(name):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, name)

# ============================ WinAPI: таблица интерфейсов ============================

IF_MAX_STRING_SIZE = 256
IF_MAX_PHYS_ADDRESS_LENGTH = 32


class GUID(ctypes.Structure):
    _fields_ = [("Data1", ctypes.c_ulong), ("Data2", ctypes.c_ushort),
                ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]


class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_ulonglong),
        ("InterfaceIndex", ctypes.c_ulong),
        ("InterfaceGuid", GUID),
        ("Alias", ctypes.c_wchar * (IF_MAX_STRING_SIZE + 1)),
        ("Description", ctypes.c_wchar * (IF_MAX_STRING_SIZE + 1)),
        ("PhysicalAddressLength", ctypes.c_ulong),
        ("PhysicalAddress", ctypes.c_ubyte * IF_MAX_PHYS_ADDRESS_LENGTH),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * IF_MAX_PHYS_ADDRESS_LENGTH),
        ("Mtu", ctypes.c_ulong),
        ("Type", ctypes.c_ulong),
        ("TunnelType", ctypes.c_ulong),
        ("MediaType", ctypes.c_ulong),
        ("PhysicalMediumType", ctypes.c_ulong),
        ("AccessType", ctypes.c_ulong),
        ("DirectionType", ctypes.c_ulong),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_ulong),
        ("AdminStatus", ctypes.c_ulong),
        ("MediaConnectState", ctypes.c_ulong),
        ("NetworkGuid", GUID),
        ("ConnectionType", ctypes.c_ulong),
        ("TransmitLinkSpeed", ctypes.c_ulonglong),
        ("ReceiveLinkSpeed", ctypes.c_ulonglong),
        ("InOctets", ctypes.c_ulonglong),
        ("InUcastPkts", ctypes.c_ulonglong),
        ("InNUcastPkts", ctypes.c_ulonglong),
        ("InDiscards", ctypes.c_ulonglong),
        ("InErrors", ctypes.c_ulonglong),
        ("InUnknownProtos", ctypes.c_ulonglong),
        ("InUcastOctets", ctypes.c_ulonglong),
        ("InBroadcastOctets", ctypes.c_ulonglong),
        ("InMulticastOctets", ctypes.c_ulonglong),
        ("OutOctets", ctypes.c_ulonglong),
        ("OutUcastPkts", ctypes.c_ulonglong),
        ("OutNUcastPkts", ctypes.c_ulonglong),
        ("OutDiscards", ctypes.c_ulonglong),
        ("OutErrors", ctypes.c_ulonglong),
        ("OutUcastOctets", ctypes.c_ulonglong),
        ("OutBroadcastOctets", ctypes.c_ulonglong),
        ("OutMulticastOctets", ctypes.c_ulonglong),
        ("OutQLen", ctypes.c_ulonglong),
    ]


class MIB_IF_TABLE2(ctypes.Structure):
    _fields_ = [("NumEntries", ctypes.c_ulong), ("Table", MIB_IF_ROW2 * 1)]


iphlpapi = ctypes.windll.iphlpapi
iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]

OPER_STATUS = {1: "Работает", 2: "Отключён", 3: "Тест", 4: "Неизвестно",
               5: "Dormant", 6: "Отсутствует", 7: "Нет линка"}
IF_TYPE = {1: "Другой", 6: "Ethernet", 23: "PPP", 24: "Loopback",
           71: "Wi-Fi", 131: "Туннель", 144: "FireWire"}
PHYS_TYPES = (6, 23, 71, 144)


def get_if_rows():
    """Все интерфейсы: состояние, скорость линка, счётчики. Без locale-зависимого парсинга."""
    tbl = ctypes.POINTER(MIB_IF_TABLE2)()
    rc = iphlpapi.GetIfTable2(ctypes.byref(tbl))
    if rc != 0:
        raise OSError(f"GetIfTable2 вернула код {rc}")
    result = []
    try:
        n = tbl.contents.NumEntries
        base = ctypes.addressof(tbl.contents.Table)
        size = ctypes.sizeof(MIB_IF_ROW2)
        for i in range(n):
            r = MIB_IF_ROW2.from_address(base + i * size)
            mac = ":".join(f"{b:02x}" for b in
                           r.PhysicalAddress[:min(r.PhysicalAddressLength, 32)])
            result.append({
                "index": r.InterfaceIndex,
                "alias": r.Alias or r.Description,
                "desc": r.Description,
                "type": r.Type,
                "oper": r.OperStatus,
                "mac": mac,
                "mtu": r.Mtu,
                "tx_speed": r.TransmitLinkSpeed,
                "rx_speed": r.ReceiveLinkSpeed,
                "in_oct": r.InOctets, "out_oct": r.OutOctets,
                "in_err": r.InErrors, "out_err": r.OutErrors,
                "in_disc": r.InDiscards, "out_disc": r.OutDiscards,
            })
    finally:
        iphlpapi.FreeMibTable(tbl)
    return result


# ============================ Утилиты командной строки ============================

CREATE_NO_WINDOW = 0x08000000
try:
    OEM_ENC = f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    import codecs
    codecs.lookup(OEM_ENC)
except Exception:
    OEM_ENC = "cp866"


def run_cmd(args, timeout=20):
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
        return p.stdout.decode(OEM_ENC, errors="replace")
    except subprocess.TimeoutExpired:
        return ""
    except FileNotFoundError:
        return f"[!] Не найден исполняемый файл: {args[0]}"


def stream_lines(args, stop_event, holder, on_line):
    """Потоковый вывод долгой команды (pathping, iperf3, robocopy...)."""
    try:
        p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             creationflags=CREATE_NO_WINDOW)
    except FileNotFoundError:
        on_line(f"[!] Не найден исполняемый файл: {args[0]}")
        return None
    holder["p"] = p
    try:
        for raw in p.stdout:
            if stop_event.is_set():
                break
            on_line(raw.decode(OEM_ENC, errors="replace").rstrip())
    finally:
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
    return p.returncode


RTT_RE = re.compile(r"(?:time|время)\s*[=<]\s*(\d+)\s*(?:ms|мс)", re.I)


def ping_once(ip, timeout_ms=500):
    out = run_cmd(["ping", "-n", "1", "-w", str(timeout_ms), ip],
                  timeout=timeout_ms / 1000 + 3)
    if re.search(r"TTL=", out, re.I):
        m = RTT_RE.search(out)
        return True, int(m.group(1)) if m else 0
    return False, None


def arp_table():
    out = run_cmd(["arp", "-a"], timeout=10)
    return {m.group(1): m.group(2).lower() for m in re.finditer(
        r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})", out)}


def resolve_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        pass
    out = run_cmd(["nbtstat", "-A", ip], timeout=5)
    m = re.search(r"^\s*(\S+)\s+<00>", out, re.M)
    return m.group(1) if m else ""


def local_ports():
    """netstat -ano + tasklist -> список (proto, local, port, state, pid, proc)."""
    pid_map = {}
    out = run_cmd(["tasklist", "/fo", "csv", "/nh"], timeout=20)
    for row in csv.reader(io.StringIO(out)):
        if len(row) >= 2 and row[1].strip().isdigit():
            pid_map[row[1].strip()] = row[0]
    rows = []
    out = run_cmd(["netstat", "-ano"], timeout=25)
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].upper() in ("TCP", "UDP"):
            proto, local, foreign = parts[0].upper(), parts[1], parts[2]
            if proto == "TCP" and len(parts) >= 5:
                state, pid = parts[3], parts[4]
            else:
                state, pid = "", parts[3]
            port = local.rsplit(":", 1)[-1]
            rows.append((proto, local, port, state, pid, pid_map.get(pid, "")))
    return rows


def parse_ports(spec):
    ports = set()
    for part in spec.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    return sorted(p for p in ports if 1 <= p <= 65535)


def probe_port(ip, port, timeout):
    """0=OPEN; 10061=CLOSED(RST); таймаут/недоступность=FILTERED."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        rc = s.connect_ex((ip, port))
    finally:
        s.close()
    ms = (time.perf_counter() - t0) * 1000
    if rc == 0:
        return "OPEN", ms
    if rc == 10061:
        return "CLOSED", ms
    if rc in (10060, 10064, 10065, 10051):
        return "FILTERED", ms
    return f"ERROR {rc}", ms


def primary_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))   # UDP connect — пакеты не отправляются
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "192.168.1.100"


def fmt_rate(bps):
    for unit in ("Б/с", "КБ/с", "МБ/с", "ГБ/с"):
        if bps < 1024 or unit == "ГБ/с":
            return f"{bps:.1f} {unit}"
        bps /= 1024


def fmt_link(bits):
    return f"{bits / 1e6:.0f} Мбит/с" if bits else "—"


# ============================ UI-хелперы ============================

def make_tree(parent, columns, height=12):
    """columns: [(id, заголовок, ширина, anchor), ...] + сортировка по клику."""
    frame = ttk.Frame(parent)
    tree = ttk.Treeview(frame, columns=[c[0] for c in columns],
                        show="headings", height=height)
    vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    for cid, title, width, anchor in columns:
        tree.heading(cid, text=title,
                     command=lambda c=cid: sort_tree(tree, c, False))
        tree.column(cid, width=width, anchor=anchor, stretch=True)
    return frame, tree


def sort_tree(tree, col, reverse):
    data = [(tree.set(i, col), i) for i in tree.get_children("")]

    def key(v):
        try:
            return (0, float(re.sub(r"[^\d.\-]", "", v) or 0))
        except ValueError:
            return (1, v.lower())
    data.sort(key=lambda t: key(t[0]), reverse=reverse)
    for pos, (_, iid) in enumerate(data):
        tree.move(iid, "", pos)
    tree.heading(col, command=lambda: sort_tree(tree, col, not reverse))


def export_tree_csv(tree):
    path = filedialog.asksaveasfilename(defaultextension=".csv",
                                        filetypes=[("CSV", "*.csv")])
    if not path:
        return
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow([tree.heading(c)["text"] for c in tree["columns"]])
        for iid in tree.get_children(""):
            w.writerow(tree.item(iid)["values"])


def log_append(widget, text):
    widget.configure(state="normal")
    widget.insert("end", text + "\n")
    widget.see("end")
    widget.configure(state="disabled")


def log_clear(widget):
    widget.configure(state="normal")
    widget.delete("1.0", "end")
    widget.configure(state="disabled")


# ============================ Приложение ============================

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Диагностика локальной сети — NetDiag")
        self.geometry("1150x760")
        self.minsize(980, 640)

        self.q = queue.Queue()
        self.disc_items = {}
        self.lport_rows = []
        self.rscan_rows = []
        self.samples = deque(maxlen=120)
        self.mon_stop = None
        self._holders = []
        self._events = []

        ip = primary_ip()
        self.local_ip = ip
        self.subnet_base = ip.rsplit(".", 1)[0]

        self.status_var = tk.StringVar(value=f"Локальный IP: {ip}   Хост: {socket.gethostname()}")
        ttk.Label(self, textvariable=self.status_var, relief="sunken",
                  anchor="w", padding=(6, 3)).pack(side="bottom", fill="x")

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=6, pady=6)

        self._build_ifaces()
        self._build_discovery()
        self._build_ports()
        self._build_traffic()
        self._build_quality()
        self._build_speed()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(80, self._poll)
        self._refresh_ifaces()

    # ---------- очередь сообщений из рабочих потоков ----------
    def _poll(self):
        while True:
            try:
                fn = self.q.get_nowait()
            except queue.Empty:
                break
            try:
                fn()
            except Exception as e:
                print("UI error:", e)
        self.after(80, self._poll)

    def _set_status(self, text):
        self.q.put(lambda: self.status_var.set(text))

    def _new_event(self):
        ev = threading.Event()
        self._events.append(ev)
        return ev

    def _new_holder(self):
        h = {}
        self._holders.append(h)
        return h

    def _on_close(self):
        for ev in self._events:
            ev.set()
        for h in self._holders:
            p = h.get("p")
            if p and p.poll() is None:
                try:
                    p.terminate()
                except Exception:
                    pass
        self.destroy()

    # ============================ Вкладка 1: Интерфейсы ============================
    def _build_ifaces(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Интерфейсы")

        top = ttk.Frame(tab)
        top.pack(fill="x", pady=4)
        ttk.Button(top, text="Обновить", command=self._refresh_ifaces).pack(side="left")
        ttk.Button(top, text="Wi-Fi (netsh wlan)", command=self._show_wlan).pack(side="left", padx=6)
        self.if_all = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="показывать туннели/loopback", variable=self.if_all,
                        command=self._refresh_ifaces).pack(side="left", padx=6)
        ttk.Label(top, text="Состояние, скорость линка и счётчики — через WinAPI GetIfTable2",
                  foreground="#666").pack(side="left", padx=10)

        cols = [("name", "Имя", 160, "w"), ("desc", "Описание", 240, "w"),
                ("type", "Тип", 80, "w"), ("state", "Состояние", 100, "w"),
                ("mac", "MAC", 130, "w"), ("mtu", "MTU", 60, "e"),
                ("link", "Линк", 100, "e"), ("rxmb", "Принято, МБ", 100, "e"),
                ("txmb", "Отправлено, МБ", 110, "e"),
                ("err", "Ошибки in/out", 100, "e"), ("disc", "Отброшено in/out", 120, "e")]
        frame, self.if_tree = make_tree(tab, cols, height=8)
        frame.pack(fill="x", pady=4)
        self.if_tree.tag_configure("up", foreground="#1b5e20")
        self.if_tree.tag_configure("down", foreground="#9e9e9e")

        ttk.Label(tab, text="ipconfig /all:").pack(anchor="w")
        self.if_text = ScrolledText(tab, height=14, state="disabled",
                                    font=("Consolas", 9))
        self.if_text.pack(fill="both", expand=True, pady=(0, 4))

    def _refresh_ifaces(self):
        def work():
            try:
                rows = get_if_rows()
            except OSError as e:
                self._set_status(str(e))
                return
            raw = run_cmd(["ipconfig", "/all"], timeout=25)

            def upd():
                self.if_tree.delete(*self.if_tree.get_children())
                for r in rows:
                    if not self.if_all.get() and r["type"] not in PHYS_TYPES:
                        continue
                    tag = "up" if r["oper"] == 1 else "down"
                    self.if_tree.insert("", "end", tags=(tag,), values=(
                        r["alias"], r["desc"], IF_TYPE.get(r["type"], str(r["type"])),
                        OPER_STATUS.get(r["oper"], r["oper"]), r["mac"], r["mtu"],
                        fmt_link(max(r["tx_speed"], r["rx_speed"])),
                        f'{r["in_oct"] / 1048576:.1f}', f'{r["out_oct"] / 1048576:.1f}',
                        f'{r["in_err"]}/{r["out_err"]}',
                        f'{r["in_disc"]}/{r["out_disc"]}'))
                log_clear(self.if_text)
                log_append(self.if_text, raw)
            self.q.put(upd)
        threading.Thread(target=work, daemon=True).start()

    def _show_wlan(self):
        def work():
            out = run_cmd(["netsh", "wlan", "show", "interfaces"], timeout=15)
            self.q.put(lambda: log_append(self.if_text,
                                          "\n===== netsh wlan show interfaces =====\n" + out))
        threading.Thread(target=work, daemon=True).start()

    # ============================ Вкладка 2: Скан сети ============================
    def _build_discovery(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Скан сети")

        top = ttk.Frame(tab)
        top.pack(fill="x", pady=4)
        ttk.Label(top, text="Подсеть:").pack(side="left")
        self.disc_base = tk.StringVar(value=self.subnet_base)
        ttk.Entry(top, textvariable=self.disc_base, width=14).pack(side="left", padx=4)
        ttk.Label(top, text="с").pack(side="left")
        self.disc_lo = tk.IntVar(value=1)
        ttk.Spinbox(top, from_=1, to=254, textvariable=self.disc_lo, width=5).pack(side="left", padx=2)
        ttk.Label(top, text="по").pack(side="left")
        self.disc_hi = tk.IntVar(value=254)
        ttk.Spinbox(top, from_=1, to=254, textvariable=self.disc_hi, width=5).pack(side="left", padx=2)
        self.disc_names = tk.BooleanVar(value=False)
        ttk.Checkbutton(top, text="определять имена (медленнее)",
                        variable=self.disc_names).pack(side="left", padx=8)
        self.disc_start = ttk.Button(top, text="Сканировать", command=self._start_disc)
        self.disc_start.pack(side="left", padx=4)
        self.disc_stop_btn = ttk.Button(top, text="Стоп", state="disabled",
                                        command=lambda: self.disc_stop.set())
        self.disc_stop_btn.pack(side="left")
        ttk.Button(top, text="Экспорт CSV",
                   command=lambda: export_tree_csv(self.disc_tree)).pack(side="right")

        self.disc_pvar = tk.DoubleVar(value=0)
        self.disc_prog = ttk.Progressbar(tab, variable=self.disc_pvar, maximum=254)
        self.disc_prog.pack(fill="x", pady=2)
        self.disc_sum = ttk.Label(tab, text="Двойной клик по строке — проверить порты устройства.",
                                  foreground="#666")
        self.disc_sum.pack(anchor="w")

        cols = [("ip", "IP", 130, "w"), ("status", "Статус", 190, "w"),
                ("rtt", "RTT, мс", 80, "e"), ("mac", "MAC", 140, "w"),
                ("name", "Имя", 260, "w")]
        frame, self.disc_tree = make_tree(tab, cols, height=18)
        frame.pack(fill="both", expand=True, pady=4)
        self.disc_tree.tag_configure("online", foreground="#1b5e20")
        self.disc_tree.tag_configure("arp", foreground="#e65100")
        self.disc_tree.bind("<Double-1>", self._disc_dclick)
        self.disc_stop = self._new_event()

    def _disc_dclick(self, _):
        sel = self.disc_tree.selection()
        if sel:
            ip = str(self.disc_tree.item(sel[0])["values"][0])
            self.rs_host.set(ip)
            self.nb.select(self.tab_ports)
            self.status_var.set(f"Цель для проверки портов: {ip}")

    def _start_disc(self):
        base = self.disc_base.get().strip()
        if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", base):
            messagebox.showerror("Ошибка", "Подсеть — первые три октета, например 192.168.1")
            return
        lo, hi = self.disc_lo.get(), self.disc_hi.get()
        if lo > hi:
            lo, hi = hi, lo
        names = self.disc_names.get()
        self.disc_stop.clear()
        self.disc_items.clear()
        self.disc_tree.delete(*self.disc_tree.get_children())
        self.disc_prog.configure(maximum=hi - lo + 1)
        self.disc_pvar.set(0)
        self.disc_start.configure(state="disabled")
        self.disc_stop_btn.configure(state="normal")
        ev = self.disc_stop

        def work():
            found = set()

            def task(i):
                if ev.is_set():
                    return
                ip = f"{base}.{i}"
                ok, rtt = ping_once(ip, 400)
                if ok:
                    found.add(ip)
                    name = resolve_name(ip) if names else ""
                    self.q.put(lambda ip=ip, rtt=rtt, name=name: self._disc_row(
                        ip, "ONLINE", rtt, name, "online"))
                self.q.put(lambda: self.disc_pvar.set(self.disc_pvar.get() + 1))

            with ThreadPoolExecutor(max_workers=64) as ex:
                list(ex.map(task, range(lo, hi + 1)))

            arp = arp_table()
            extra = 0
            for ip, mac in arp.items():
                if ip.startswith(base + ".") and ip not in found:
                    try:
                        last = int(ip.rsplit(".", 1)[1])
                    except ValueError:
                        continue
                    if lo <= last <= hi:
                        extra += 1
                        self.q.put(lambda ip=ip, mac=mac: self._disc_row(
                            ip, "ARP: есть, ping молчит", None, "", "arp", mac))
            self.q.put(lambda: self._disc_finish(arp, len(found), extra))

        threading.Thread(target=work, daemon=True).start()

    def _disc_row(self, ip, status, rtt, name, tag, mac=""):
        iid = self.disc_tree.insert("", "end", tags=(tag,), values=(
            ip, status, "" if rtt is None else rtt, mac, name))
        self.disc_items[ip] = iid

    def _disc_finish(self, arp, online, extra):
        for ip, iid in self.disc_items.items():
            if ip in arp:
                self.disc_tree.set(iid, "mac", arp[ip])
        self.disc_sum.configure(
            text=f"Отвечают на ping: {online} | только по ARP (вероятно, блокируют ICMP): {extra}. "
                 f"Двойной клик — проверка портов.")
        self.disc_start.configure(state="normal")
        self.disc_stop_btn.configure(state="disabled")
        self._set_status(f"Скан сети завершён: {online + extra} устройств найдено.")

    # ============================ Вкладка 3: Порты ============================
    def _build_ports(self):
        tab = ttk.Frame(self.nb)
        self.tab_ports = tab
        self.nb.add(tab, text="Порты")

        # --- локальные ---
        lf = ttk.LabelFrame(tab, text="Локальные порты (netstat -ano + tasklist)")
        lf.pack(fill="both", expand=True, pady=4)
        bar = ttk.Frame(lf)
        bar.pack(fill="x", pady=2)
        ttk.Button(bar, text="Обновить", command=self._refresh_lports).pack(side="left", padx=4)
        ttk.Label(bar, text="Фильтр:").pack(side="left")
        self.lp_filter = tk.StringVar()
        e = ttk.Entry(bar, textvariable=self.lp_filter, width=25)
        e.pack(side="left", padx=4)
        self.lp_filter.trace_add("write", lambda *_: self._lport_apply())
        ttk.Button(bar, text="Экспорт CSV",
                   command=lambda: export_tree_csv(self.lp_tree)).pack(side="right", padx=4)
        self.lp_count = ttk.Label(bar, text="", foreground="#666")
        self.lp_count.pack(side="right", padx=8)

        cols = [("proto", "Протокол", 70, "w"), ("local", "Локальный адрес", 200, "w"),
                ("port", "Порт", 70, "e"), ("state", "Состояние", 110, "w"),
                ("pid", "PID", 70, "e"), ("proc", "Процесс", 240, "w")]
        frame, self.lp_tree = make_tree(lf, cols, height=9)
        frame.pack(fill="both", expand=True, padx=4, pady=4)
        self.lp_tree.tag_configure("listen", foreground="#1b5e20")
        self.lp_tree.tag_configure("est", foreground="#0d47a1")

        # --- удалённые ---
        rf = ttk.LabelFrame(tab, text="Удалённые порты (TCP connect: OPEN / CLOSED / FILTERED)")
        rf.pack(fill="both", expand=True, pady=4)
        bar2 = ttk.Frame(rf)
        bar2.pack(fill="x", pady=2)
        ttk.Label(bar2, text="Хост:").pack(side="left")
        self.rs_host = tk.StringVar(value=self.subnet_base + ".1")
        ttk.Entry(bar2, textvariable=self.rs_host, width=15).pack(side="left", padx=4)
        ttk.Label(bar2, text="Порты:").pack(side="left")
        self.rs_ports = tk.StringVar(value="21,22,23,80,135,139,443,445,3389,5357,8080,8443")
        ttk.Entry(bar2, textvariable=self.rs_ports, width=42).pack(side="left", padx=4)
        ttk.Label(bar2, text="Таймаут, с:").pack(side="left")
        self.rs_timeout = tk.DoubleVar(value=0.5)
        ttk.Spinbox(bar2, from_=0.1, to=5.0, increment=0.1,
                    textvariable=self.rs_timeout, width=5).pack(side="left", padx=4)
        self.rs_closed = tk.BooleanVar(value=False)
        ttk.Checkbutton(bar2, text="показывать CLOSED", variable=self.rs_closed,
                        command=self._rscan_apply).pack(side="left", padx=6)

        bar3 = ttk.Frame(rf)
        bar3.pack(fill="x", pady=2)
        self.rs_start = ttk.Button(bar3, text="Проверить", command=self._start_rscan)
        self.rs_start.pack(side="left", padx=4)
        self.rs_stop_btn = ttk.Button(bar3, text="Стоп", state="disabled",
                                      command=lambda: self.rs_stop.set())
        self.rs_stop_btn.pack(side="left")
        self.rs_sum = ttk.Label(bar3, text="", foreground="#666")
        self.rs_sum.pack(side="left", padx=10)
        ttk.Button(bar3, text="Экспорт CSV",
                   command=lambda: export_tree_csv(self.rs_tree)).pack(side="right", padx=4)

        self.rs_pvar = tk.DoubleVar(value=0)
        self.rs_prog = ttk.Progressbar(rf, variable=self.rs_pvar, maximum=100)
        self.rs_prog.pack(fill="x", padx=4)

        cols = [("port", "Порт", 80, "e"), ("status", "Статус", 140, "w"),
                ("ms", "Время, мс", 100, "e")]
        frame, self.rs_tree = make_tree(rf, cols, height=8)
        frame.pack(fill="both", expand=True, padx=4, pady=4)
        self.rs_tree.tag_configure("open", foreground="#1b5e20")
        self.rs_tree.tag_configure("filtered", foreground="#e65100")
        self.rs_tree.tag_configure("closed", foreground="#9e9e9e")
        self.rs_stop = self._new_event()

    def _refresh_lports(self):
        def work():
            rows = local_ports()
            self.q.put(lambda: self._lport_set(rows))
        threading.Thread(target=work, daemon=True).start()

    def _lport_set(self, rows):
        self.lport_rows = rows
        self._lport_apply()

    def _lport_apply(self):
        f = self.lp_filter.get().strip().lower()
        self.lp_tree.delete(*self.lp_tree.get_children())
        shown = 0
        for r in self.lport_rows:
            if f and f not in " ".join(map(str, r)).lower():
                continue
            tag = "listen" if r[3] == "LISTENING" else ("est" if r[3] == "ESTABLISHED" else "")
            self.lp_tree.insert("", "end", tags=(tag,), values=r)
            shown += 1
        self.lp_count.configure(text=f"{shown} из {len(self.lport_rows)}")

    def _start_rscan(self):
        host = self.rs_host.get().strip()
        try:
            ports = parse_ports(self.rs_ports.get())
            timeout = float(self.rs_timeout.get())
        except ValueError:
            messagebox.showerror("Ошибка", "Порты: список/диапазоны, например 80,443,1000-1010")
            return
        if not ports:
            return
        if len(ports) > 20000:
            messagebox.showwarning("Слишком много", "Ограничьте список до 20000 портов.")
            return
        self.rs_stop.clear()
        self.rscan_rows = []
        self.rs_tree.delete(*self.rs_tree.get_children())
        self.rs_prog.configure(maximum=len(ports))
        self.rs_pvar.set(0)
        self.rs_start.configure(state="disabled")
        self.rs_stop_btn.configure(state="normal")
        ev = self.rs_stop

        def work():
            counts = {"OPEN": 0, "CLOSED": 0, "FILTERED": 0}

            def task(p):
                if ev.is_set():
                    return
                status, ms = probe_port(host, p, timeout)
                counts[status] = counts.get(status, 0) + 1
                self.q.put(lambda p=p, s=status, ms=ms: self._rscan_row(p, s, ms))
                self.q.put(lambda: self.rs_pvar.set(self.rs_pvar.get() + 1))

            with ThreadPoolExecutor(max_workers=200) as ex:
                list(ex.map(task, ports))
            self.q.put(lambda: self._rscan_finish(host, counts))
        threading.Thread(target=work, daemon=True).start()

    def _rscan_row(self, port, status, ms):
        self.rscan_rows.append((port, status, f"{ms:.0f}"))
        if status != "CLOSED" or self.rs_closed.get():
            tag = {"OPEN": "open", "FILTERED": "filtered"}.get(status, "closed")
            self.rs_tree.insert("", "end", tags=(tag,),
                                values=(port, status, f"{ms:.0f}"))

    def _rscan_apply(self):
        self.rs_tree.delete(*self.rs_tree.get_children())
        for port, status, ms in self.rscan_rows:
            if status != "CLOSED" or self.rs_closed.get():
                tag = {"OPEN": "open", "FILTERED": "filtered"}.get(status, "closed")
                self.rs_tree.insert("", "end", tags=(tag,), values=(port, status, ms))

    def _rscan_finish(self, host, counts):
        self.rs_sum.configure(
            text=f"{host}: OPEN {counts.get('OPEN', 0)} | CLOSED {counts.get('CLOSED', 0)} | "
                 f"FILTERED {counts.get('FILTERED', 0)}")
        self.rs_start.configure(state="normal")
        self.rs_stop_btn.configure(state="disabled")
        self._set_status(f"Проверка портов {host} завершена.")

    # ============================ Вкладка 4: Трафик ============================
    def _build_traffic(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Трафик")

        top = ttk.Frame(tab)
        top.pack(fill="x", pady=4)
        ttk.Label(top, text="Интерфейс:").pack(side="left")
        self.mon_cb = ttk.Combobox(top, width=45, state="readonly")
        self.mon_cb.pack(side="left", padx=4)
        ttk.Button(top, text="Обновить список", command=self._mon_refresh).pack(side="left", padx=4)
        self.mon_start = ttk.Button(top, text="Старт мониторинга", command=self._mon_begin)
        self.mon_start.pack(side="left", padx=8)
        self.mon_stop_btn = ttk.Button(top, text="Стоп", state="disabled", command=self._mon_end)
        self.mon_stop_btn.pack(side="left")

        info = ttk.Frame(tab)
        info.pack(fill="x", pady=4)
        self.mon_rx = ttk.Label(info, text="↓ 0 Б/с", font=("Segoe UI", 16, "bold"),
                                foreground="#2e7d32")
        self.mon_rx.pack(side="left", padx=16)
        self.mon_tx = ttk.Label(info, text="↑ 0 Б/с", font=("Segoe UI", 16, "bold"),
                                foreground="#1565c0")
        self.mon_tx.pack(side="left", padx=16)
        self.mon_meta = ttk.Label(info, text="", foreground="#666")
        self.mon_meta.pack(side="left", padx=16)

        self.g_canvas = tk.Canvas(tab, bg="white", height=280, highlightthickness=1,
                                  highlightbackground="#ccc")
        self.g_canvas.pack(fill="both", expand=True, pady=4)
        self.g_canvas.bind("<Configure>", lambda e: self._draw_graph())

        ttk.Label(tab, text="Зелёный — приём (RX), синий — отдача (TX). "
                            "Это трафик данного ПК; скорость между другими устройствами — вкладка «Скорость».",
                  foreground="#666").pack(anchor="w")
        self._mon_refresh()

    def _mon_refresh(self):
        try:
            rows = get_if_rows()
        except OSError:
            return
        self.mon_ifaces = [r for r in rows if r["type"] in PHYS_TYPES]
        self.mon_cb["values"] = [f'{r["index"]}: {r["alias"]}' for r in self.mon_ifaces]
        if self.mon_ifaces and not self.mon_cb.get():
            up = next((i for i, r in enumerate(self.mon_ifaces) if r["oper"] == 1), 0)
            self.mon_cb.current(up)

    def _mon_begin(self):
        sel = self.mon_cb.get()
        if not sel:
            return
        idx = int(sel.split(":", 1)[0])
        if self.mon_stop:
            self.mon_stop.set()
        self.mon_stop = self._new_event()
        self.samples.clear()
        self.mon_start.configure(state="disabled")
        self.mon_stop_btn.configure(state="normal")
        ev = self.mon_stop

        def loop():
            prev, prev_t = None, None
            while not ev.is_set():
                try:
                    rows = {r["index"]: r for r in get_if_rows()}
                except OSError:
                    break
                r = rows.get(idx)
                now = time.monotonic()
                if r:
                    if prev is not None and now > prev_t:
                        dt = now - prev_t
                        rx = max(0, (r["in_oct"] - prev[0]) / dt)
                        tx = max(0, (r["out_oct"] - prev[1]) / dt)
                        self.q.put(lambda rx=rx, tx=tx, r=r: self._mon_update(rx, tx, r))
                    prev, prev_t = (r["in_oct"], r["out_oct"]), now
                ev.wait(1.0)
        threading.Thread(target=loop, daemon=True).start()

    def _mon_end(self):
        if self.mon_stop:
            self.mon_stop.set()
        self.mon_start.configure(state="normal")
        self.mon_stop_btn.configure(state="disabled")

    def _mon_update(self, rx, tx, r):
        self.samples.append((rx, tx))
        self.mon_rx.configure(text=f"↓ {fmt_rate(rx)}")
        self.mon_tx.configure(text=f"↑ {fmt_rate(tx)}")
        self.mon_meta.configure(
            text=f'Линк: {fmt_link(max(r["tx_speed"], r["rx_speed"]))}   '
                 f'Всего: ↓{r["in_oct"] / 2**30:.2f} ГБ / ↑{r["out_oct"] / 2**30:.2f} ГБ   '
                 f'Ошибки: {r["in_err"]}/{r["out_err"]}   Отброшено: {r["in_disc"]}/{r["out_disc"]}')
        self._draw_graph()

    def _draw_graph(self):
        c = self.g_canvas
        c.delete("all")
        w, h = c.winfo_width(), c.winfo_height()
        if w < 40 or h < 40 or not self.samples:
            return
        data = list(self.samples)
        peak = max(max(r, t) for r, t in data)
        peak = max(peak, 1024)
        for i in range(1, 4):
            y = h * i / 4
            c.create_line(0, y, w, y, fill="#eeeeee")
            c.create_text(4, y - 8, anchor="w", fill="#999",
                          font=("Segoe UI", 8), text=fmt_rate(peak * (4 - i) / 4))
        n = len(data)
        step = w / max(n - 1, 1)
        for series, color in ((0, "#2e7d32"), (1, "#1565c0")):
            pts = []
            for i, pair in enumerate(data):
                x = i * step
                y = h - 4 - (h - 24) * pair[series] / peak
                pts.extend((x, y))
            if len(pts) >= 4:
                c.create_line(*pts, fill=color, width=2, smooth=True)
        c.create_text(w - 8, 8, anchor="ne", fill="#333", font=("Segoe UI", 10, "bold"),
                      text=f"↓ {fmt_rate(data[-1][0])}    ↑ {fmt_rate(data[-1][1])}")

    # ============================ Вкладка 5: Качество ============================
    def _build_quality(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Качество")

        top = ttk.Frame(tab)
        top.pack(fill="x", pady=4)
        ttk.Label(top, text="Хост:").pack(side="left")
        self.q_host = tk.StringVar(value=self.subnet_base + ".1")
        ttk.Entry(top, textvariable=self.q_host, width=16).pack(side="left", padx=4)
        ttk.Label(top, text="Пакетов:").pack(side="left")
        self.q_count = tk.IntVar(value=20)
        ttk.Spinbox(top, from_=5, to=500, textvariable=self.q_count, width=6).pack(side="left", padx=4)
        self.q_ping_btn = ttk.Button(top, text="Ping-серия", command=self._q_ping)
        self.q_ping_btn.pack(side="left", padx=4)
        self.q_pp_btn = ttk.Button(top, text="Pathping", command=self._q_pathping)
        self.q_pp_btn.pack(side="left", padx=4)
        self.q_tr_btn = ttk.Button(top, text="Tracert", command=self._q_tracert)
        self.q_tr_btn.pack(side="left", padx=4)
        ttk.Button(top, text="netstat -s", command=lambda: self._q_raw(["netstat", "-s"])
                   ).pack(side="left", padx=4)
        ttk.Button(top, text="netstat -e", command=lambda: self._q_raw(["netstat", "-e"])
                   ).pack(side="left", padx=4)
        self.q_stop_btn = ttk.Button(top, text="Стоп", state="disabled", command=self._q_stop)
        self.q_stop_btn.pack(side="left", padx=4)
        ttk.Button(top, text="Очистить", command=lambda: log_clear(self.q_text)
                   ).pack(side="right")

        self.q_stats = ttk.Label(tab, text="Отправлено: 0 | Получено: 0 | Потери: — | "
                                           "RTT min/avg/max: —", foreground="#333")
        self.q_stats.pack(anchor="w", pady=2)
        self.q_text = ScrolledText(tab, state="disabled", font=("Consolas", 9))
        self.q_text.pack(fill="both", expand=True, pady=4)
        self.q_ev = self._new_event()
        self.q_holder = self._new_holder()

    def _q_log(self, line):
        self.q.put(lambda: log_append(self.q_text, line))

    def _q_busy(self, busy):
        state = "disabled" if busy else "normal"
        for b in (self.q_ping_btn, self.q_pp_btn, self.q_tr_btn):
            b.configure(state=state)
        self.q_stop_btn.configure(state="normal" if busy else "disabled")

    def _q_stop(self):
        self.q_ev.set()
        p = self.q_holder.get("p")
        if p and p.poll() is None:
            p.terminate()

    def _q_ping(self):
        host, n = self.q_host.get().strip(), self.q_count.get()
        self.q_ev.clear()
        self._q_busy(True)
        log_clear(self.q_text)
        ev = self.q_ev

        def work():
            sent = recv = 0
            times = []
            for _ in range(n):
                if ev.is_set():
                    break
                ok, rtt = ping_once(host, 1000)
                sent += 1
                if ok:
                    recv += 1
                    times.append(rtt if rtt is not None else 0)
                    self._q_log(f"Ответ от {host}: время={rtt} мс")
                else:
                    self._q_log(f"Превышен интервал ожидания для {host}.")
                loss = (sent - recv) / sent * 100
                stat = (f"Отправлено: {sent} | Получено: {recv} | Потери: {loss:.0f}% | "
                        f"RTT min/avg/max: "
                        + (f"{min(times)}/{sum(times) / len(times):.0f}/{max(times)} мс"
                           if times else "—"))
                self.q.put(lambda s=stat: self.q_stats.configure(text=s))
                ev.wait(0.2)
            self._q_log(f"\n=== Итог: {recv}/{sent} ответов, потери {(sent - recv) / max(sent, 1) * 100:.1f}% ===")
            self.q.put(lambda: self._q_busy(False))
        threading.Thread(target=work, daemon=True).start()

    def _q_stream(self, args, title):
        self.q_ev.clear()
        self._q_busy(True)
        log_clear(self.q_text)
        self._q_log(f"> {' '.join(args)}\n")
        ev, holder = self.q_ev, self.q_holder

        def work():
            stream_lines(args, ev, holder, self._q_log)
            self._q_log(f"\n=== {title}: завершено ===")
            self.q.put(lambda: self._q_busy(False))
        threading.Thread(target=work, daemon=True).start()

    def _q_pathping(self):
        host = self.q_host.get().strip()
        self._q_stream(["pathping", "-n", "-q", "10", "-p", "100", host], "pathping")

    def _q_tracert(self):
        host = self.q_host.get().strip()
        self._q_stream(["tracert", "-d", "-h", "15", "-w", "800", host], "tracert")

    def _q_raw(self, args):
        def work():
            out = run_cmd(args, timeout=25)
            self.q.put(lambda: (log_clear(self.q_text),
                                log_append(self.q_text, f"> {' '.join(args)}\n\n{out}")))
        threading.Thread(target=work, daemon=True).start()

    # ============================ Вкладка 6: Скорость ============================
    def _build_speed(self):
        tab = ttk.Frame(self.nb)
        self.nb.add(tab, text="Скорость")

        # --- iperf3 ---
        ipf = ttk.LabelFrame(tab, text="iperf3 — реальная пропускная способность между устройствами")
        ipf.pack(fill="both", expand=True, pady=4)

        row1 = ttk.Frame(ipf)
        row1.pack(fill="x", pady=2)
        ttk.Label(row1, text="iperf3.exe:").pack(side="left")
        bundled = resource_path("iperf3.exe")
        default_iperf = bundled if os.path.isfile(bundled) else "iperf3.exe"
        self.iperf_path = tk.StringVar(value=default_iperf)
        ttk.Entry(row1, textvariable=self.iperf_path, width=40).pack(side="left", padx=4)
        ttk.Button(row1, text="Обзор…", command=self._browse_iperf).pack(side="left")
        self.iperf_mode = tk.StringVar(value="client")
        ttk.Radiobutton(row1, text="Клиент", variable=self.iperf_mode, value="client"
                        ).pack(side="left", padx=10)
        ttk.Radiobutton(row1, text="Сервер", variable=self.iperf_mode, value="server"
                        ).pack(side="left")

        row2 = ttk.Frame(ipf)
        row2.pack(fill="x", pady=2)
        ttk.Label(row2, text="Сервер (IP):").pack(side="left")
        self.iperf_host = tk.StringVar(value=self.subnet_base + ".50")
        ttk.Entry(row2, textvariable=self.iperf_host, width=15).pack(side="left", padx=4)
        ttk.Label(row2, text="Порт:").pack(side="left")
        self.iperf_port = tk.IntVar(value=5201)
        ttk.Entry(row2, textvariable=self.iperf_port, width=6).pack(side="left", padx=4)
        ttk.Label(row2, text="Время, с:").pack(side="left")
        self.iperf_t = tk.IntVar(value=10)
        ttk.Entry(row2, textvariable=self.iperf_t, width=4).pack(side="left", padx=4)
        ttk.Label(row2, text="Потоков:").pack(side="left")
        self.iperf_p = tk.IntVar(value=1)
        ttk.Spinbox(row2, from_=1, to=16, textvariable=self.iperf_p, width=4).pack(side="left", padx=4)
        self.iperf_rev = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="реверс (-R)", variable=self.iperf_rev).pack(side="left", padx=6)
        self.iperf_udp = tk.BooleanVar(value=False)
        ttk.Checkbutton(row2, text="UDP", variable=self.iperf_udp).pack(side="left")
        self.iperf_bw = tk.StringVar(value="100M")
        ttk.Entry(row2, textvariable=self.iperf_bw, width=6).pack(side="left", padx=2)

        row3 = ttk.Frame(ipf)
        row3.pack(fill="x", pady=2)
        self.iperf_start = ttk.Button(row3, text="Запуск", command=self._start_iperf)
        self.iperf_start.pack(side="left", padx=4)
        self.iperf_stop_btn = ttk.Button(row3, text="Стоп", state="disabled",
                                         command=self._stop_iperf)
        self.iperf_stop_btn.pack(side="left")
        self.iperf_sum = ttk.Label(row3, text="", foreground="#0d47a1",
                                   font=("Segoe UI", 9, "bold"))
        self.iperf_sum.pack(side="left", padx=12)

        self.iperf_text = ScrolledText(ipf, height=10, state="disabled", font=("Consolas", 9))
        self.iperf_text.pack(fill="both", expand=True, padx=4, pady=4)
        ttk.Label(ipf, text="Сервер: запустить эту же программу в режиме «Сервер» на втором ПК "
                            "(разрешить порт 5201 в брандмауэре). Нет iperf3 — скачайте с iperf.fr.",
                  foreground="#666").pack(anchor="w", padx=4)
        self.iperf_ev = self._new_event()
        self.iperf_holder = self._new_holder()

        # --- robocopy / SMB ---
        sf = ttk.LabelFrame(tab, text="Бытовой тест: копирование файла по SMB (robocopy)")
        sf.pack(fill="x", pady=4)
        r = ttk.Frame(sf)
        r.pack(fill="x", pady=2)
        ttk.Label(r, text="Файл (≥100 МБ):").pack(side="left")
        self.robo_file = tk.StringVar()
        ttk.Entry(r, textvariable=self.robo_file, width=45).pack(side="left", padx=4)
        ttk.Button(r, text="Обзор…", command=self._browse_robo).pack(side="left")
        ttk.Label(r, text="Куда (UNC/папка):").pack(side="left", padx=(10, 0))
        self.robo_dest = tk.StringVar(value=r"\\192.168.1.50\share")
        ttk.Entry(r, textvariable=self.robo_dest, width=30).pack(side="left", padx=4)
        self.robo_btn = ttk.Button(r, text="Тест", command=self._start_robo)
        self.robo_btn.pack(side="left", padx=4)
        ttk.Button(r, text="Стоп", command=self._stop_robo).pack(side="left")
        self.robo_text = ScrolledText(sf, height=6, state="disabled", font=("Consolas", 9))
        self.robo_text.pack(fill="x", padx=4, pady=4)
        ttk.Label(sf, text="Создать тестовый файл: fsutil file createnew C:\\test\\big.bin 1073741824. "
                           "Смотрите строку Speed в отчёте.", foreground="#666").pack(anchor="w", padx=4)
        self.robo_ev = self._new_event()
        self.robo_holder = self._new_holder()

    def _browse_iperf(self):
        p = filedialog.askopenfilename(filetypes=[("iperf3", "iperf3.exe"), ("Все файлы", "*.*")])
        if p:
            self.iperf_path.set(p)

    def _browse_robo(self):
        p = filedialog.askopenfilename()
        if p:
            self.robo_file.set(p)

    def _start_iperf(self):
        exe = self.iperf_path.get().strip() or "iperf3.exe"
        mode = self.iperf_mode.get()
        port = str(self.iperf_port.get())
        if mode == "server":
            args = [exe, "-s", "-p", port, "--forceflush"]
        else:
            args = [exe, "-c", self.iperf_host.get().strip(), "-p", port,
                    "-t", str(self.iperf_t.get()), "-P", str(self.iperf_p.get()),
                    "--forceflush"]
            if self.iperf_rev.get():
                args.append("-R")
            if self.iperf_udp.get():
                args += ["-u", "-b", self.iperf_bw.get().strip() or "100M"]
        self.iperf_ev.clear()
        log_clear(self.iperf_text)
        self.iperf_sum.configure(text="")
        self.iperf_start.configure(state="disabled")
        self.iperf_stop_btn.configure(state="normal")
        self.q.put(lambda: log_append(self.iperf_text, f"> {' '.join(args)}\n"))
        ev, holder = self.iperf_ev, self.iperf_holder

        def work():
            lines = []

            def on_line(l):
                lines.append(l)
                self.q.put(lambda l=l: log_append(self.iperf_text, l))
            stream_lines(args, ev, holder, on_line)
            if mode == "client":
                summ = [l for l in lines
                        if re.search(r"bits/sec.*(sender|receiver)", l)]
                text = "   |   ".join(s.strip() for s in summ[-2:]) if summ else "нет итоговых данных"
                self.q.put(lambda: self.iperf_sum.configure(text=text))
            self.q.put(lambda: (self.iperf_start.configure(state="normal"),
                                self.iperf_stop_btn.configure(state="disabled")))
        threading.Thread(target=work, daemon=True).start()

    def _stop_iperf(self):
        self.iperf_ev.set()
        p = self.iperf_holder.get("p")
        if p and p.poll() is None:
            p.terminate()

    def _start_robo(self):
        src = self.robo_file.get().strip()
        dest = self.robo_dest.get().strip()
        if not os.path.isfile(src):
            messagebox.showerror("Ошибка", "Выберите существующий файл.")
            return
        if not dest:
            return
        args = ["robocopy", os.path.dirname(src), dest, os.path.basename(src),
                "/NJH", "/NP", "/IS", "/R:1", "/W:1"]
        self.robo_ev.clear()
        log_clear(self.robo_text)
        self.robo_btn.configure(state="disabled")
        ev, holder = self.robo_ev, self.robo_holder

        def work():
            def on_line(l):
                self.q.put(lambda l=l: log_append(self.robo_text, l))
            on_line(f"> {' '.join(args)}")
            rc = stream_lines(args, ev, holder, on_line)
            on_line(f"\n=== robocopy код {rc} (0–7 — успех, ≥8 — ошибка). Смотрите строку Speed. ===")
            self.q.put(lambda: self.robo_btn.configure(state="normal"))
        threading.Thread(target=work, daemon=True).start()

    def _stop_robo(self):
        self.robo_ev.set()
        p = self.robo_holder.get("p")
        if p and p.poll() is None:
            p.terminate()


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # чёткость на HiDPI
    except Exception:
        pass
    App().mainloop()
