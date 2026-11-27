#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""V5100 自研刷机工具（替代原厂 Restore.exe；2026-10-04 起手）。

背景：原厂工具走 32 位 Jungo WinDriver 6.03（`\\.\WINDRVR6` + `WDU_*`），
64 位 Windows 装不了。这里用 **WinUSB(Zadig) + pyusb** 复刻同一套设备协议。

装驱动：用 Zadig 给 `VID_0930&PID_6504` 装 WinUSB（微软签名，64 位原生可用）。

用法：
    python usb_flash.py probe
    python usb_flash.py flash <secur.data、解密镜像或载荷> [--loader 加载器] [--header 镜像头] [--dry]
    python usb_flash.py flash-plus [Plus版secur.data] [--loader Plus版H20] [--dry]

协议见 docs/V5100_USB刷机协议.md。
"""
import argparse
import os
import struct
import sys
import time
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from pathlib import Path

import usb.core
import usb.util

from h20 import parse_hex
from secur_key import head_plain, unscramble

# pyusb 在 Windows 上需要一个 libusb-1.0.dll 后端；`libusb-package` 自带一份，
# 直接用它的路径，免得还要手动丢 DLL。
try:
    _override_dll = os.environ.get("V5100_LIBUSB_DLL")
    if _override_dll:
        from usb.backend import libusb1
        _dll_path = Path(_override_dll)
        _BACKEND = libusb1.get_backend(find_library=lambda _: str(_dll_path)) if _dll_path.is_absolute() else None
    else:
        import libusb_package
        _BACKEND = libusb_package.get_libusb1_backend()
except Exception:
    _BACKEND = None


VID = 0x0930
PID = 0x6504
PROJECT_DIR = Path(sys._MEIPASS) if getattr(sys, "frozen", False) else Path(__file__).resolve().parents[2]


class _LogTee:
    def __init__(self, console, log):
        self.console = console
        self.log = log

    def write(self, text):
        self.log.write(text)
        return self.console.write(text)

    def flush(self):
        self.log.flush()
        self.console.flush()


def find():
    dev = usb.core.find(idVendor=VID, idProduct=PID, backend=_BACKEND)
    return dev


def probe():
    dev = find()
    if dev is None:
        print("没找到设备 VID=0x%04X PID=0x%04X（请确认已进还原/下载模式、且用 Zadig 装了 WinUSB）"
              % (VID, PID))
        return 1
    print("设备: bus=%s addr=%s" % (dev.bus, dev.address))
    print("  idVendor=0x%04X idProduct=0x%04X bcdDevice=%s"
          % (dev.idVendor, dev.idProduct, dev.bcdDevice))
    try:
        cfg = dev.get_active_configuration()
    except Exception as e:
        print("  取配置失败：%s（可能需要先 set_configuration）" % e)
        cfg = None
    if cfg:
        for intf in cfg:
            print("  接口 %d: 类=0x%02X 子类=0x%02X 协议=0x%02X 端点数=%d"
                  % (intf.bInterfaceNumber, intf.bInterfaceClass,
                     intf.bInterfaceSubClass, intf.bInterfaceProtocol, intf.bNumEndpoints))
            for ep in intf:
                kind = {0: "ctrl", 1: "iso", 2: "bulk", 3: "int"}.get(ep.bmAttributes & 3, "?")
                print("     端点 0x%02X %s %s maxpacket=%d interval=%d"
                      % (ep.bEndpointAddress, kind,
                         "IN" if ep.bEndpointAddress & 0x80 else "OUT",
                         ep.wMaxPacketSize, ep.bInterval))
    return 0


def hexdump(b, n=64):
    return b[:n].hex(" ")


def load_capture(path, bus=1, dev=13):
    """从 USBPcap 的 .pcapng 里取出**按时间顺序**的操作序列：
       ('ctrl', rt, bReq, wValue, wIndex)  厂商控制请求
       ('out',  payload)                   bulk OUT
       ('in',   payload)                   bulk IN
       只取 bus/dev 指定的设备。"""
    import struct
    ev = []
    with open(path, "rb") as f:
        for t, d in blocks(f):
            if t != 6:                       # 只看 Enhanced Packet Block
                continue
            tshi, tslow = struct.unpack_from("<II", d, 4)      # EPB 时间戳（秒 + 微秒）
            caplen = struct.unpack_from("<I", d, 12)[0]
            pkt = d[20:20 + caplen]
            if len(pkt) < 28:
                continue
            hlen = struct.unpack_from("<H", pkt, 0)[0]
            b, v = struct.unpack_from("<HH", pkt, 17)
            ep = pkt[21]
            dl = struct.unpack_from("<I", pkt, 23)[0]
            if (b, v) != (bus, dev):
                continue
            pb = pkt[hlen:hlen + dl]
            ts = tshi + tslow / 1e6
            if ep in (0x01, 0x82):
                ev.append([("out" if ep == 0x01 else "in"), pb, ts])
            elif ep in (0x00, 0x80) and len(pb) == 8:
                rt, bq = pb[0], pb[1]
                wv, wi, wl = struct.unpack_from("<HHH", pb, 2)
                if (rt & 0x60) == 0x40:          # 厂商自定义请求
                    ev.append(["ctrl", rt, bq, wv, wi, wl, ts])
    return ev


def blocks(f):
    """遍历 pcapng 的块：(type, body)。"""
    import struct
    while True:
        h = f.read(8)
        if len(h) < 8:
            return
        t, l = struct.unpack("<II", h)
        if l < 12:
            return
        d = f.read(l - 12)
        f.read(4)
        if len(d) < l - 12:
            return
        yield t, d


def ctl_dump(path, bus=1, dev=13):
    """列出该设备**所有**控制传输（不管有没有数据阶段）+ bulk 端点号，
       用于确认"151 s 空档里主机是不是在轮询控制端点"（load_capture 会丢掉带数据的 ctrl）。"""
    import struct
    prev = None
    n = 0
    for t, d in blocks(open(path, "rb")):
        if t != 6:
            continue
        tshi, tslow = struct.unpack_from("<II", d, 4)
        caplen = struct.unpack_from("<I", d, 12)[0]
        pkt = d[20:20 + caplen]
        if len(pkt) < 28:
            continue
        hlen = struct.unpack_from("<H", pkt, 0)[0]
        info = pkt[16]
        status, func = struct.unpack_from("<IH", pkt, 10)
        b, v = struct.unpack_from("<HH", pkt, 17)
        ep = pkt[21]
        dl = struct.unpack_from("<I", pkt, 23)[0]
        if (b, v) != (bus, dev) or ep not in (0x00, 0x80):
            continue
        pb = pkt[hlen:hlen + dl]
        ts = tshi + tslow / 1e6
        dt = 0.0 if prev is None else ts - prev
        prev = ts
        n += 1
        setup = " ".join("%02x" % x for x in pb[:8])
        print("  ctrl#%03d t=%9.3f d=%8.3f info=0x%02X status=%d func=0x%04X ep=0x%02X len=%-4d setup=%s%s"
              % (n, ts, dt, info, status, func, ep, dl, setup,
                 (" data=" + pb[8:8 + 16].hex(" ")) if len(pb) > 8 else ""))
    print("  控制传输共 %d 条（bus=%d dev=%d）" % (n, bus, dev))


def dump_payload(cap, out_path, bus=1, dev=13):
    """把抓包里**喂给设备的数据载荷**按顺序拼成一个文件（跳过 31 B 命令包、
       以及命令阶段之前那份 14,272 B 加载器），同时写一张 `<out>.map` 说明
       每一包在文件里的偏移/长度/前面的命令，用来跟 `secur.data` 的逻辑流对账。"""
    from collections import Counter
    ev = load_capture(cap, bus, dev)
    seen_cmd = False
    last_cmd = (None, None)
    parts, segs = [], []
    off = 0
    for e in ev:
        if e[0] != "out":
            continue
        pb = e[1]
        if len(pb) == 31 and pb[:8] == b"USBC-GGV":
            seen_cmd = True
            last_cmd = (pb[15], struct.unpack_from("<H", pb, 8)[0])
            continue
        if not seen_cmd:                 # 命令阶段之前 = 加载器
            continue
        parts.append(pb)
        segs.append((off, len(pb), last_cmd[0], last_cmd[1]))
        off += len(pb)
    data = b"".join(parts)
    with open(out_path, "wb") as f:
        f.write(data)
    with open(out_path + ".map", "w", encoding="utf-8") as f:
        for o, n, c, cl in segs:
            f.write("%d %d %s %s\n" % (o, n, "0x%02X" % c if c is not None else "-",
                                       cl if cl is not None else -1))
    print("导出数据包 %d 个 / %d 字节 → %s" % (len(parts), len(data), out_path))
    c = Counter(len(p) for p in parts)
    for k, v in c.most_common(10):
        print("    长度 %-6d × %-6d = %d B" % (k, v, k * v))
    return data


def extract_consts(cap, out_dir, bus=1, dev=13):
    """从抓包里提取该次还原使用的加载器和镜像头：
       `usb_loader.bin`  = 14,272 B 设备侧加载器（命令阶段之前的裸传数据）
       `usb_hdr512.bin`  = 512 B 文件头（首字节 `v5100_cn` + 日期）"""
    ev = load_capture(cap, bus, dev)
    loader = bytearray()
    for e in ev:
        if e[0] == "out" and len(e[1]) == 31 and e[1][:8] == b"USBC-GGV":
            break                                   # 命令阶段开始
        if e[0] == "out":
            loader += e[1]
    hdr = None
    seen_cmd = False
    for e in ev:
        if e[0] != "out":
            continue
        pb = e[1]
        if len(pb) == 31 and pb[:8] == b"USBC-GGV":
            seen_cmd = True
            continue
        if seen_cmd and len(pb) == 512:
            hdr = pb
            break
    os.makedirs(os.path.dirname(os.path.join(out_dir, "x")) or ".", exist_ok=True)
    pl = os.path.join(out_dir, r"usb_loader.bin")
    ph = os.path.join(out_dir, r"usb_hdr512.bin")
    open(pl, "wb").write(bytes(loader))
    open(ph, "wb").write(bytes(hdr))
    print("加载器 %d B → %s" % (len(loader), pl))
    print("文件头 512 B → %s（%s）" % (ph, hdr[:24].hex(" ")))


def build_payload(dec, hdr512):
    """把"解密后的容器镜像"编成设备要的载荷（2026-10-04 第 40 轮：与抓包逐字节相同）。

    容器镜像 = [64 B 头] + N × 16,900 B 记录，每条记录 = [u32 标签][16,896 B]；
    16,896 = 32 × 528，每页 528 = 512 数据 + 16 冗余。
    载荷 = [512 B 文件头] + 每条记录 [512 B 元数据][32,768 B 块]，
    块 = 32 × (数据 512 + 冗余 16 + FF×496)。"""
    if len(hdr512) != 512:
        raise ValueError("文件头必须是 512 B")
    body = dec[64:]
    if len(body) % 16900:
        raise ValueError("镜像不是 [64 B 头] + N×16900：len=%d" % len(dec))
    nrec = len(body) // 16900
    out = bytearray(hdr512)
    for j in range(nrec):
        rec = body[16900 * j:16900 * (j + 1)]
        out += rec[:4] + b"\xff" * 508
        rd = rec[4:]
        for k in range(32):
            out += rd[528 * k:528 * k + 512]
            out += rd[528 * k + 512:528 * k + 528]
            out += b"\xff" * 496
    return bytes(out), nrec


def diag():
    """设备进还原模式后"到底收不收东西"的逐步探针（不触发擦除）。
       用来分辨：端点根本不收 / 只收命令包 / 收加载器。"""
    d = open_dev()
    if d is None:
        print("找不到设备")
        return 1
    print("设备: bus=%s addr=%s" % (d.bus, d.address))

    def t(desc, fn):
        s = time.time()
        try:
            r = fn()
            el = time.time() - s
            print("  %-46s ok（%.2f s）%s" % (desc, el,
                  ("→ " + r.hex(" ")) if isinstance(r, (bytes, bytearray)) else ""))
            return True, r
        except Exception as ex:
            print("  %-46s 失败（%.2f s）：%s" % (desc, time.time() - s, ex))
            return False, None

    t("ctrl 0x40/0x00", lambda: d.ctrl_transfer(0x40, 0x00, 0, 0, None, timeout=3000))
    t("读设备 ID(15 B)", lambda: bytes(d.read(0x82, 15, timeout=3000)))
    t("再读 1 B（看设备还有没有话要说）", lambda: bytes(d.read(0x82, 1, timeout=300)))
    t("写 64 B 空包到 EP1", lambda: d.write(0x01, b"\x00" * 64, timeout=3000))
    t("写 512 B 空包到 EP1", lambda: d.write(0x01, b"\x00" * 512, timeout=3000))
    t("写 4096 B 空包到 EP1", lambda: d.write(0x01, b"\x00" * 4096, timeout=3000))
    t("发 cmd 0x25 查询包(31 B)", lambda: d.write(0x01, _cmd_pkt(0x25, 8), timeout=3000))
    t("收 8 B 查询应答", lambda: bytes(d.read(0x82, 8, timeout=3000)))
    t("收 13 B ACK", lambda: bytes(d.read(0x82, 13, timeout=3000)))
    return 0


def _cmd_pkt(cmd, length):
    p = bytearray(31)
    p[0:8] = b"USBC-GGV"
    p[8] = length & 0xFF
    p[9] = (length >> 8) & 0xFF
    if cmd == 0x25:
        p[12] = 0x80
    p[14] = 0x0A
    p[15] = cmd
    p[23] = (length >> 9) & 0xFF          # 0x2A：长度/512
    return bytes(p)


def _h20_wire_data(path):
    """将连续的 RAM 加载器编码成带 0x3A 起始符的二进制 HEX 记录。"""
    records, _, stats = parse_hex(path)
    if stats["bad"]:
        line, reason, _ = stats["bad"][0]
        raise ValueError("%s 第 %d 行：%s" % (path, line, reason))
    if set(stats["types"]) != {0, 1} or stats["types"][1] != 1 or records[-1][1] != 1:
        raise ValueError("%s：需要数据记录和末尾的一条 EOF 记录" % path)
    wire = bytearray()
    end = 0x3000
    for line, kind, addr, data in records:
        if kind == 0:
            if addr != end or not data or end + len(data) > 0x5800:
                raise ValueError("%s 第 %d 行：加载器地址不连续或超出 0x3000–0x57FF" % (path, line))
            end += len(data)
        record = struct.pack(">BHB", len(data), addr, kind) + data
        wire += b":" + record + bytes((-sum(record) & 0xFF,))
    return bytes(wire)


def _image_record_count(head, size):
    sector_size, sectors_per_record, count = struct.unpack_from("<III", head, 0x20)
    if (sector_size, sectors_per_record) != (528, 32) or not count or size != 64 + count * 16900:
        raise ValueError("镜像的扇区布局或记录数与实际文件长度不符")
    return count


def flash_plus(image_path=None, erase_wait=150.0, dry=False, force=False,
               paced=True, page_ack=True, loader_path=None, check_model=False):
    """用 Plus 加载器还原原厂 v5100+ secur.data。"""
    project = PROJECT_DIR
    assets = project.parent
    if loader_path is None:
        bundled = project / "loaders" / "user_saveself_plus.h20"
        loader_path = bundled if bundled.is_file() else assets / "user_saveself_plus.h20"
    if image_path is None:
        image_path = assets / "序列号15位的机器用初始还原数据" / "secur.data"
    loader = _h20_wire_data(loader_path)
    raw = Path(image_path).read_bytes()
    if len(raw) < 64:
        raise ValueError("Plus 镜像缺少完整的 64 B 文件头")
    head = head_plain(raw)
    if head[:16].rstrip(b"\0") != b"v5100+":
        raise ValueError("Plus 还原需要产品 ID 为 v5100+ 的原厂 secur.data")
    count = _image_record_count(head, len(raw))

    print("Plus 镜像 %s" % image_path)
    print("产品 v5100+，版本 %s，记录 %d 条，正在解码……"
          % (head[16:32].rstrip(b"\0").decode("ascii", "replace"), count), flush=True)
    dec, _ = unscramble(raw)
    del raw
    previous = -1
    # 1024 个物理块，每个块容纳 8 条镜像记录。
    for offset in range(64, len(dec), 16900):
        tag, = struct.unpack_from("<I", dec, offset)
        if not previous < tag < 8192:
            raise ValueError("Plus 镜像记录 %d 的块标签 %d 无效"
                             % ((offset - 64) // 16900 + 1, tag))
        previous = tag
    payload, _ = build_payload(dec, head.ljust(512, b"\xff"))
    print("镜像 %d B → 载荷 %d B（记录 %d 条）" % (len(dec), len(payload), count))
    return _flash_payload(payload, loader, loader_path, erase_wait, dry, force,
                          retry_writes=False, paced=paced, page_ack=page_ack,
                          expected_cpu_id=b"TMP92CH21FG+" if check_model else None)


def flash(dec_path, bus=None, dev=None, loader_path=None, hdr_path=None,
          erase_wait=150.0, dry=False, force=False, check_model=False):
    """使用普通版 secur.data、已解码容器或已打包的 USB 载荷还原。"""
    project = PROJECT_DIR
    captures = project / "out" / "v5100_h20"
    if loader_path is None:
        bundled = project / "loaders" / "user_saveself.h20"
        loader_path = bundled if bundled.is_file() else captures / "usb_loader.bin"
    dec = Path(dec_path).read_bytes()
    unlocked_head = head_plain(dec) if len(dec) >= 64 else b""
    if dec.startswith(b"v5100+\0") or unlocked_head.startswith(b"v5100+\0"):
        raise ValueError("检测到 Plus 镜像，请用 flash-plus 并提供原厂 Plus secur.data")
    if len(dec) == 173622272:
        payload = dec
        print("输入是现成的载荷，直接刷")
    else:
        if unlocked_head.startswith(b"v5100_cn\0"):
            _image_record_count(unlocked_head, len(dec))
            print("正在解码普通版 secur.data……", flush=True)
            dec, _ = unscramble(dec)
        if hdr_path is not None:
            hdr = Path(hdr_path).read_bytes()
        elif dec.startswith(b"v5100_cn\0") and len(dec) >= 64:
            _image_record_count(dec[:64], len(dec))
            hdr = dec[:64].ljust(512, b"\xff")
        else:
            hdr = (captures / "usb_hdr512.bin").read_bytes()
        payload, nrec = build_payload(dec, hdr)
        print("镜像 %d B → 载荷 %d B（记录 %d 条）" % (len(dec), len(payload), nrec))
    loader_path = Path(loader_path)
    loader = _h20_wire_data(loader_path) if loader_path.suffix.lower() == ".h20" else loader_path.read_bytes()
    return _flash_payload(payload, loader, loader_path, erase_wait, dry, force,
                          expected_cpu_id=b"TMP92CH21FG" if check_model else None)


def _flash_payload(payload, loader, loader_path, erase_wait, dry, force,
                   retry_writes=True, paced=False, page_ack=False, expected_cpu_id=None):
    # 0x02 的 setup 字节按高位、低位传长度，PyUSB 的 wIndex 按小端序序列化。
    loader_index = int.from_bytes(len(loader).to_bytes(2, "big"), "little")
    records, extra = divmod(len(payload) - 512, 33280)
    if records < 0 or extra:
        raise ValueError("USB 载荷必须由 512 B 文件头和完整的 33,280 B 记录组成")
    write_size = 4096 if page_ack else 32768
    units = 1 + records * (1 + 32768 // write_size)
    print("加载器 %d B（%s），wIndex=0x%04X" % (len(loader), os.path.basename(loader_path), loader_index))
    print("载荷单元 %d 个（文件头 + 每条记录的元数据和数据）" % units)
    if page_ack:
        print("逐页确认：每条 0x2A 数据命令 4096 B，收到 ACK 后发送下一页")
    bulk_size = 1024 if paced else 4096
    if paced:
        print("低速传输：每次 USB 写入最多 1024 B，同一数据块内相邻写入间隔 1 ms")
    else:
        print("标准传输：每次 USB 数据写入最多 4096 B")
    if dry:
        print("--dry：只做本地检查，不碰设备")
        return 0

    d = open_dev()
    if d is None:
        print("找不到设备（VID 0930/PID 6504）—— 请确认设备已进还原模式、Zadig 装了 WinUSB")
        return 1
    print("设备: bus=%s addr=%s" % (d.bus, d.address))

    def write_exact(data, timeout=300000):
        sent = d.write(0x01, data, timeout=timeout)
        if sent != len(data):
            raise IOError("USB 短写：已发送 %d/%d B" % (sent, len(data)))

    # 1) 握手 + 下载加载器 + 让加载器开跑（逐步打点；超时跟 replay 一样给足）
    def hs(desc, fn, show=False):
        t = time.time()
        print("  [握手] %s …" % desc)
        try:
            r = fn()
        except Exception as ex:
            print("     失败（耗时 %.1f s）：%s" % (time.time() - t, ex))
            raise
        el = time.time() - t
        extra = ""
        if show:
            extra = " → %s" % (r.hex(" ") if isinstance(r, (bytes, bytearray)) else r)
        print("     ok（耗时 %.2f s）%s" % (el, extra))
        return r

    try:
        hs("ctrl 0x40/0x00（问设备在不在）",
           lambda: d.ctrl_transfer(0x40, 0x00, 0, 0, None, timeout=300000))
        dev_id = hs("读设备 ID（15 B）", lambda: bytes(d.read(0x82, 15, timeout=300000)), True)
        cpu_id = dev_id.rstrip(b" \0")
        print("  CPU ID: %s" % cpu_id.decode("ascii", "replace"))
        if expected_cpu_id is not None and cpu_id != expected_cpu_id:
            print("设备识别串与所选镜像不匹配，已停止。镜像要求 %s。"
                  % expected_cpu_id.decode("ascii"))
            return 1
        hs("ctrl 0x40/0x02 wIndex=0x%04X（准备收加载器）" % loader_index,
           lambda: d.ctrl_transfer(0x40, 0x02, 0, loader_index, None, timeout=300000))
        # ★ 先花最多 5 s 判断"到底在不在下载模式"（2026-10-05 第 84 轮补）：
        #   下载模式：第一块 4096 B 0.00~0.02 s（§41.6）；
        #   正常模式（系统能开机时那个**同 VID/PID** 设备，§41.2）：写 EP1 一直不 ACK，
        #   旧代码会在这里干等 300 s×4 块。这里超时就立刻停，并给出明确判据。
        t0 = time.time()
        try:
            write_exact(loader[:4096], timeout=5000)
        except Exception as ex:
            el = time.time() - t0
            print("  ✗ 第一块加载器写入失败（耗时 %.1f s）：%s" % (el, ex))
            print("    ⇒ 设备没进【还原/下载模式】。请按 §41.5 的按键法重来：")
            print("      按住 桌面+F2 → RESET → 进度条 → 松手 → 清除数据 Y → N → RESET")
            print("      → 看到「系统损坏」→ 再 RESET 一次。")
            return 1
        el = time.time() - t0
        if el > 5.0:
            print("  ✗ 第一块加载器写入耗时 %.1f s（下载模式下应 < 0.1 s）" % el)
            print("    ⇒ 设备没进下载模式：现在连着的是【系统正常】时的同 VID/PID 设备（§41.2），")
            print("      它肯回 CPU ID 但不接加载器。请按 §41.5 的按键法重来一次再刷。")
            return 1
        print("  [握手] 写加载器 4096/%d（4096 B） …\n     ok（耗时 %.2f s）→ 已确认在下载模式"
              % (len(loader), el))
        for o in range(4096, len(loader), 4096):
            chunk = loader[o:o + 4096]
            hs("写加载器 %d/%d（%d B）" % (o + len(chunk), len(loader), len(chunk)),
               lambda: write_exact(chunk))
        hs("ctrl 0x40/0x04（让加载器开跑）",
           lambda: d.ctrl_transfer(0x40, 0x04, 0, 0, None, timeout=300000))
        boot = hs("读加载器应答（1 B）", lambda: bytes(d.read(0x82, 1, timeout=300000)), True)
        # 抓包（`IN 00`）与原厂日志（`Receive result data: 0x0`）都是 00；
        # 实测 0x06 时加载器没跑起来（擦完 flash 后设备不会重新枚举）——
        # 多半是"进下载模式之后、正式刷机之前"有别的程序往 EP1 写过杂散数据。
        if boot != b"\x00" and not force:
            print("⚠ 加载器应答是 %s，不是原厂日志/抓包里的 00 ⇒ 加载器多半没跑起来，先停。"
                  % boot.hex(" "))
            print("  → 请【重新进一次还原模式】（桌面+F2 → …），然后**直接**跑 flash；"
                  "中间别再跑 diag（它会往 EP1 写空包）。")
            print("  （确实想继续就加 `--force`。）")
            return 1
    except (usb.core.USBError, IOError) as ex:
        print("握手/下载加载器失败：%s —— 请重新进还原模式后再试" % ex)
        return 1

    # 2) 等设备擦完 flash（会掉线重连），再重新打开
    print("等待设备擦除 NAND，观察 USB 重连（最多 %.0f s）……" % erase_wait)
    t0 = time.time()
    gone = False
    last = None
    while time.time() - t0 < erase_wait:
        nd = find()
        if nd is None:
            gone = True
        elif gone or (nd.bus, nd.address) != (d.bus, d.address):
            print("  %.0f s：设备已重新枚举（bus=%s addr=%s）" % (time.time() - t0, nd.bus, nd.address))
            break
        left = int(erase_wait - (time.time() - t0))
        if left % 15 == 0 and left != last:
            last = left
            print("  还要 %d s" % left)
        time.sleep(1.0)
    time.sleep(2.0)
    nd = reopen_dev(d, wait_s=180.0)
    if nd is None:
        print("等不到设备回来 —— 可能要重新进还原模式")
        return 1
    d = nd
    print("设备就绪: bus=%s addr=%s" % (d.bus, d.address))

    # 3) 逐单元下发；查询可以重试，普通版保留前 8 个写入单元的重试行为。
    def expect_ack(step):
        got = bytes(d.read(0x82, 13, timeout=300000))
        if got != b"USBS-GGV" + b"\x00" * 5:
            raise IOError("第 %d 步应答不符：%s" % (step, got.hex(" ")))
        return got

    # 每条镜像记录只发一次元数据。Plus 的 NAND 游标跨 0x2A 命令保留。
    seq = [("meta", 512, 0)]
    for off in range(512, len(payload), 33280):
        seq.append(("meta", 512, off))
        for data_off in range(0, 32768, write_size):
            seq.append(("blk", write_size, off + 512 + data_off))

    # 3a) 先发那条查询（原厂工具擦完 flash 后就是先发它，设备回 8 B + ACK）
    for attempt in range(4):
        try:
            write_exact(_cmd_pkt(0x25, 8))
            info = bytes(d.read(0x82, 8, timeout=300000))
            expect_ack(0)
            print("设备信息 %s" % info.hex(" "))
            break
        except (usb.core.USBError, IOError) as ex:
            if attempt >= 3:
                print("查询失败（%s）—— 请重新进还原模式后整刷一遍" % ex)
                return 1
            print("查询失败（%s）→ 重新打开设备后重试 %d/3" % (ex, attempt + 1))
            clear_stall(d)
            nd = reopen_dev(d, wait_s=120.0)
            if nd is None:
                print("  重新打开失败（等不到设备）")
                return 1
            d = nd

    # 3b) 逐单元下发
    step = 0
    print("要下发 %d 个载荷单元" % len(seq))
    t0 = time.time()
    write_attempts = 4 if retry_writes else 1
    for kind, size, off in seq:
        step += 1
        for attempt in range(write_attempts):
            unit_started = time.monotonic()
            phase = "command OUT EP1"
            try:
                write_exact(_cmd_pkt(0x2A, size))
                for c in range(0, size, bulk_size):
                    end = min(c + bulk_size, size)
                    phase = "payload OUT EP1 %d–%d/%d B" % (c + 1, end, size)
                    if paced and c:
                        time.sleep(0.001)
                    write_exact(payload[off + c:off + end])
                phase = "ACK IN EP2"
                expect_ack(step)
                break
            except (usb.core.USBError, IOError) as ex:
                if attempt + 1 == write_attempts or step > 8:
                    unit = "镜像头"
                    if off:
                        record = (off - 512) // 33280
                        tag, = struct.unpack_from("<I", payload, 512 + record * 33280)
                        unit = "记录 %d，块标签 %d，%s" % (
                            record + 1, tag, "数据块" if kind == "blk" else "元数据")
                        if page_ack and kind == "blk":
                            data_off = (off - 512) % 33280 - 512
                            unit += "，第 %d/8 页" % (1 + data_off // write_size)
                    print("第 %d/%d 步失败（%s），阶段 %s，本步耗时 %.2f s"
                          % (step, len(seq), unit, phase, time.monotonic() - unit_started))
                    print("  %s (libusb=%s)，上一步已确认 %d" % (
                        ex, getattr(ex, "backend_error_code", None), step - 1))
                    try:
                        visible = find()
                    except usb.core.USBError as probe_error:
                        print("  失败后 USB 枚举查询出错：%s" % probe_error)
                    else:
                        if visible is None:
                            print("  失败后 USB 设备已不可见")
                        else:
                            print("  失败后 USB 仍可见：bus=%s addr=%s" % (visible.bus, visible.address))
                            if (visible.bus, visible.address) == (d.bus, d.address):
                                for ep in (0x01, 0x82):
                                    try:
                                        status = bytes(d.ctrl_transfer(0x82, 0, 0, ep, 2, timeout=1500))
                                    except usb.core.USBError as status_error:
                                        print("  EP 0x%02X GET_STATUS 失败：%s" % (ep, status_error))
                                    else:
                                        print("  EP 0x%02X GET_STATUS %s" % (ep, status.hex(" ") or "空应答"))
                    print("  本次还原停止。重新进入还原模式后可从头重试。")
                    return 1
                print("第 %d 步失败（%s）→ 重新打开设备后重试 %d/3" % (step, ex, attempt + 1))
                clear_stall(d)
                nd = reopen_dev(d, wait_s=120.0)
                if nd is None:
                    print("  重新打开失败（等不到设备）")
                    return 1
                d = nd
        if step <= 3 or step % 200 == 0:
            el = time.time() - t0
            print("  ...%d/%d 单元（%.0f s，预计还要 %.0f s）"
                  % (step, len(seq), el, el / step * (len(seq) - step)))
    print("刷机完成：%d 个单元，用时 %.1f s" % (len(seq), time.time() - t0))
    return 0


def devs_dump(path):
    """列出整个抓包里出现过的 (bus, dev)，以及各自的活跃时间范围与包数。
       用来判断"设备在擦 flash 期间是不是重新枚举换了地址"。"""
    import struct
    stat = {}
    total = 0
    for t, d in blocks(open(path, "rb")):
        if t != 6:
            continue
        tshi, tslow = struct.unpack_from("<II", d, 4)
        caplen = struct.unpack_from("<I", d, 12)[0]
        pkt = d[20:20 + caplen]
        if len(pkt) < 28:
            continue
        b, v = struct.unpack_from("<HH", pkt, 17)
        ts = tshi + tslow / 1e6
        total += 1
        s = stat.setdefault((b, v), [0, ts, ts, []])
        s[0] += 1
        s[1] = min(s[1], ts)
        s[2] = max(s[2], ts)
        s[3].append(ts)
    print("总共 %d 条记录，%d 个 (bus,dev)：" % (total, len(stat)))
    for (b, v), s in sorted(stat.items()):
        print("  bus=%d dev=%-3d 包数=%-7d t=%9.3f .. %9.3f（跨度 %8.3f s）"
              % (b, v, s[0], s[1], s[2], s[2] - s[1]))


def hdr_dump(path, bus=1, dev=13, lo=0, hi=20):
    """打印前若干条记录（任意端点）的 USBPcap 伪头，判读 info 位：
       info & 0x01 == 0 → IRP 下行（submit，时间戳=发出时刻）
       info & 0x01 != 0 → IRP 完成（complete，时间戳=完成时刻）
       这决定了"151 s 空档"是主机在等，还是一次写入卡了 151 s。"""
    import struct
    prev = None
    i = -1
    for t, d in blocks(open(path, "rb")):
        if t != 6:
            continue
        tshi, tslow = struct.unpack_from("<II", d, 4)
        caplen = struct.unpack_from("<I", d, 12)[0]
        pkt = d[20:20 + caplen]
        if len(pkt) < 28:
            continue
        hlen = struct.unpack_from("<H", pkt, 0)[0]
        info = pkt[16]
        status, func = struct.unpack_from("<IH", pkt, 10)
        b, v = struct.unpack_from("<HH", pkt, 17)
        ep = pkt[21]
        dl = struct.unpack_from("<I", pkt, 23)[0]
        if (b, v) != (bus, dev):
            continue
        i += 1
        ts = tshi + tslow / 1e6
        dt = 0.0 if prev is None else ts - prev
        prev = ts
        if not (lo <= i <= hi):
            continue
        pb = pkt[hlen:hlen + dl]
        print("  #%03d t=%9.3f d=%7.3f info=0x%02X status=0x%08X func=0x%04X ep=0x%02X len=%-6d %s"
              % (i, ts, dt, info, status, func, ep, dl, pb[:12].hex(" ")))


def timeline(ev, n=40):
    """打印前 n 个事件 + 两两时间差，用来对齐"抓包里那 151 s 停顿"在序列里的位置。"""
    prev = None
    for i, e in enumerate(ev[:n]):
        ts = e[-1]
        dt = 0.0 if prev is None else ts - prev
        prev = ts
        if e[0] == "ctrl":
            _, rt, bq, wv, wi, wl = e[0:6]
            print("  #%03d t=%9.3f d=%7.3f  CTRL rt=0x%02X bReq=0x%02X wValue=0x%04X wIndex=0x%04X wLen=%d"
                  % (i, ts, dt, rt, bq, wv, wi, wl))
        else:
            pb = e[1]
            extra = ""
            if e[0] == "out" and len(pb) >= 16 and pb[:8] == b"USBC-GGV":
                extra = " [cmd=0x%02X cmdlen=%d] cmd=%s" % (
                    pb[15], struct.unpack_from("<H", pb, 8)[0], pb[8:31].hex(" "))
            print("  #%03d t=%9.3f d=%7.3f  %-3s len=%-6d %s%s"
                  % (i, ts, dt, e[0].upper(), len(pb), pb[:12].hex(" "), extra))
    gaps = sorted(((ev[i][-1] - ev[i - 1][-1], i) for i in range(1, len(ev))), reverse=True)
    print("  最大空档（前 8）：")
    for g, i in gaps[:8]:
        print("    %9.3f s   #%d(%s) → #%d(%s)"
              % (g, i - 1, ev[i - 1][0], i, ev[i][0]))


def open_dev():
    d = find()
    if d is None:
        return None
    try:
        d.set_configuration()
    except Exception:
        pass
    return d


def _dev_alive(d):
    """用一个 GET_DESCRIPTOR(device) 探一下句柄是不是还活着（设备重新枚举后旧句柄会失效）。"""
    try:
        d.ctrl_transfer(0x80, 0x06, 0x0100, 0, 18, timeout=2000)
        return True
    except Exception:
        return False


def reopen_dev(old, wait_s=60.0):
    """关掉旧句柄，重新 find + set_configuration。

    为什么必须重新打开：抓包里 `IN 00` 之后主机**整整 151.4 s 没发任何东西**
    （见 usb_flash.py ctl/timeline：OUT 记录是 `info=0 status=0xFFFFFFFF` = 发出时刻，
    所以那不是"一次写卡了 151 s"，是真没发）。空档结束后主机做了一串
    `GET_DESCRIPTOR(config)` + `SET_CONFIGURATION 0/1`（抓包第 29~42 条，func=0x0032
    = 工具自己的 WinDriver 打开动作）。也就是说设备在擦 flash 时掉线/重连（或被复位了管道），
    **旧句柄已经不能用**，继续写就是 `[Errno 32] Pipe error`。所以这里照做：扔掉旧句柄重新开。
    """
    try:
        if old is not None:
            usb.util.dispose_resources(old)
    except Exception:
        pass
    t0 = time.time()
    while True:
        d = find()
        if d is not None and _dev_alive(d):
            try:
                d.set_configuration()
            except Exception:
                pass
            return d
        if time.time() - t0 >= wait_s:
            return None
        time.sleep(0.5)


def clear_stall(d):
    for ep in (0x01, 0x82):
        try:
            d.clear_halt(ep)
        except Exception:
            pass


def sleep_report(sec, why):
    """长等待要报进度，免得看着像死机（151 s 那段是设备在擦 flash）。"""
    t0 = time.time()
    while True:
        left = sec - (time.time() - t0)
        if left <= 0:
            return
        print("      ...%s：还要 %.0f s" % (why, left))
        time.sleep(min(15.0, left))


def replay(cap, bus, dev, dry=False, pace=True, retry=2):
    ev = load_capture(cap, bus, dev)
    nout = sum(1 for e in ev if e[0] == "out")
    nin = sum(1 for e in ev if e[0] == "in")
    nctl = len(ev) - nout - nin
    print("抓包里有 bulk 事件 %d 个（OUT %d / IN %d）+ 厂商控制请求 %d 个"
          % (len(ev), nout, nin, nctl))
    if dry:
        for i, e in enumerate(ev[:20]):
            if e[0] == "ctrl":
                _, rt, bq, wv, wi, wl = e[0:6]
                print("  #%02d CTRL rt=0x%02X bReq=0x%02X wValue=0x%04X wIndex=0x%04X wLen=%d"
                      % (i, rt, bq, wv, wi, wl))
            else:
                print("  #%02d %-3s len=%-6d %s"
                      % (i, e[0].upper(), len(e[1]), e[1][:12].hex(" ")))
        return 0

    # 数据阶段从第一条 cmd 0x2A(len=0x8000) 开始；之前的步骤允许"重开设备后重试"，
    # 之后一律不重试（中途重试会重复/错位写入，只能整刷一遍）。
    stream_from = len(ev)
    for i, e in enumerate(ev):
        if (e[0] == "out" and len(e[1]) >= 31 and e[1][:8] == b"USBC-GGV"
                and e[1][15] == 0x2A and struct.unpack_from("<H", e[1], 8)[0] == 0x8000):
            stream_from = i
            break

    if ev:
        print("按抓包时间轴预计 ~%.0f s（最长一段空档 = 设备擦 flash，主机干等）"
              % (ev[-1][-1] - ev[0][-1]))
    d = open_dev()
    if d is None:
        print("找不到设备（VID 0930/PID 6504）—— 请确认设备已进还原模式、Zadig 装了 WinUSB")
        return 1
    print("设备: bus=%s addr=%s（数据阶段起点 #%d）" % (d.bus, d.address, stream_from))

    t0 = time.time()
    prev_ts = None
    retried = []
    for i, e in enumerate(ev):
        kind = e[0]
        ts = e[-1]
        if prev_ts is not None:
            gap = ts - prev_ts
            if gap > 5.0:
                print("  ...第 %d 步之前抓包空了 %.1f s（设备擦 flash / 忙）" % (i, gap))
                if pace:
                    sleep_report(min(gap, 300.0), "等设备")
            if gap > 60.0:
                # 抓包里这里主机重新打开了一遍设备（设备刚重新枚举过）
                nd = reopen_dev(d, wait_s=180.0)
                if nd is None:
                    print("  重新打开设备失败（等不到设备）—— 可能要重新进还原模式")
                    return 1
                d = nd
                print("  ...已重新打开设备: bus=%s addr=%s" % (d.bus, d.address))
        prev_ts = ts

        tries = retry if i < stream_from else 0
        ok, err = False, None
        for attempt in range(tries + 1):
            try:
                if kind == "ctrl":
                    _, rt, bq, wv, wi, wl = e[0:6]
                    d.ctrl_transfer(rt, bq, wv, wi, wl if wl else None, timeout=300000)
                elif kind == "out":
                    # OUT：整包写；底层按 maxpacket 分片，设备忙就 NAK，最多等 300 s
                    d.write(0x01, e[1], timeout=300000)
                else:
                    want = e[1]
                    got = d.read(0x82, len(want), timeout=300000)
                    got = bytes(got) if got else b""
                    if got != want:
                        print("  第 %d 步应答不符：期望 %s，收到 %s"
                              % (i, want.hex(" "), got.hex(" ")))
                        return 1
                ok = True
                break
            except usb.core.USBError as ex:
                err = ex
                if attempt >= tries:
                    break
                print("  第 %d 步失败（%s）→ 重新打开设备后重试 %d/%d"
                      % (i, ex, attempt + 1, tries))
                clear_stall(d)
                nd = reopen_dev(d)
                if nd is None:
                    print("  重新打开设备失败（等不到设备）—— 可能要重新进还原模式")
                    return 1
                d = nd
                retried.append(i)
        if not ok:
            print("  第 %d 步最终失败：%s" % (i, err))
            nd = find()
            print("  现在设备状态：%s"
                  % ("找不到" if nd is None else "bus=%s addr=%s" % (nd.bus, nd.address)))
            print("  → 回放不能断点续传：请重新进还原模式后整刷一遍")
            return 1
        if (i % 500) == 0:
            print("  ...已回放 %d/%d（%.1f s）" % (i, len(ev), time.time() - t0))
    print("回放完成：%d 个事件，用时 %.1f s" % (len(ev), time.time() - t0))
    if retried:
        print("⚠ 中途重开过设备 %d 次（第 %s 步）——建议再整刷一遍确认设备稳定"
              % (len(retried), retried[:10]))
    return 0


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    cmd = sys.argv[1]
    if cmd == "probe":
        return probe()
    if cmd == "replay":
        if len(sys.argv) < 3:
            print("用法: usb_flash.py replay <cap.pcapng> [--dry] [--bus N] [--dev N]"
                  " [--nopace] [--retry K]")
            return 2
        cap = sys.argv[2]
        bus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else 1
        dev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else 13
        retry = int(sys.argv[sys.argv.index("--retry") + 1]) if "--retry" in sys.argv else 2
        return replay(cap, bus, dev, dry=("--dry" in sys.argv),
                      pace=("--nopace" not in sys.argv), retry=retry)
    if cmd == "timeline":
        if len(sys.argv) < 3:
            print("用法: usb_flash.py timeline <cap.pcapng> [--bus N] [--dev N] [--n K]")
            return 2
        cap = sys.argv[2]
        bus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else 1
        dev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else 13
        n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 40
        ev = load_capture(cap, bus, dev)
        print("事件 %d 个（bus=%d dev=%d）" % (len(ev), bus, dev))
        timeline(ev, n)
        return 0
    if cmd == "ctl":
        if len(sys.argv) < 3:
            print("用法: usb_flash.py ctl <cap.pcapng> [--bus N] [--dev N]")
            return 2
        cap = sys.argv[2]
        bus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else 1
        dev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else 13
        ctl_dump(cap, bus, dev)
        return 0
    if cmd == "hdr":
        cap = sys.argv[2]
        bus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else 1
        dev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else 13
        lo = int(sys.argv[sys.argv.index("--lo") + 1]) if "--lo" in sys.argv else 0
        hi = int(sys.argv[sys.argv.index("--hi") + 1]) if "--hi" in sys.argv else 20
        hdr_dump(cap, bus, dev, lo, hi)
        return 0
    if cmd == "devs":
        devs_dump(sys.argv[2])
        return 0
    if cmd == "payload":
        cap = sys.argv[2]
        out_path = sys.argv[3] if len(sys.argv) > 3 else r"out\v5100_h20\usb_payload.bin"
        bus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else 1
        dev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else 13
        dump_payload(cap, out_path, bus, dev)
        return 0
    if cmd == "extract":
        cap = sys.argv[2]
        out_dir = sys.argv[3] if len(sys.argv) > 3 else r"out\v5100_h20"
        bus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else 1
        dev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else 13
        extract_consts(cap, out_dir, bus, dev)
        return 0
    if cmd == "diag":
        print("注意：diag 会往 EP1 写几个空包，跑完必须【重新进一次还原模式】再 flash。")
        return diag()
    if cmd in ("flash", "flash-plus"):
        parser = argparse.ArgumentParser(prog="usb_flash.py " + cmd)
        if cmd == "flash-plus":
            parser.add_argument("image", nargs="?", help="原厂 Plus secur.data，默认用 15 位序列号镜像")
            parser.add_argument("--paced", action=argparse.BooleanOptionalAction, default=True,
                                help="默认按 1024 B 写入，间隔 1 ms；可用 --no-paced 切回 4096 B")
            parser.add_argument("--page-ack", action=argparse.BooleanOptionalAction, default=True,
                                help="默认每个 NAND 物理页发送一条 4096 B 命令并等待应答")
        else:
            parser.add_argument("image", help="普通版 secur.data、解密镜像或已打包的 USB 载荷")
            parser.add_argument("--header", type=Path, help="用于解密镜像的 512 B USB 文件头")
        parser.add_argument("--loader", type=Path, help="设备加载器路径（Plus 使用配套的原厂 H20）")
        parser.add_argument("--dry", action="store_true", help="只在本地构造并检查载荷")
        parser.add_argument("--erase-wait", type=float, default=150.0, metavar="秒")
        parser.add_argument("--force", action="store_true", help="忽略加载器的非零启动应答")
        parser.add_argument("--log", type=Path, help="由工具直接写入 UTF-8 日志")
        args = parser.parse_args(sys.argv[2:])
        restore = flash_plus if cmd == "flash-plus" else flash
        options = dict(erase_wait=args.erase_wait, dry=args.dry, force=args.force,
                       loader_path=args.loader)
        if cmd == "flash-plus":
            options["paced"] = args.paced
            options["page_ack"] = args.page_ack
        else:
            options["hdr_path"] = args.header
        with ExitStack() as stack:
            try:
                if args.log:
                    log = stack.enter_context(args.log.open("w", encoding="utf-8-sig", buffering=1))
                    stack.enter_context(redirect_stdout(_LogTee(sys.stdout, log)))
                    stack.enter_context(redirect_stderr(_LogTee(sys.stderr, log)))
                    print("日志 %s (%s)" % (args.log, time.strftime("%Y-%m-%d %H:%M:%S")))
                return restore(args.image, **options)
            except (OSError, ValueError) as ex:
                print("还原失败：%s" % ex, file=sys.stderr)
                return 1
    print("子命令 '%s' 还没实现（等协议抓出来）" % cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
