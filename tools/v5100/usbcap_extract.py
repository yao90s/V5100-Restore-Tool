#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""解析 USBPcap 的 .pcapng，把 PC↔设备 的 USB 传输按序提取出来。

用途：原厂 Restore.exe 的刷机协议（32 位 WinDriver 那套在 64 位系统上用不了），
在宿主机上用 USBPcap 抓一次，用本脚本把每一次 URB 的目标/方向/端点/载荷导出来，
据此在 usb_flash.py 里复刻。

用法：
    python usbcap_extract.py <cap.pcapng> [--summary] [--dump <目录>] [--bus N] [--dev N]
"""
import os
import struct
import sys


PCAPNG_SHB = 0x0A0D0D0A
PCAPNG_IDB = 0x00000001
PCAPNG_EPB = 0x00000006
PCAPNG_SPB = 0x00000003          # simple packet block


def blocks(f):
    """产出 (block_type, payload)。块结构：类型(4) 长度(4) 数据 长度(4)。"""
    while True:
        hdr = f.read(8)
        if len(hdr) < 8:
            return
        btype, blen = struct.unpack("<II", hdr)
        if blen < 12:
            return
        data = f.read(blen - 12)
        f.read(4)                # 结尾的长度
        if len(data) < blen - 12:
            return
        yield btype, data


def parse_usbpcap_hdr(p):
    """USBPcap 1.x 伪头（实测布局，用 GET_DESCRIPTOR 校准过）：
       +0  u16 headerLen(=28)  +2  u64 irpId   +10 u32 status
       +14 u16 function        +16 u8 info     +17 u16 bus
       +19 u16 device          +21 u8 endpoint +22 u8 transfer
       +23 u32 dataLength      +27 pad         +28 载荷
       返回 (bus, dev, ep, transfer, info, payload_offset, dataLength)。"""
    if len(p) < 28:
        return None
    hlen = struct.unpack_from("<H", p, 0)[0]
    bus, dev = struct.unpack_from("<HH", p, 17)
    ep = p[21]
    tr = p[22]
    dlen = struct.unpack_from("<I", p, 23)[0]
    info = p[16]
    off = hlen if 28 <= hlen <= 64 else 28
    return bus, dev, ep, tr, info, off, dlen


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    dumpdir = sys.argv[sys.argv.index("--dump") + 1] if "--dump" in sys.argv else None
    usebus = int(sys.argv[sys.argv.index("--bus") + 1]) if "--bus" in sys.argv else None
    usedev = int(sys.argv[sys.argv.index("--dev") + 1]) if "--dev" in sys.argv else None
    if dumpdir:
        os.makedirs(dumpdir, exist_ok=True)

    import collections
    stat = collections.Counter()
    byt = collections.Counter()
    linktype = None
    n = 0
    kept = []

    with open(path, "rb") as f:
        for btype, data in blocks(f):
            if btype == PCAPNG_SHB:
                continue
            if btype == PCAPNG_IDB:
                linktype = struct.unpack_from("<H", data, 0)[0]
                print("IDB: linktype = %d（249 = USBPcap）  snaplen=%d"
                      % (linktype, struct.unpack_from("<I", data, 4)[0]))
                continue
            if btype not in (PCAPNG_EPB, PCAPNG_SPB):
                continue
            if btype == PCAPNG_EPB:
                iface, tshi, tslow, caplen, origlen = struct.unpack_from("<IIIII", data, 0)
                pkt = data[20:20 + caplen]
            else:
                caplen = struct.unpack_from("<I", data, 0)[0] - 4
                pkt = data[4:4 + caplen]
            h = parse_usbpcap_hdr(pkt)
            if not h:
                continue
            bus, dev, ep, tr, info, off, dlen = h
            payload = pkt[off:off + dlen]
            n += 1
            stat[(bus, dev, ep, tr, info & 1)] += 1
            byt[(bus, dev, ep, tr, info & 1)] += len(payload)
            if usebus is not None and bus != usebus:
                continue
            if usedev is not None and dev != usedev:
                continue
            kept.append((bus, dev, ep, tr, info, payload))

    print("总 USB 包 = %d" % n)
    print("\n== 按 (bus, dev, ep, transfer, in) 统计 ==")
    for k in sorted(stat, key=lambda x: -byt[x]):
        bus, dev, ep, tr, inb = k
        print("  bus=%d dev=%-3d ep=0x%02X tr=%d %s  包数=%-7d 字节=%-9d"
              % (bus, dev, ep, tr, "IN " if inb else "OUT", stat[k], byt[k]))

    if dumpdir:
        print("\n导出到 %s ..." % dumpdir)
        idx = 0
        for bus, dev, ep, tr, info, payload in kept:
            inb = info & 1
            name = "t%06d_%s_dev%d_ep%02X_tr%d.bin" % (idx, "IN" if inb else "OUT", dev, ep, tr)
            with open(os.path.join(dumpdir, name), "wb") as g:
                g.write(payload)
            idx += 1
        print("  写出 %d 个文件" % idx)
    return 0


if __name__ == "__main__":
    sys.exit(main())
