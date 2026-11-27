#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Toshiba/GGV .h20 (Intel HEX) 解析与转换工具。

用法:
    python h20.py info  <file.h20> ...          # 只打印结构信息
    python h20.py bin   <file.h20> <out.bin>    # 解析成二进制（按最小地址对齐）
    python h20.py dump  <file.h20> <out.dump>   # 输出 地址/数据 的逐段十六进制

本文件只是分析工具，供 V5100 还原包 (user_saveself.h20 / write_nand_boot.h20) 使用。
"""
import sys
import collections


def parse_hex(path):
    """返回 (records, segments, stats)。
    records: [(line, type, addr, data)]
    segments: [(addr, bytes)]  按地址排序、合并连续段
    """
    raw = open(path, "rb").read()
    text = raw.decode("ascii", "replace")
    base = 0                      # 由 02/04 记录设置的段基址
    hist = collections.Counter()
    recs = []
    bad = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if not line.startswith(":"):
            bad.append((lineno, "行首不是 ':'", line[:40]))
            continue
        try:
            data = bytes.fromhex(line[1:])
        except ValueError:
            bad.append((lineno, "十六进制非法", line[:40]))
            continue
        if len(data) < 5:
            bad.append((lineno, "记录太短", line[:40]))
            continue
        n, ah, al, typ = data[0], data[1], data[2], data[3]
        if len(data) != 5 + n:
            bad.append((lineno, "长度字段与数据不符", line[:40]))
            continue
        if sum(data) & 0xFF:
            bad.append((lineno, "校验和错误", line[:40]))
            continue
        payload = data[4:-1]
        addr = (ah << 8) | al
        if typ == 0x01 and (n or addr):
            bad.append((lineno, "结束记录格式错误", line[:40]))
            continue
        hist[typ] += 1
        if typ == 0x00:
            recs.append((lineno, typ, base + addr, payload))
        elif typ == 0x01:
            recs.append((lineno, typ, addr, b""))
        elif typ == 0x02:
            base = int.from_bytes(payload, "big") << 4
        elif typ == 0x04:
            base = int.from_bytes(payload, "big") << 16
        elif typ == 0x03:                      # start segment address
            pass
        elif typ == 0x05:                      # start linear address
            start = int.from_bytes(payload, "big")
            recs.append((lineno, typ, start, b""))

    # 按地址合并成连续段
    mem = {}
    for _, typ, addr, payload in recs:
        if typ != 0x00:
            continue
        for i, b in enumerate(payload):
            mem[addr + i] = b
    segments = []
    if mem:
        addrs = sorted(mem)
        s = addrs[0]
        prev = addrs[0]
        buf = bytearray([mem[s]])
        for a in addrs[1:]:
            if a == prev + 1:
                buf.append(mem[a])
            else:
                segments.append((s, bytes(buf)))
                s = a
                buf = bytearray([mem[a]])
            prev = a
        segments.append((s, bytes(buf)))
    stats = {
        "records": sum(hist.values()),
        "types": dict(sorted(hist.items())),
        "start_linear": next((r[2] for r in recs if r[1] == 0x05), None),
        "bad": bad,
        "raw_size": len(raw),
        "lines": len(text.splitlines()),
    }
    return recs, segments, stats


def show_info(path):
    recs, segs, st = parse_hex(path)
    print("文件        : %s" % path)
    print("磁盘大小    : %d 字节, %d 行" % (st["raw_size"], st["lines"]))
    print("记录数      : %d  (类型分布 %s)" % (st["records"], st["types"]))
    if st["start_linear"] is not None:
        print("入口地址    : 0x%X (type 05)" % st["start_linear"])
    if st["bad"]:
        print("!! 异常行  : %d" % len(st["bad"]))
        for lineno, why, txt in st["bad"][:10]:
            print("     line %d: %s  %s" % (lineno, why, txt))
    else:
        print("校验        : 全部通过")
    print("数据段      : %d 段" % len(segs))
    total = 0
    for addr, data in segs:
        total += len(data)
        print("   0x%06X - 0x%06X  %6d 字节" % (addr, addr + len(data) - 1, len(data)))
    print("数据总量    : %d 字节" % total)
    if segs:
        lo = segs[0][0]
        hi = max(a + len(d) for a, d in segs)
        print("覆盖范围    : 0x%06X - 0x%06X (span %d)" % (lo, hi - 1, hi - lo))
        if len(segs) > 1:
            print("空洞        :")
            for (a1, d1), (a2, _) in zip(segs, segs[1:]):
                print("   0x%06X - 0x%06X  %d 字节" % (a1 + len(d1), a2 - 1, a2 - (a1 + len(d1))))


def to_bin(path, out):
    _, segs, _ = parse_hex(path)
    base = segs[0][0]
    end = max(a + len(d) for a, d in segs)
    buf = bytearray(b"\x00" * (end - base))
    for addr, data in segs:
        buf[addr - base:addr - base + len(data)] = data
    open(out, "wb").write(bytes(buf))
    print("写出 %s : %d 字节, 基址 0x%06X (末尾 0x%06X)" % (out, len(buf), base, end - 1))
    return base, bytes(buf)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 1
    cmd = sys.argv[1]
    if cmd == "info":
        for p in sys.argv[2:]:
            show_info(p)
            print()
    elif cmd == "bin":
        to_bin(sys.argv[2], sys.argv[3])
    elif cmd == "dump":
        _, segs, _ = parse_hex(sys.argv[2])
        with open(sys.argv[3], "w", encoding="utf-8") as f:
            for addr, data in segs:
                f.write("; 0x%06X + %d\n" % (addr, len(data)))
                for i in range(0, len(data), 16):
                    chunk = data[i:i + 16]
                    f.write("%06X  %-47s  %s\n" % (addr + i,
                                                   " ".join("%02X" % b for b in chunk),
                                                   "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)))
        print("写出 %s" % sys.argv[3])
    else:
        print(__doc__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
