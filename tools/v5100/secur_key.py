#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""secur.data 加扰模型（2026-10-05 头段 seed 定案，取代旧 0x0737 写法）。

真算法（= Restore.exe 0x4066E6 的反汇编，2026-10-05 复读）：

  * 头段 seed 是**常数 0xB222**：
        0x406746: crc16(init=0xFFFF, buf=VA 0x498E78, len=0x10) -> 头 seed
    0x498E78 是 .data 里的 16 字节常量，紧跟其后的 0x498E88 就是这张
    CRC16 表（反射多项式 0x8408，无最后异或）。
  * 头 64 B：word[i] ^= 0xB222 + 0x0101*i        (i = 0..31)
  * 正文（o >= 64）：按 1024 B 一块、块内 j = 0..511，
        word[j] ^= body_seed + 0x0101*j
        body_seed = crc16(init=0xB222, buf=**明文**头 64 B, len=0x40)

自证：CN 头解开 = "v5100_cn"/"20051011"/528/32/5217、body_seed = 0x2757；
      TW 头解开 = "v5100_cn"/"20050808"/528/32/4407、body_seed = 0xBAA1
      —— 与 Restore.exe 自己的运行日志、以及 §32 实测反推的 0xBAA1 全部吻合；
      两份文件各自"解密->重加密"逐字节回到原文件（开发日志 §83）。

旧写法把**头 seed 也当成 0x0737**（正文 seed 0x2757 恰好是对的，因为正文 seed
是从头算出来的）。XOR 是自逆的，所以旧工具自己解密/自己加密自洽、看不出来；
但拿旧工具生成的 secur.data 喂**原厂 Restore.exe**，它会用 0xB222 解头、
得到乱码、进而算出错的 body_seed ⇒ 整份镜像作废。这条已修。
"""
import struct
from pathlib import Path

HDR_SEED = 0xB222          # 头段 seed（常数）
HDR_LEN = 64               # 资料文件头长度
PAGE = 1024                # 正文密钥周期


def _crc_table():
    tab = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0x8408 if (c & 1) else 0)
        tab.append(c)
    return tab


_TABLE = _crc_table()


def crc16(seed, buf, length=None):
    """CRC-16/CCITT 反射（poly 0x8408），init=seed，无最后异或。
    与 Restore.exe @0x498E88 的表逐项一致。"""
    if length is None:
        length = len(buf)
    c = seed & 0xFFFF
    for i in range(length):
        c = ((c >> 8) ^ _TABLE[(c ^ buf[i]) & 0xFF]) & 0xFFFF
    return c


def head_seed_from_restore_exe(exe_path=None):
    """从 Restore.exe 里现算头 seed（默认路径），拿不到就回退常数。"""
    if exe_path is None:
        exe_path = Path(__file__).resolve().parents[3] / "系統初始還原工具" / "Restore.exe"
    try:
        import pefile
        d = Path(exe_path).read_bytes()
        pe = pefile.PE(data=d, fast_load=True)
        off = pe.get_offset_from_rva(0x498E78 - pe.OPTIONAL_HEADER.ImageBase)
        return crc16(0xFFFF, d[off:off + 16], 16)
    except Exception:
        return HDR_SEED


def _page(seed):
    """1024 B 密钥页：字 k 的 key = seed + 0x0101*k。"""
    return b"".join(struct.pack("<H", (seed + 0x0101 * k) & 0xFFFF)
                    for k in range(PAGE // 2))


def _xor_body(buf, body_seed):
    """正文：每 1024 B 一块、块内重置（XOR 自逆）。"""
    try:
        import numpy as np
    except ImportError:
        np = None
    if np is not None:
        a = np.frombuffer(bytes(buf), dtype="<u2").copy()
        j = np.arange(a.size, dtype=np.int64) % (PAGE // 2)
        a ^= ((body_seed + 0x0101 * j) & 0xFFFF).astype("<u2")
        return bytearray(a.tobytes())
    out = bytearray(buf)
    for off in range(0, len(out), PAGE):
        chunk = out[off:off + PAGE]
        kp = _page_at(body_seed, len(chunk) // 2)
        for i in range(len(chunk)):
            chunk[i] ^= kp[i]
        out[off:off + PAGE] = chunk
    return out


def _page_at(seed, nwords):
    return b"".join(struct.pack("<H", (seed + 0x0101 * k) & 0xFFFF)
                    for k in range(nwords))


def body_seed_of_head(head_plain):
    """body_seed = crc16(0xB222, 明文头 64 B, 0x40)。"""
    return crc16(HDR_SEED, head_plain, HDR_LEN)


def head_plain(raw, hdr_seed=HDR_SEED):
    """只解出前 64 B 的明文头（不解正文）。"""
    hp = _page(hdr_seed)
    return bytes(raw[i] ^ hp[i] for i in range(HDR_LEN))


def unscramble(raw, hdr_seed=HDR_SEED):
    """密文 -> 明文。"""
    if len(raw) < HDR_LEN:
        raise ValueError("文件太短：%d B" % len(raw))
    head = head_plain(raw, hdr_seed)
    bseed = body_seed_of_head(head)
    out = _xor_body(bytearray(raw[HDR_LEN:]), bseed)
    return head + bytes(out), bseed


def scramble(plain, hdr_seed=HDR_SEED):
    """明文 -> 密文（自制 secur.data 刷回时用）。"""
    if len(plain) < HDR_LEN:
        raise ValueError("文件太短：%d B" % len(plain))
    head_plain = bytes(plain[:HDR_LEN])
    bseed = body_seed_of_head(head_plain)
    hp = _page(hdr_seed)
    head = bytes(head_plain[i] ^ hp[i] for i in range(HDR_LEN))
    body = _xor_body(bytearray(plain[HDR_LEN:]), bseed)
    return head + bytes(body), bseed
