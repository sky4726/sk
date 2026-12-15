# -*- coding: utf-8 -*-
"""
红果短剧 MisaTV Python 源 (v52 1080P 协议同步版 + 红果短剧1 App 搜索 - 合并版)
兼容 MisaTV Windows（嵌入式 CPython 3.11）与 Android（Chaquopy CPython 3.12）。
已同步最新上游 1080P 修复：
- aston314/hongguo-tv (2026-11-24 a2b34528 / OOIUa v0.8.0)：设备注册 + app_alert_check 激活 + 完整 officialProto Medusa 信封 + 完整参数 video_tab v5 GET
- tsukiyo-zero/hongguoTV 0.1.40 (2026-11-24 d859244b)：reading.snssdk.com 单集 POST /novel/player/video_model/v1/ (7.4.5.32 + field21=312)
- N3urda/hongguoTV 0.16.14：POST /novel/player/multi_video_model/preload/v1 与 player/v1 (field21=312/369)
- 末级兜底：官网完整分集 360P（不覆盖高清通道记忆）
- 内置 spade_a 密钥推导（libttmplayer.so:0xc7120）+ CENC MP4 内存明文解密 + 本机 127.0.0.1 Range 流式代理（适配 MisaTV --hold 常驻机制）
"""

import base64
import gzip
import hashlib
import http.server
import json
import os
import random
import re
import socketserver
import struct
import tempfile
import threading
import time
import urllib.parse
import uuid

import requests

try:
    from Crypto.Cipher import AES as _PYC_AES
    from Crypto.Util import Counter as _PYC_COUNTER
except Exception:
    _PYC_AES = None
    _PYC_COUNTER = None
    from cryptography.hazmat.primitives.ciphers import Cipher as _CG_Cipher, algorithms as _CG_Algo, modes as _CG_Modes


def _aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if _PYC_AES is not None:
        return _PYC_AES.new(key, _PYC_AES.MODE_CBC, iv).encrypt(data)
    enc = _CG_Cipher(_CG_Algo.AES(key), _CG_Modes.CBC(iv)).encryptor()
    return enc.update(data) + enc.finalize()


def _aes_cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    if _PYC_AES is not None:
        return _PYC_AES.new(key, _PYC_AES.MODE_CBC, iv).decrypt(data)
    dec = _CG_Cipher(_CG_Algo.AES(key), _CG_Modes.CBC(iv)).decryptor()
    return dec.update(data) + dec.finalize()


def _aes_ctr_crypt(key: bytes, iv8: bytes, data: bytes) -> bytes:
    if _PYC_AES is not None:
        ctr = _PYC_COUNTER.new(64, prefix=iv8, initial_value=0)
        return _PYC_AES.new(key, _PYC_AES.MODE_CTR, counter=ctr).decrypt(data)
    dec = _CG_Cipher(_CG_Algo.AES(key), _CG_Modes.CTR(iv8 + b"\x00" * 8)).decryptor()
    return dec.update(data) + dec.finalize()


try:
    from base.spider import Spider as BaseSpider
except Exception:
    class BaseSpider:
        def init(self, extend=""):
            pass


# ========================== 基础常量 ==========================

SITE_ORIGIN = "https://hongguoduanju.com"
BOT_UA = "Googlebot"
WEB_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
)
REGISTER_UA = "com.phoenix.read/72232 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3)"
V5_PRELOAD_UA = "okhttp/4.12.0"
V5_SINGLE_UA = (
    "com.phoenix.read/73932 (Linux; U; Android 12; zh_CN_#Hans; "
    "PGT-AN10; Build/V417IR;tt-ok/3.12.13.20)"
)
V5_TAB_UA_739 = (
    "com.phoenix.read/73932 (Linux; U; Android 16; zh_CN; 25053RT47C; "
    "Build/BP2A.250605.031.A3; Cronet/TTNetVersion:04657795 2026-01-23 QuicVersion:c67e9834 2025-09-08)"
)

CATEGORIES = [
    ("category/real-drama", "真人剧"),
    ("category/comic-drama", "漫剧"),
    ("category/ai-drama", "AI剧"),
    ("category/comic", "漫画"),
    ("rank/hot-drama", "热榜"),
    ("rank/hot-real-drama", "真人榜"),
    ("rank/hot-ai-drama", "AI榜"),
    ("rank/hot-comic-drama", "漫榜"),
]

QUALITY_ORDER = ["1080p", "720p", "540p", "480p", "360p"]
HD_SHAPES = ["official-tab-v5", "video-model-current", "preload-v5", "player-v5"]

KDF_SALT = bytes.fromhex(
    "4dd4c2e6b83162090e52b3c7a6733ba41cb2462b829ab58a196b39db57177524"
    "f49baf7f08e8d68d26a72e37c1a95a2f1f05a51892aef2949732b62a38aadd58"
)


# ========================== SM3 纯 Python 实现 ==========================

def _rol32(x, n):
    n &= 31
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ror32(x, n):
    n &= 31
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _sm3(data: bytes) -> bytes:
    iv = [
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
    ]
    bit_len = len(data) * 8
    msg = bytearray(data)
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg.extend(struct.pack(">Q", bit_len))

    for off in range(0, len(msg), 64):
        w = list(struct.unpack(">16I", msg[off:off + 64]))
        for j in range(16, 68):
            x = w[j - 16] ^ w[j - 9] ^ _rol32(w[j - 3], 15)
            p1 = x ^ _rol32(x, 15) ^ _rol32(x, 23)
            w.append((p1 ^ _rol32(w[j - 13], 7) ^ w[j - 6]) & 0xFFFFFFFF)
        w1 = [(w[j] ^ w[j + 4]) & 0xFFFFFFFF for j in range(64)]

        a, b, c, d, e, f, g, h = iv
        for j in range(64):
            t_j = 0x79CC4519 if j < 16 else 0x7A879D8A
            ss1 = _rol32((_rol32(a, 12) + e + _rol32(t_j, j % 32)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rol32(a, 12)
            if j < 16:
                ff = a ^ b ^ c
                gg = e ^ f ^ g
            else:
                ff = (a & b) | (a & c) | (b & c)
                gg = (e & f) | ((~e & 0xFFFFFFFF) & g)
            tt1 = (ff + d + ss2 + w1[j]) & 0xFFFFFFFF
            tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
            d = c
            c = _rol32(b, 9)
            b = a
            a = tt1
            h = g
            g = _rol32(f, 19)
            f = e
            e = (tt2 ^ _rol32(tt2, 9) ^ _rol32(tt2, 17)) & 0xFFFFFFFF
        iv = [
            iv[0] ^ a, iv[1] ^ b, iv[2] ^ c, iv[3] ^ d,
            iv[4] ^ e, iv[5] ^ f, iv[6] ^ g, iv[7] ^ h,
        ]
    return struct.pack(">8I", *iv)


# ========================== v5 签名器（支持标准信封 + officialProto 完整设备信封） ==========================

V5_MAGIC = bytes.fromhex("2d4b4fca49750d433fb5ae2c226dcc56")
V5_LICENSE = "646637794"
V5_SIGNKEY = bytes.fromhex("b23c2a470a20d105dc3f8c4438f8272ed46d6c89ffdcdedd5108698d26e9489d")
V5_SBOX = bytes.fromhex(
    "53290fe9e51f316f90f74a7e034d367784ab49237cd0135cdc632c322fd3be0e2624a417ecd9151a7ff64f60730a87f9445ec6ada2f865d22b696c4188f24c0df37b75510b939f6bc2fe6883e68bc8c722181ba0bdb08c9871b50c9a16b46eea8eed20ba4b8a14e0fcf1468dbbef05a93e5a9d7dcf06898635c1fd99f5de287a80c594daaab19b6279fbd75070cb52eb2555c456e39e7839853874e2f0013ac0b64742d8ca10e4b79c955de8b843ce4ed464a6a72ed508091c92e7b3eedd1e1dd12afac321618fa3d65f9167c982f43d66a53c6a1997585b346dbf9672ff37cdbc073b2dae11453304df00815476b2a13fccdb30b957a8acafe127400248591238922563e36406d37a24100b7902a028044e218453c2a399199c9d13dc40c55ba67e502273850ebdc1a2e2188b8f2d9e3cb909b8c46a2a9f4a6dd93007eafa65b7b3a881aa908cc74f0ad76bbbb58617c37012ca05a469fd44e62eecf1e4272ce860c0ae5eadf99b20d8f0234174006f3f110d7657d01645d4eff8f71471cbfe1cb2f52648727bf3c9de55153e031b4d61757db63dbf7782eeafe9018a8891362fb14759ac32bab03b349aeb5a377c5156be4c8dfbe13a684bda39cf836697c894545fe0f2491acea9fc6252f4ff1e0fe72bd2df6e67a7f635e5bcc6d1a5dd951d89960887a18eb40c785cdb1f80ed42299333ab98cdd67f316cd54346585dccd759fb722789b08807cc0fda293f7e5e1819bb0353517020b31d3d00374952bea2c421e862040a9ec892a05b266b7a0d0cc316f483b81af39715657ffe32ad8de0c13077646035236ee5363e5f900e9a7cf850a81cd9960b6df73317226f99eaa6fff15cec34acb98246639b918ab2851466a7cdfc4ad1b52c2ae95a58d3734e47ddd5b7560193f644ef9c408b7dee39b4d6aabf4de761e3252d4c7ba3843187745d55e6a5db05d42b45caed43c0c5d0b64bfa9d94a4a9d8f2f0e1a108dcfd288fd2bc1fc7bd675412138169cb09249875ba3b68cfb11180afae104fc9789571c6dfce02413886796ae21e3c488cc21b9f423a066c2eabf98e2fdeeb5776e4f5d09a515ba58cbbab3e37b09fd4f6d9244df80512e84cd7956be301cf64f1429d58577cc241f3a2c655144f81aaf95a4e108da894b38970561ae9002619fbbac91fa922ed202bfc62cb08e0de2a7f3631435f8b47c8a3c563b4db4071ce74c46da6fa696a9e282d1e825d663b93bfd56c48dce1884bb10fccea063929f746443fd830a4232e53da21a1f2d1bdfebc3a02c10a1b8ad31d04fd616590d272ac737e98eb33af60528716bee78ec0ee8699031177277d9cff32542c67caf5f44591681335ae0e178f3409a7803db83892dde5b9b7f0c750e24aef077badd678a09b850b84ec1597e4963cb5e675df1c0d6fb618496ecd76c35c798325590c2fb27a5e"
)
V5_HASHTABLE = [
    x & 0xFFFFFFFF for x in [
        -340373585, 128638146, -818837569, -535742209, 1829502207, 1513137086, -1273309640, 873991864,
        -231478417, -1314552628, -859632185, 1204935505, -715762722, 1890078625, 1464286226, -143719800,
        738688778, -636630320, -71798932, -37433600, 1753874957, -428423514, -1932119157, 440175886,
        -857165717, 1792077067, -1605228777, -596530045, 579197809, -709567066, 1936688720, 1700802668,
        1635574438, -467451522, 172024131, 1414414386, -1998587094, 1902910176, 1279687304, 95566771,
        -506415002, -1163666248, -1372359469, -1019733424, 386070363, -26369176, -256585912, 1309670328,
        1923797261, 650459709, -222502666, -1269467775, 1243971549, -1942912350, -1425327226, 1029569300,
        1326462516, -746892585, 1146027798, -351652911, 1822977902, 2640807, 137919738, 1605596550,
    ]
]


def _v5_varint(out: bytearray, n: int):
    while n >= 128:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)


def _v5_zigzag(n: int) -> int:
    return (-n * 2 - 1) if n < 0 else (n * 2)


def _v5_proto(fields) -> bytes:
    out = bytearray()
    for item in fields:
        tag = item[0]
        val = item[1]
        typ = item[2] if len(item) > 2 else "string"
        if typ == "sint":
            _v5_varint(out, tag << 3)
            _v5_varint(out, _v5_zigzag(int(val)))
        elif typ == "f32_zero":
            _v5_varint(out, (tag << 3) | 5)
            out.extend(b"\x00\x00\x00\x00")
        else:
            b = val.encode("utf-8") if isinstance(val, str) else bytes(val)
            if len(b) > 0:
                _v5_varint(out, (tag << 3) | 2)
                _v5_varint(out, len(b))
                out.extend(b)
    return bytes(out)


def _v5_get_iv(initial: int, data: bytes) -> int:
    val = initial & 0xFFFFFFFF
    for i, b in enumerate(data):
        if (i & 1) == 0:
            val = ((val >> 4) ^ val ^ ((val << 6) & 0xFFFFFFFF) ^ b) & 0xFFFFFFFF
        else:
            val = (~((val >> 7) ^ val ^ (b | ((val << 12) & 0xFFFFFFFF)))) & 0xFFFFFFFF
    return val


def _v5_iv(query_hash: bytes, body_hash: bytes, ts: int) -> int:
    return _v5_get_iv(_v5_get_iv(_v5_get_iv(0x20230928, query_hash), body_hash), struct.pack("<I", ts & 0xFFFFFFFF))


def _v5_sum_md5(data: bytes) -> int:
    check = 0x20220420
    for i in range(12):
        temp = ((check >> (3 if (i & 1) == 0 else 5)) ^ check) & 0xFFFFFFFF
        if (i & 1) == 0:
            check = (data[i] ^ ((check << 7) & 0xFFFFFFFF)) & 0xFFFFFFFF
        else:
            check = (~(data[i] | ((check << 11) & 0xFFFFFFFF))) & 0xFFFFFFFF
        check = (check ^ temp) & 0xFFFFFFFF
    return ((check | 4) ^ 0x01000000) & 0xFFFFFFFF


def _v5_hash_f13(query_hash: bytes, body_md5: bytes, ts: int) -> bytes:
    iv = _v5_iv(query_hash, body_md5, ts)
    if (iv & 15) != 12:
        raise ValueError("Unsupported hash branch")
    iv_v1 = 0x9D4A97C2
    count = (iv_v1 + ts) & 0xFFFFFFFF
    tt = [_ror32(V5_HASHTABLE[i], (count + 1) & 255) for i in range(64)]
    shift = (count + 2) & 7
    pad = bytes((((b | (b << 8)) >> shift) & 255) for b in (0xFA, 0x45, 0x61, 0xD7))
    data = query_hash + body_md5 + struct.pack("<I", ts & 0xFFFFFFFF) + pad + bytes.fromhex("00000000000001a0")
    di = list(struct.unpack(">16I", data))
    for i in range(112):
        x, y = di[i + 1], di[i + 14]
        v = (
            di[i] + di[i + 9]
            + (_rol32(x, 14) ^ _rol32(x, 25) ^ (x >> 3))
            + (_rol32(y, 13) ^ _rol32(y, 15) ^ (y >> 10))
        ) & 0xFFFFFFFF
        di.append(v)
    initial_src = [0x7ABA4FC8, 0x67166507, 0x6403FA00, 0x340F512F, 984304912, 3005047866, 2874125293, 2152413264]
    initial = [_ror32(x, count) for x in initial_src]
    d = list(initial)
    for r in range(96):
        base = (iv_v1 + r) & 0xFFFFFFFF
        n1 = (((d[4] ^ d[0]) & d[1]) ^ d[4]) & 0xFFFFFFFF
        n2 = (_rol32(d[1], 26) ^ _rol32(d[1], 21) ^ _rol32(d[1], 7)) & 0xFFFFFFFF
        n4 = (di[base & 127] + n1 + n2 + tt[base & 63] + d[6]) & 0xFFFFFFFF
        n5 = (_rol32(d[3], 30) ^ _rol32(d[3], 19) ^ _rol32(d[3], 10)) & 0xFFFFFFFF
        n6 = ((d[3] & d[5]) | ((d[3] | d[5]) & d[2])) & 0xFFFFFFFF
        old = d[7]
        d.pop(7)
        d.insert(0, old)
        d[7] = (n5 + n6 + n4) & 0xFFFFFFFF
        d[0] = (old + n4) & 0xFFFFFFFF
    ret = b"".join(struct.pack(">I", (d[q] + initial[q]) & 0xFFFFFFFF) for q in range(8))
    folded = bytes(ret[f] ^ ret[f + 16] for f in range(16))
    return folded + struct.pack("<I", (_v5_sum_md5(folded) | 0x20) & 0xFFFFFFFF)


def _v5_xmxor(data: bytes, key: bytes) -> bytes:
    n = len(data)
    enc = bytearray(n)
    for i in range(n):
        at = (i * 4) & 28
        d0, d1, v = key[at], key[at + 1], data[i]
        d2 = ((((v << 4) | (v >> 4)) & 255) + d0) & 0xFFFFFFFF
        d2 = ((~d2) ^ d1) & 0xFFFFFFFF
        d2 = ((((d2 & 255) << 3) | ((d2 & 255) >> 5)) & 255)
        d2 = ((d2 + d1) & 255) ^ d0
        enc[n - i - 1] = (~d2) & 255
    last = enc[n - 1] ^ enc[n - 2]
    first = enc[0]
    enc[0] = ((~last) + first) & 255
    enc[1] = ((enc[0] ^ enc[n - 1] ^ 254) + enc[1]) & 255
    enc[2] = (enc[2] + (((last - first) & 255) ^ ((((enc[1] << 3) | (enc[1] >> 5)) & 255)) ^ 2)) & 255
    for i in range(n - 4):
        temp = ((((enc[i + 2] << 3) | (enc[i + 2] >> 5)) & 255) ^ enc[i + 1] ^ (i + 3)) & 0xFFFFFFFF
        enc[i + 3] = ((~temp) + enc[i + 3]) & 255
    enc[n - 1] ^= enc[n - 2]
    enc[0] = ((enc[0] ^ enc[1]) + sum(enc[1:])) & 255
    return bytes(enc)


def _v5_aes_encrypt(key_bytes: bytes, ts: int, source: bytes, iv_bytes: bytes) -> bytes:
    word = ts & 3
    sbox = V5_SBOX[word * 256:(word + 1) * 256]
    con = ([2, 0, 3, 1], [1, 3, 2, 0], [3, 2, 1, 0], [2, 3, 1, 0])[word]
    order = (
        [0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11],
        [0, 9, 14, 11, 4, 13, 2, 3, 8, 1, 6, 15, 12, 5, 10, 7],
        [0, 9, 14, 3, 4, 13, 2, 15, 8, 1, 6, 11, 12, 5, 10, 7],
        [0, 9, 14, 15, 4, 13, 2, 3, 8, 1, 6, 11, 12, 5, 10, 7],
    )[word]
    initial = (0xBBB5DE72, 0xD4638D5B, 0x92A5F73B, 0x89F8A1C9)[word]
    le_init = struct.pack("<I", initial)
    expanded = bytearray(48)
    for i in range(16):
        expanded[i] = le_init[i & 3] ^ key_bytes[i]
    rounds = 8
    for i in range(4, 12):
        at = 4 * (i - 1)
        a, b, c, d = expanded[at], expanded[at + 1], expanded[at + 2], expanded[at + 3]
        if (i & 3) == 0:
            signed_init = initial - 0x100000000 if initial >= 0x80000000 else initial
            t = ((signed_init >> (rounds & 24)) ^ sbox[b]) & 255
            b, c, d, a = sbox[c], sbox[d], sbox[a], t
        rounds += 2
        expanded[at + 4] = a ^ expanded[at - 12]
        expanded[at + 5] = b ^ expanded[at - 11]
        expanded[at + 6] = c ^ expanded[at - 10]
        expanded[at + 7] = d ^ expanded[at - 9]
    keys = [expanded[k * 4:k * 4 + 4] for k in range(12)]

    def xt(x):
        return ((x << 1) ^ (0x1B if (x & 128) else 0)) & 255

    def block(val: bytes) -> bytes:
        rows = [list(val[r * 4:r * 4 + 4]) for r in range(4)]

        def add_con(off):
            for ri in range(4):
                for rj in range(4):
                    rows[ri][rj] ^= keys[off + ri][con[rj]]

        add_con(0)
        for rnd in (1, 2):
            for ri in range(4):
                for rj in range(4):
                    rows[ri][rj] = sbox[rows[ri][rj]]
            before = [r[:] for r in rows]
            for ri in range(4):
                rows[ri] = before[con[ri]][:]
            flat = [rows[ri][rj] for ri in range(4) for rj in range(4)]
            for fi in range(16):
                rows[fi // 4][fi % 4] = flat[order[fi]]
            if rnd == 1:
                for ri in range(4):
                    old = rows[ri][:]
                    for rj in range(4):
                        rows[ri][rj] = old[con[rj]]
                for ci in range(4):
                    tt = rows[0][ci] ^ rows[1][ci] ^ rows[2][ci] ^ rows[3][ci]
                    u = rows[0][ci]
                    rows[0][ci] ^= tt ^ xt(rows[0][ci] ^ rows[1][ci])
                    rows[1][ci] ^= tt ^ xt(rows[1][ci] ^ rows[2][ci])
                    rows[2][ci] ^= tt ^ xt(rows[2][ci] ^ rows[3][ci])
                    rows[3][ci] ^= tt ^ xt(rows[3][ci] ^ u)
            add_con(rnd * 4)
        for ri in range(4):
            for rj in range(4):
                rows[ri][rj] ^= keys[4 + ri][rj]
        return bytes(rows[ri][rj] for ri in range(4) for rj in range(4))

    pt = bytearray(32)
    wire = (6, 5, 3, 4, 2, 7, 1, 0)
    compact = (1, 7, 3, 6, 2, 0, 4, 5)
    for i in range(31):
        for j in range(8):
            pt[i] |= (((source[i * 8 + j] >> wire[j]) & 1) << compact[j])
    pt[31] = 1
    first = block(bytes(pt[i] ^ iv_bytes[i] for i in range(16)))
    key = first + block(bytes(pt[16 + i] ^ first[i] for i in range(16)))
    out = bytearray(source)
    for i in range(31):
        for j in range(8):
            at2 = i * 8 + j
            out[at2] = (out[at2] & (~(1 << wire[j]) & 255)) | (((key[i] >> compact[j]) & 1) << wire[j])
    return bytes([key[31]]) + bytes(out)


def _v5_medusa(query_str: str, body_bytes, ts: int, who: dict, proc: dict, field21: int = 312, official: bool = False, nonces=None) -> str:
    query = _sm3(query_str.encode("utf-8"))
    body_md5 = hashlib.md5(body_bytes).digest() if body_bytes is not None else bytes(16)
    f13 = _v5_hash_f13(query, body_md5, ts)
    n0, n1, n2 = nonces if nonces else (random.getrandbits(32), random.getrandbits(32), random.getrandbits(32))
    version = who["version_name"]

    if official:
        flags = bytes.fromhex("4480000000000000")
        token = str(proc.get("nonce") or "")
        if len(token) != 25 or not token.startswith("A"):
            token = ("A" + token + "A" * 24)[:25]
        brand = who.get("device_brand") or "HONOR"
        dtype = who["device_type"]
        dev_fields = [
            (1, 1, "sint"), (2, 2, "sint"), (3, "8662"), (4, who["device_id"]),
            (5, token), (6, "!noperm!"),
            (7, -888888, "sint"), (8, -888888, "sint"), (9, 3, "sint"), (10, -888888, "sint"),
            (11, "!notset!"), (12, "Asia/Shanghai,8"), (13, "zh_CN"), (14, 4, "sint"),
            (16, 0, "f32_zero"), (17, 0, "f32_zero"), (18, 0, "f32_zero"),
            (19, 0, "f32_zero"), (20, 0, "f32_zero"), (21, 0, "f32_zero"),
            (22, who["os_version"]), (23, 41, "sint"), (24, 36, "sint"),
            (25, proc["started"], "sint"), (26, proc["started"], "sint"),
            (27, proc["started"], "sint"), (28, proc.get("now", proc["started"]), "sint"),
            (29, -1, "sint"), (30, dtype), (31, brand), (32, dtype), (33, dtype),
            (34, brand), (35, brand), (36, brand), (38, 31, "sint"),
        ]
        dev_info = _v5_proto(dev_fields)
        sub = _v5_proto([(1, ts, "sint"), (2, -2, "sint"), (4, 200, "sint")])
        env = _v5_proto([
            (1, proc.get("launch", 110), "sint"), (2, 247235599, "sint"), (3, 247235596, "sint"),
            (5, 7, "sint"), (6, "v04.10.03.04-bugfix"), (7, proc.get("pid", 11001), "sint"),
            (8, who["channel"]), (12, dev_info), (13, sub), (14, version),
        ])
        counters = _v5_proto([(1, 305, "sint"), (2, 4, "sint"), (3, 694367, "sint"), (5, 1621072674, "sint")])
        message = _v5_proto([
            (1, V5_MAGIC), (2, 5, "sint"), (3, n0, "sint"),
            (4, "8662"), (5, who["device_id"]), (6, V5_LICENSE),
            (7, version), (8, "v04.10.03-ml-android"), (9, 0x040A0300, "sint"),
            (10, flags), (12, ts, "sint"), (13, f13), (14, query[:6]),
            (15, counters), (16, token), (17, ts, "sint"),
            (20, "none"), (21, field21, "sint"), (23, env),
            (24, '{"cmr":16777216,"cmr2":16777216,"un_h":11,"vpn":0,"kd":0,"dyn":"","do":1,"tk":true}'),
        ])
    else:
        flags = bytes(8)
        dev_info = _v5_proto([
            (1, 1, "sint"), (2, 2, "sint"), (3, "8662"), (4, who["device_id"]),
            (5, proc["nonce"]), (6, "!noperm!"), (12, "Asia/Shanghai,8"), (13, "zh_CN"),
            (22, who["os_version"]), (25, proc["started"], "sint"),
            (30, who["device_type"]), (31, "HONOR"),
            (32, who["device_type"]), (34, "HONOR"),
        ])
        env = _v5_proto([
            (6, "v04.10.03.04-bugfix"), (8, who["channel"]),
            (12, dev_info), (14, version),
        ])
        message = _v5_proto([
            (1, V5_MAGIC), (2, 5, "sint"), (3, n0, "sint"),
            (4, "8662"), (5, who["device_id"]), (6, V5_LICENSE),
            (7, version), (8, "v04.10.03-ml-android"), (9, 0x040A0300, "sint"),
            (10, flags), (12, ts, "sint"), (13, f13), (14, query[:6]),
            (15, _v5_proto([(1, 1, "sint"), (2, 1, "sint"), (3, 1, "sint"), (5, 1, "sint")])),
            (17, ts, "sint"), (20, "none"), (21, field21, "sint"), (23, env),
            (24, '{"cmr":16777216,"cmr2":16777216,"un_h":11,"vpn":0,"kd":0,"dyn":"","do":1,"tk":true}'),
        ])

    nonce = n1
    h = _sm3(V5_SIGNKEY + struct.pack("<I", nonce) + V5_SIGNKEY)
    high = (nonce >> 16) & 255
    seed = struct.pack("<I", (~(((high << 11) | (nonce >> 24)) ^ (high >> 5) ^ high)) & 0xFFFFFFFF)
    transformed = bytearray((flags + _v5_xmxor(message, h))[::-1])
    for i in range(len(transformed)):
        transformed[i] ^= seed[(~i) & 3]
    check = (0x18000001 | ((query[0] & 63) << 14) | ((f13[0] & 63) << 8)) & 0xFFFFFFFF
    packed = bytes([0xCA]) + struct.pack("<I", n2) + struct.pack("<I", check) + bytes(transformed) + bytes([(nonce >> 16) & 255, (nonce >> 24) & 255])
    encrypted = _v5_aes_encrypt(hashlib.md5(V5_SIGNKEY[:16]).digest(), ts, packed, hashlib.md5(V5_SIGNKEY[16:32]).digest())
    prefix = bytearray(struct.pack("<I", 5) + V5_MAGIC)
    ts_le = struct.pack("<I", ts & 0xFFFFFFFF)
    for i in range(len(prefix)):
        prefix[i] ^= ts_le[i & 3]
    return base64.b64encode(bytes(prefix) + bytes([nonce & 255, (nonce >> 8) & 255, 0, 1]) + encrypted).decode("ascii")


def _v5_helios(ts: int, rnd=None) -> str:
    rnd = random.getrandbits(32) if rnd is None else (rnd & 0xFFFFFFFF)
    rnd_b = struct.pack("<I", rnd)
    ascii_b = hashlib.md5(rnd_b + b"8662").hexdigest().encode("ascii")
    words = [struct.unpack("<Q", ascii_b[i * 8:i * 8 + 8])[0] for i in range(4)]
    table = [words[0]]
    b0, b8 = words.pop(0), words.pop(0)
    mask64 = 0xFFFFFFFFFFFFFFFF

    def ror64(v, n):
        return ((v >> n) | (v << (64 - n))) & mask64

    for j in range(34):
        x8 = ((ror64(b8, 8) + b0) & mask64) ^ j
        words.append(x8)
        x8 = (x8 ^ ror64(b0, 61)) & mask64
        table.append(x8)
        b0 = x8
        b8 = words.pop(0)
    text = f"{ts}-{V5_LICENSE}-8662".encode("utf-8")
    pad = 16 - (len(text) % 16)
    data = text + bytes([pad] * pad)
    out = bytearray(rnd_b)
    for at in range(0, len(data), 16):
        a, b = struct.unpack("<QQ", data[at:at + 16])
        for k in range(34):
            b = table[k] ^ ((a + ror64(b, 8)) & mask64)
            a = b ^ ror64(a, 61)
        out.extend(struct.pack("<QQ", a, b))
    return base64.b64encode(bytes(out)).decode("ascii")


def _v5_encode_query(pairs, keep_star: bool = True) -> str:
    safe = ".-_*~" if keep_star else ".-_~"
    return "&".join(
        urllib.parse.quote(str(k), safe=safe) + "=" + urllib.parse.quote(str(v), safe=safe)
        for k, v in pairs
    )


def _v5_sign_playback(base_url: str, pairs: list, body_bytes, now_ms: int, proc: dict, field21: int = 312, official: bool = False):
    ts = now_ms // 1000
    body_md5 = hashlib.md5(body_bytes).digest() if body_bytes is not None else bytes(16)
    chosen_q = None
    for offset in range(1024):
        ticket = str(now_ms + offset)
        cur = [(k, ticket if k == "_rticket" else v) for k, v in pairs]
        q = _v5_encode_query(cur, keep_star=True)
        if (_v5_iv(_sm3(q.encode("utf-8")), body_md5, ts) & 15) == 12:
            chosen_q = q
            break
    if chosen_q is None:
        raise RuntimeError("v5 sign branch not found")
    who = {k: v for k, v in pairs}
    proc_now = dict(proc, now=now_ms)
    headers = {
        "x-khronos": str(ts),
        "x-helios": _v5_helios(ts),
        "x-medusa": _v5_medusa(chosen_q, body_bytes, ts, who, proc_now, field21=field21, official=official),
    }
    if body_bytes is not None and len(body_bytes) > 0:
        headers["Content-Type"] = "application/json; charset=utf-8"
        headers["x-ss-stub"] = body_md5.hex().upper()
    return f"{base_url}?{chosen_q}", headers


# ========================== spade_a 密钥推导（libttmplayer.so:0xc7120） ==========================

_SPADE_LIT = bytes.fromhex(
    "6170705f7632007765625f7632004b68454b9cabee47ca04f404000000ae000000001004001c000000ae000000c5000000"
)


def _popcnt32(v: int) -> int:
    return bin(v & 0xFFFFFFFF).count("1")


def spade_to_key(spade_b64: str) -> str:
    if not spade_b64:
        return ""
    s = re.sub(r"\s+", "", str(spade_b64))
    buf = base64.b64decode(s + ("=" * ((-len(s)) % 4)))
    L = len(buf)
    if L < 3:
        return ""
    key = (buf[0] ^ buf[1] ^ buf[2]) & 0xFF
    x27 = key - 0x30
    if x27 < 1:
        return ""
    w22 = ((L - key) + 0x2F) & 0xFFFFFFFF
    n21 = w22 if w22 < 0x80000000 else w22 - 0x100000000
    if n21 <= 0 or n21 > L - 1:
        return ""
    x21 = list(buf[1:1 + n21])
    i0 = L - x27 - 2
    if i0 < 0:
        return ""
    w9m = buf[i0] ^ buf[i0 + 1]
    x23 = bytes((w9m ^ buf[L - x27 + j]) & 0xFF for j in range(x27))
    magic = (x23 == _SPADE_LIT[0:x27]) or (x23 == _SPADE_LIT[7:7 + x27])

    def swap_pairs(a, n):
        i = 0
        while i + 1 < n:
            a[i], a[i + 1] = a[i + 1], a[i]
            i += 2

    if magic:
        if n21 != 1:
            swap_pairs(x21, n21)
        w12, w13 = 0x55, 0xFA
        for i in range(n21):
            b = x21[i]
            even = (i & 1) == 0
            w16 = w13 if even else w12
            w15 = w12 if even else w13
            if even:
                w13 = b
            else:
                w12 = b
            x21[i] = (((b ^ w16) - w15) + (-21 - _popcnt32(i))) & 0xFF
        if n21 != 1:
            swap_pairs(x21, n21)
    else:
        w11, w12 = 0x55, 0xFA
        for i in range(n21):
            b = x21[i]
            even = (i & 1) == 0
            C = w12 if even else w11
            if even:
                w12 = b
            else:
                w11 = b
            x21[i] = ((b ^ C) + (-21 - _popcnt32(i))) & 0xFF

    c = x21[0]
    if 0x30 <= c < 0x3A:
        S = c - 0x30
    elif 0x61 <= c < 0x7B:
        S = c - 0x57
    else:
        S = 0xFF
    L1 = n21 - (S & 0xFF)
    if L1 < 2:
        return ""
    out1 = bytes(x21[1:1 + L1 - 1])
    out2 = bytes(x21[n21 - (S & 0xFF):n21]) if (S & 0xFF) else b""
    o2 = out2.split(b"\x00", 1)[0].decode("ascii", errors="ignore")
    if o2 == "2":
        return ""
    return out1.split(b"\x00", 1)[0].decode("ascii", errors="ignore")


# ========================== CENC MP4 内存解密器 ==========================

def _u32(b, p):
    return struct.unpack_from(">I", b, p)[0]


def _u64(b, p):
    return struct.unpack_from(">Q", b, p)[0]


def _walk_boxes(b, start, end):
    pos = start
    while pos + 8 <= end:
        sz = _u32(b, pos)
        ty = bytes(b[pos + 4:pos + 8]).decode("latin1")
        hdr = 8
        if sz == 1:
            sz = _u64(b, pos + 8)
            hdr = 16
        elif sz == 0:
            sz = end - pos
        if sz < 8 or pos + sz > end:
            break
        yield ty, pos, sz, hdr
        pos += sz


def cenc_decrypt_mp4(raw_bytes: bytes, key_hex: str) -> bytes:
    buf = bytearray(raw_bytes)
    n_buf = len(buf)
    boxes = []
    moov = None
    for ty, p, s, hdr in _walk_boxes(buf, 0, n_buf):
        boxes.append((ty, p, s))
        if ty == "moov":
            moov = (p + hdr, p + s)
    if not moov:
        return bytes(buf)

    key_bytes = bytes.fromhex(key_hex)
    traks = []
    for ty, p, s, hdr in _walk_boxes(buf, moov[0], moov[1]):
        if ty != "trak":
            continue
        t = {"handler": "", "stbl": None, "entryOff": -1, "entryCC": "", "sinfOff": -1, "codecTag": "",
             "stsz": -1, "stco": -1, "co64": -1, "stsc": -1, "senc": -1}
        for ty1, p1, s1, h1 in _walk_boxes(buf, p + hdr, p + s):
            if ty1 == "mdia":
                for ty2, p2, s2, h2 in _walk_boxes(buf, p1 + h1, p1 + s1):
                    if ty2 == "hdlr":
                        t["handler"] = bytes(buf[p2 + 16:p2 + 20]).decode("latin1")
                    elif ty2 == "minf":
                        for ty3, p3, s3, h3 in _walk_boxes(buf, p2 + h2, p2 + s2):
                            if ty3 == "stbl":
                                t["stbl"] = (p3 + h3, p3 + s3)
        if not t["stbl"]:
            continue
        for ty4, p4, s4, h4 in _walk_boxes(buf, t["stbl"][0], t["stbl"][1]):
            if ty4 == "stsd":
                t["entryOff"] = p4 + 16
                t["entryCC"] = bytes(buf[p4 + 20:p4 + 24]).decode("latin1")
            elif ty4 in ("stsz", "stco", "co64", "stsc", "senc"):
                t[ty4] = p4
        if t["entryOff"] >= 0:
            child_off = t["entryOff"] + 8 + (78 if t["handler"] == "vide" else 28)
            entry_end = t["entryOff"] + _u32(buf, t["entryOff"])
            for ty5, p5, s5, h5 in _walk_boxes(buf, child_off, entry_end):
                if ty5 == "sinf":
                    t["sinfOff"] = p5
                elif ty5 in ("hvcC", "avcC", "bv2C", "vpcC", "av1C"):
                    t["codecTag"] = ty5
        if t["senc"] >= 0 and t["stsz"] >= 0 and (t["stco"] >= 0 or t["co64"] >= 0) and t["stsc"] >= 0:
            traks.append(t)

    for t in traks:
        stsz, stsc = t["stsz"], t["stsc"]
        def_sz = _u32(buf, stsz + 12)
        cnt = _u32(buf, stsz + 16)
        sz_off = stsz + 20
        big = t["co64"] >= 0
        coff = t["co64"] if big else t["stco"]
        nch = _u32(buf, coff + 12)
        co_off = coff + 16
        nsc = _u32(buf, stsc + 12)
        sc_off = stsc + 16
        iv_base = t["senc"] + 16

        si, ei = 0, 0
        spc = _u32(buf, sc_off + 4) if nsc > 0 else 1
        for ci in range(nch):
            if si >= cnt:
                break
            while ei + 1 < nsc and (ci + 1) >= _u32(buf, sc_off + (ei + 1) * 12):
                ei += 1
                spc = _u32(buf, sc_off + ei * 12 + 4)
            off = _u64(buf, co_off + ci * 8) if big else _u32(buf, co_off + ci * 4)
            for _ in range(spc):
                if si >= cnt:
                    break
                sz = _u32(buf, sz_off + si * 4) if def_sz == 0 else def_sz
                if sz > 0 and off + sz <= n_buf:
                    iv8 = bytes(buf[iv_base + si * 8:iv_base + si * 8 + 8])
                    buf[off:off + sz] = _aes_ctr_crypt(key_bytes, iv8, bytes(buf[off:off + sz]))
                off += sz
                si += 1

    for t in traks:
        if t["entryCC"] == "encv":
            buf[t["entryOff"] + 4:t["entryOff"] + 8] = b"avc1" if t["codecTag"] == "avcC" else b"hev1"
        elif t["entryCC"] == "enca":
            buf[t["entryOff"] + 4:t["entryOff"] + 8] = b"mp4a"
        if t["sinfOff"] >= 0:
            buf[t["sinfOff"] + 4:t["sinfOff"] + 8] = b"free"
    for ty, p, s in boxes:
        if ty == "pssh":
            buf[p + 4:p + 8] = b"free"

    return bytes(buf)


# ========================== 本机流式 HTTP 代理（支持 Range 拖动 + 备用 CDN 切换） ==========================

_STREAM_LOCK = threading.Lock()
_STREAM_SERVER = None
_STREAM_PORT = 0
_STREAM_ITEMS = {}
_STREAM_ORDER = []


def _ensure_stream_server() -> int:
    global _STREAM_SERVER, _STREAM_PORT
    with _STREAM_LOCK:
        if _STREAM_SERVER is not None and _STREAM_PORT > 0:
            return _STREAM_PORT

        class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                pass

            def _get_decrypted(self, token):
                item = _STREAM_ITEMS.get(token)
                if not item:
                    return None
                with item["lock"]:
                    if item["data"] is not None:
                        return item["data"]
                    hdrs = {"User-Agent": item["ua"] or V5_SINGLE_UA}
                    raw = None
                    for u in item["urls"]:
                        try:
                            resp = requests.get(u, headers=hdrs, timeout=30, verify=False)
                            if resp.status_code in (200, 206) and resp.content:
                                raw = resp.content
                                break
                        except Exception:
                            continue
                    if not raw:
                        return None
                    data = cenc_decrypt_mp4(raw, item["key"]) if item["key"] else raw
                    item["data"] = data
                    return data

            def do_HEAD(self):
                self._serve(head_only=True)

            def do_GET(self):
                self._serve(head_only=False)

            def _serve(self, head_only=False):
                parsed = urllib.parse.urlsplit(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                token = (qs.get("t") or [""])[0]
                data = self._get_decrypted(token)
                if data is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                total = len(data)
                rng = self.headers.get("Range")
                if rng and rng.startswith("bytes="):
                    spec = rng[6:].split(",")[0].strip()
                    p0, _, p1 = spec.partition("-")
                    try:
                        if p0 == "":
                            start = max(0, total - int(p1))
                            end = total - 1
                        else:
                            start = int(p0)
                            end = int(p1) if p1 else total - 1
                    except ValueError:
                        start, end = 0, total - 1
                    if start >= total or start > end:
                        self.send_response(416)
                        self.send_header("Content-Range", f"bytes */{total}")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    end = min(end, total - 1)
                    chunk = data[start:end + 1]
                    self.send_response(206)
                    self.send_header("Content-Type", "video/mp4")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
                    self.send_header("Content-Length", str(len(chunk)))
                    self.end_headers()
                    if not head_only:
                        try:
                            self.wfile.write(chunk)
                        except OSError:
                            pass
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "video/mp4")
                    self.send_header("Accept-Ranges", "bytes")
                    self.send_header("Content-Length", str(total))
                    self.end_headers()
                    if not head_only:
                        try:
                            self.wfile.write(data)
                        except OSError:
                            pass

        srv = _ThreadedHTTPServer(("127.0.0.1", 0), _Handler)
        _STREAM_SERVER = srv
        _STREAM_PORT = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return _STREAM_PORT


def _register_stream(urls: list, key_hex: str, ua: str = V5_SINGLE_UA) -> str:
    port = _ensure_stream_server()
    token = uuid.uuid4().hex[:16]
    with _STREAM_LOCK:
        _STREAM_ITEMS[token] = {"urls": urls, "key": key_hex, "ua": ua, "data": None, "lock": threading.Lock()}
        _STREAM_ORDER.append(token)
        while len(_STREAM_ORDER) > 3:
            old = _STREAM_ORDER.pop(0)
            _STREAM_ITEMS.pop(old, None)
    return f"http://127.0.0.1:{port}/video.mp4?t={token}"


# ========================== ttEncrypt / ttDecrypt & URL 解密 ==========================

def _tt_encrypt_gzip(json_str: str) -> bytes:
    gz = gzip.compress(json_str.encode("utf-8"))
    rnd = os.urandom(32)
    h1 = hashlib.sha512(rnd).digest()
    h2 = hashlib.sha512(h1 + KDF_SALT).digest()
    body = hashlib.sha512(gz).digest() + gz
    pad = 16 - (len(body) % 16)
    padded = body + bytes([pad] * pad)
    enc = _aes_cbc_encrypt(h2[:16], h2[16:32], padded)
    return bytes.fromhex("746305100000") + rnd + enc


def _tt_decrypt(raw: bytes) -> bytes:
    if len(raw) < 54 or raw[:6] != bytes.fromhex("746305100000"):
        return raw
    rnd = raw[6:38]
    h1 = hashlib.sha512(rnd).digest()
    h2 = hashlib.sha512(h1 + KDF_SALT).digest()
    plain = _aes_cbc_decrypt(h2[:16], h2[16:32], raw[38:])
    pad = plain[-1]
    if 1 <= pad <= 16:
        plain = plain[:-pad]
    gz = plain[64:] if len(plain) > 64 else plain
    if gz[:2] == b"\x1f\x8b":
        return gzip.decompress(gz)
    return gz


def _try_decode_media_url(raw: str, seed_bytes: bytes = None) -> str:
    if not raw or not isinstance(raw, str):
        return ""
    s = raw.strip().replace("\\u0026", "&")
    if s.startswith("http://") or s.startswith("https://"):
        return s
    try:
        dec = base64.b64decode(s + "=" * ((-len(s)) % 4))
        txt = dec.decode("utf-8", errors="ignore")
        if txt.startswith("http://") or txt.startswith("https://"):
            return txt
        if seed_bytes and len(dec) >= 48:
            rnd = dec[:32]
            h1 = hashlib.sha512(rnd).digest()
            h2 = hashlib.sha512(h1 + KDF_SALT).digest()
            plain = _aes_cbc_decrypt(h2[:16], h2[16:32], dec[32:])
            pad = plain[-1]
            if 1 <= pad <= 16:
                plain = plain[:-pad]
            txt2 = plain.decode("utf-8", errors="ignore")
            if txt2.startswith("http://") or txt2.startswith("https://"):
                return txt2
    except Exception:
        pass
    return ""


# ========================== MisaTV Spider 主类 ==========================

# ============================================================================
# 搜索套件（取自「红果短剧1」v55：App 搜索接口 + 设备注册 + V3 签名）。
# 放在独立命名空间里首次搜索时才加载，避免与本文件的同名函数冲突，也不拖慢启动/起播。
# ============================================================================
_SEARCH_KIT_SRC = r'''
import base64
import gzip
import hashlib
import html
import http.server
import json
import os
import random
import re
import socketserver
import struct
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import uuid

try:
    import requests
except Exception:
    requests = None

# ============================================================================
# 纯 Python 密码学基础：SM3 & AES-128 (CBC 加解密 + CTR)
# ============================================================================

def _rol32(x, n):
    n &= 31
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ror32(x, n):
    n &= 31
    x &= 0xFFFFFFFF
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _ror64(x, n):
    n &= 63
    x &= 0xFFFFFFFFFFFFFFFF
    return ((x >> n) | (x << (64 - n))) & 0xFFFFFFFFFFFFFFFF


def _sm3(data):
    """GM/T 0004-2012 SM3 哈希（纯 Python 实现）。"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg.extend(struct.pack(">Q", bit_len))

    iv = [
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
    ]
    t_j = [0x79CC4519 if j < 16 else 0x7A879D8A for j in range(64)]

    for off in range(0, len(msg), 64):
        w = list(struct.unpack(">16I", msg[off:off + 64]))
        for j in range(16, 68):
            x = w[j - 16] ^ w[j - 9] ^ _rol32(w[j - 3], 15)
            p1 = x ^ _rol32(x, 15) ^ _rol32(x, 23)
            w.append((p1 ^ _rol32(w[j - 13], 7) ^ w[j - 6]) & 0xFFFFFFFF)
        w1 = [(w[j] ^ w[j + 4]) & 0xFFFFFFFF for j in range(64)]

        a, b, c, d, e, f, g, h = iv
        for j in range(64):
            ss1 = _rol32((_rol32(a, 12) + e + _rol32(t_j[j], j)) & 0xFFFFFFFF, 7)
            ss2 = ss1 ^ _rol32(a, 12)
            if j < 16:
                ff = a ^ b ^ c
                gg = e ^ f ^ g
            else:
                ff = (a & b) | (a & c) | (b & c)
                gg = (e & f) | ((~e & 0xFFFFFFFF) & g)
            tt1 = (ff + d + ss2 + w1[j]) & 0xFFFFFFFF
            tt2 = (gg + h + ss1 + w[j]) & 0xFFFFFFFF
            d = c
            c = _rol32(b, 9)
            b = a
            a = tt1
            h = g
            g = _rol32(f, 19)
            f = e
            e = tt2 ^ _rol32(tt2, 9) ^ _rol32(tt2, 17)

        iv = [
            iv[0] ^ a, iv[1] ^ b, iv[2] ^ c, iv[3] ^ d,
            iv[4] ^ e, iv[5] ^ f, iv[6] ^ g, iv[7] ^ h,
        ]

    return struct.pack(">8I", *iv)


_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_INV_SBOX = [0] * 256
for _idx, _val in enumerate(_AES_SBOX):
    _AES_INV_SBOX[_val] = _idx
_AES_INV_SBOX = tuple(_AES_INV_SBOX)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _aes128_expand_key(key):
    rk = list(key)
    for r in range(1, 11):
        t0, t1, t2, t3 = rk[-4], rk[-3], rk[-2], rk[-1]
        t0, t1, t2, t3 = (
            _AES_SBOX[t1] ^ _AES_RCON[r],
            _AES_SBOX[t2],
            _AES_SBOX[t3],
            _AES_SBOX[t0],
        )
        base = len(rk) - 16
        rk.extend([rk[base] ^ t0, rk[base + 1] ^ t1, rk[base + 2] ^ t2, rk[base + 3] ^ t3])
        for _ in range(3):
            b = len(rk) - 16
            rk.extend([
                rk[b] ^ rk[-4],
                rk[b + 1] ^ rk[-3],
                rk[b + 2] ^ rk[-2],
                rk[b + 3] ^ rk[-1],
            ])
    return [rk[i:i + 16] for i in range(0, 176, 16)]


def _aes128_encrypt_block(block, round_keys):
    s = [block[i] ^ round_keys[0][i] for i in range(16)]
    for rnd in range(1, 11):
        s = [
            _AES_SBOX[s[0]], _AES_SBOX[s[5]], _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]], _AES_SBOX[s[9]], _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]], _AES_SBOX[s[13]], _AES_SBOX[s[2]], _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]], _AES_SBOX[s[6]], _AES_SBOX[s[11]],
        ]
        if rnd < 10:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        rk = round_keys[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def _aes128_decrypt_block(block, round_keys):
    s = [block[i] ^ round_keys[10][i] for i in range(16)]
    for rnd in range(9, -1, -1):
        # InvShiftRows + InvSubBytes
        s = [
            _AES_INV_SBOX[s[0]], _AES_INV_SBOX[s[13]], _AES_INV_SBOX[s[10]], _AES_INV_SBOX[s[7]],
            _AES_INV_SBOX[s[4]], _AES_INV_SBOX[s[1]], _AES_INV_SBOX[s[14]], _AES_INV_SBOX[s[11]],
            _AES_INV_SBOX[s[8]], _AES_INV_SBOX[s[5]], _AES_INV_SBOX[s[2]], _AES_INV_SBOX[s[15]],
            _AES_INV_SBOX[s[12]], _AES_INV_SBOX[s[9]], _AES_INV_SBOX[s[6]], _AES_INV_SBOX[s[3]],
        ]
        rk = round_keys[rnd]
        s = [s[i] ^ rk[i] for i in range(16)]
        if rnd > 0:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                s[c] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                s[c + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                s[c + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                s[c + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return bytes(s)


def _aes128_cbc_encrypt(key, iv, data):
    """标准 AES-128-CBC 加密（调用方负责 PKCS7 填充）。"""
    round_keys = _aes128_expand_key(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(data), 16):
        blk = bytes(data[i + j] ^ prev[j] for j in range(16))
        enc = _aes128_encrypt_block(blk, round_keys)
        out.extend(enc)
        prev = enc
    return bytes(out)


def _aes128_cbc_decrypt(key, iv, data):
    """标准 AES-128-CBC 解密（调用方处理去填充）。"""
    round_keys = _aes128_expand_key(key)
    prev = iv
    out = bytearray()
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _aes128_decrypt_block(blk, round_keys)
        out.extend(dec[j] ^ prev[j] for j in range(16))
        prev = blk
    return bytes(out)


def _aes128_ctr_crypt(key, iv, data):
    """标准 AES-128-CTR 加解密（大端 128-bit 计数器自增）。"""
    round_keys = _aes128_expand_key(key)
    counter = int.from_bytes(iv, "big")
    mask = (1 << 128) - 1
    out = bytearray(len(data))
    for off in range(0, len(data), 16):
        ks = _aes128_encrypt_block(counter.to_bytes(16, "big"), round_keys)
        chunk = data[off:off + 16]
        for j, b in enumerate(chunk):
            out[off + j] = b ^ ks[j]
        counter = (counter + 1) & mask
    return bytes(out)


def _xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _md5(data):
    return hashlib.md5(data).digest()


def _sha512(data):
    return hashlib.sha512(data).digest()


def _b64decode_loose(val):
    s = str(val or "").strip()
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s + pad)


def _le32(v):
    return struct.pack("<I", v & 0xFFFFFFFF)


def _be32(v):
    return struct.pack(">I", v & 0xFFFFFFFF)


def _le64(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def _i32_le(b, off):
    return struct.unpack_from("<I", b, off)[0]


def _i32_be(b, off):
    return struct.unpack_from(">I", b, off)[0]


def _i64_le(b, off):
    return struct.unpack_from("<Q", b, off)[0]


def _i64_be(b, off):
    return struct.unpack_from(">q", b, off)[0]


def _bit_reverse8(v):
    v &= 0xFF
    r = 0
    for _ in range(8):
        r = (r << 1) | (v & 1)
        v >>= 1
    return r


# ============================================================================
# 协议常量（对齐 N3urda/hongguoTV V5Constants / VendorConstants）
# ============================================================================

class V5Constants:
    MAGIC = bytes.fromhex("2d4b4fca49750d433fb5ae2c226dcc56")
    LICENSE = "646637794"
    FIELD21 = 369
    SIGN_KEY = bytes.fromhex("b23c2a470a20d105dc3f8c4438f8272ed46d6c89ffdcdedd5108698d26e9489d")
    SBOX = bytes.fromhex(
        "53290fe9e51f316f90f74a7e034d367784ab49237cd0135cdc632c322fd3be0e2624a417ecd9151a7ff64f60730a87f9445ec6ada2f865d22b696c4188f24c0d"
        "f37b75510b939f6bc2fe6883e68bc8c722181ba0bdb08c9871b50c9a16b46eea8eed20ba4b8a14e0fcf1468dbbef05a93e5a9d7dcf06898635c1fd99f5de287a"
        "80c594daaab19b6279fbd75070cb52eb2555c456e39e7839853874e2f0013ac0b64742d8ca10e4b79c955de8b843ce4ed464a6a72ed508091c92e7b3eedd1e1d"
        "d12afac321618fa3d65f9167c982f43d66a53c6a1997585b346dbf9672ff37cdbc073b2dae11453304df00815476b2a13fccdb30b957a8acafe1274002485912"
        "38922563e36406d37a24100b7902a028044e218453c2a399199c9d13dc40c55ba67e502273850ebdc1a2e2188b8f2d9e3cb909b8c46a2a9f4a6dd93007eafa65"
        "b7b3a881aa908cc74f0ad76bbbb58617c37012ca05a469fd44e62eecf1e4272ce860c0ae5eadf99b20d8f0234174006f3f110d7657d01645d4eff8f71471cbfe"
        "1cb2f52648727bf3c9de55153e031b4d61757db63dbf7782eeafe9018a8891362fb14759ac32bab03b349aeb5a377c5156be4c8dfbe13a684bda39cf836697c8"
        "94545fe0f2491acea9fc6252f4ff1e0fe72bd2df6e67a7f635e5bcc6d1a5dd951d89960887a18eb40c785cdb1f80ed42299333ab98cdd67f316cd54346585dcc"
        "d759fb722789b08807cc0fda293f7e5e1819bb0353517020b31d3d00374952bea2c421e862040a9ec892a05b266b7a0d0cc316f483b81af39715657ffe32ad8d"
        "e0c13077646035236ee5363e5f900e9a7cf850a81cd9960b6df73317226f99eaa6fff15cec34acb98246639b918ab2851466a7cdfc4ad1b52c2ae95a58d3734e"
        "47ddd5b7560193f644ef9c408b7dee39b4d6aabf4de761e3252d4c7ba3843187745d55e6a5db05d42b45caed43c0c5d0b64bfa9d94a4a9d8f2f0e1a108dcfd28"
        "8fd2bc1fc7bd675412138169cb09249875ba3b68cfb11180afae104fc9789571c6dfce02413886796ae21e3c488cc21b9f423a066c2eabf98e2fdeeb5776e4f5"
        "d09a515ba58cbbab3e37b09fd4f6d9244df80512e84cd7956be301cf64f1429d58577cc241f3a2c655144f81aaf95a4e108da894b38970561ae9002619fbbac9"
        "1fa922ed202bfc62cb08e0de2a7f3631435f8b47c8a3c563b4db4071ce74c46da6fa696a9e282d1e825d663b93bfd56c48dce1884bb10fccea063929f746443f"
        "d830a4232e53da21a1f2d1bdfebc3a02c10a1b8ad31d04fd616590d272ac737e98eb33af60528716bee78ec0ee8699031177277d9cff32542c67caf5f4459168"
        "1335ae0e178f3409a7803db83892dde5b9b7f0c750e24aef077badd678a09b850b84ec1597e4963cb5e675df1c0d6fb618496ecd76c35c798325590c2fb27a5e"
    )


class VendorConstants:
    VIDEO_UA = (
        "com.phoenix.read/71332 (Linux; U; Android 16; zh_CN; 25053RT47C; "
        "Build/BP2A.250605.031.A3; Cronet/TTNetVersion:04657795 2026-01-23 QuicVersion:c67e9834 2025-09-08)"
    )
    APP_UA = "com.phoenix.read/72232 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3)"
    PLAYER_UA = "com.phoenix.read/71532 (Linux; U; Android 9; SM-N9860; Build/PQ3A.190705.10241111;tt-ok/3.12.13.20)"
    TAB_UA = (
        "com.phoenix.read/73932 (Linux; U; Android 16; zh_CN; 25053RT47C; "
        "Build/BP2A.250605.031.A3; Cronet/TTNetVersion:04657795 2026-01-23 QuicVersion:c67e9834 2025-09-08)"
    )

    DEVICE = {
        "iid": "1905892595382586",
        "device_id": "1905892595378490",
        "ac": "wifi",
        "channel": "update_64",
        "aid": "8662",
        "app_name": "novelread",
        "version_code": "71332",
        "version_name": "7.1.3.32",
        "device_platform": "android",
        "os": "android",
        "ssmix": "a",
        "device_type": "25053RT47C",
        "device_brand": "Redmi",
        "language": "zh",
        "os_api": "36",
        "os_version": "16",
        "manifest_version_code": "71332",
        "resolution": "1280*2772",
        "dpi": "520",
        "update_version_code": "71332",
        "host_abi": "arm64-v8a",
        "dragon_device_type": "phone",
        "pv_player": "71332",
        "compliance_status": "0",
        "need_personal_recommend": "1",
        "player_so_load": "1",
        "is_android_pad_screen": "0",
    }

    SBOX = base64.b64decode(
        "+n0Ia5xZs0sEXznQOEqRmQBnpiCf9U2Ccybu3xhmgzOAAxn72f6uqqmwUsYL83klTni0NqxdGieeiNu9PGPsSRXBMB/cuFbUbM3KCUPINaPvHvSW0vwOcnuUhNHqRVpiAj/TEoE0K91+5ijypUYTATsh9mE3KSoN7Yyvv51cuyR2D3XkU4nhmI2xmmVwT1RMWKtub4sjxAcRDLrPoKSO2AU9FLLadMPX577Wf95IFj6FkKFVt3dCIsmGUC4X+WQxLJvxbRxEaOPpqJOXyzJX6+Vxaq3AzMfF/WAdoi1Hp+JRaV56zgpBtpWP97mH4DoGEIq1+FvV8LyS/3wvwugbQOwb2r26mJEMsiuDQTRn+wrYdrVGBVlhI3WQhyrjUBVMrLF5667llUcEaPCGPVGLD8qO5LlO8hKCvA7V9+8oJc9bXelqVQLhM76T5/WtnT45JKji+hdX0HoNCDDWuKON/QeaxB5uImSX0h2wv0VmP2zd2yeApxHcpsVS+MC2yFwAc2B7oBkTqsk1SEvTpM2fmfMQREBUfin0Bh+iq6EvPPavhWI2IX9e3yAas7Tm/3KEj2UmlFp36kN4x0rMLBRrxuh0U/zUHM4xcAMYjJY4MonxOl/X+alpt2M3WMI7w3HLnpIBigtNiJu7T21v4P6lSd5WFgntnMEt7oF92XzRLkJbTcGmXepE/UVOG6E/0YnhfS+q26utWcuxzpooyeD2cDlK1/8w9d28VzsRjbLuALbmGlp8+d7EzS6Au7lMpZ+ECMZvQmzwJ+eLOpxR+2chdUExp8ogQyq3v9l68rX4jCwjg0+PYKAEEzcU4wHFY2ZcdIHfWL1okD3SszT0GZMyKdZJrg1L2AeerB4tC0C4crp2EHGo5FYdSP7lwkeR2ocmnR+Ia8CYviUJlzOjhRZef9xuVOn3qcjow3fQgivsAmKKkg4+sA8F8/GWeDiGNhg8JM8KtFPMYWWkx5TVFX5t73kiNRJqjlIGVXtGZFCV4gzt0xcDopuZ6xz8r9Rzafpf9ywev8jh8592gHFIqpStZPuJxmDDMrNN0uBE3V+oscdoIzTJbRJ/t+sVvqnReJOgDJKk10fjisJwqyZBmnmn2BSFj8BvVtCMEbkuPOKdzw7eA11GPs04Qw8zWtkaZWwiO/wwpojqN6K0jY5RnNZA7vn4hPSul+nKCkVnVwQvg1zVxcSCtqORmB9KrJaBbssbCQivGJVJfVTt+hYxOtq4ZvWl8f4QAQZ0zGPffCgl9s6yT4vlvIdpu4YhBwA25wtQWZsc6GJYGWHyvSdeuh3mmUI9DSq13Fsp8C1MU3tqc04/df9LoTUXVXI5INOw/e8C7Hd+5CvbkMEFnnrUUmskEw=="
    )

    HASH_TABLE = (
        0xEBB64FAF, 0x07AADCC2, 0xCF3187BF, 0xE01138FF,
        0x6D0BFCFF, 0x5A30A3BE, 0xB41AD638, 0x34180EB8,
        0xF233EB6F, 0xB1A584CC, 0xCCC30DC7, 0x47D1DB51,
        0xD55653DE, 0x70A84FA1, 0x57473C12, 0xF76F0288,
        0x2C077F0A, 0xDA0DCAD0, 0xFBB86F6C, 0xFDC4CF00,
        0x688A020D, 0xE676C6A6, 0x8CD6338B, 0x1A3C8D0E,
        0xCCE8B06B, 0x6AD0ED0B, 0xA0522717, 0xDC71AC83,
        0x2285DB71, 0xD5B4DDA6, 0x736F8650, 0x6560306C,
        0x617CE2A6, 0xE423417E, 0x0A40E143, 0x544E4032,
        0x88DFFB2A, 0x716C1AE0, 0x4C467A88, 0x05B23BB3,
        0xE1D0B866, 0xBAA3DCB8, 0xAE3374D3, 0xC3381A50,
        0x1702F75B, 0xFE6DA368, 0xF0B4CF48, 0x4E0FFBB8,
        0x72AAD10D, 0x26C53A3D, 0xF2BCE0F6, 0xB4557581,
        0x4A257FDD, 0x8C3182A2, 0xAB0B3B86, 0x3D5DFB14,
        0x4F103634, 0xD37B52D7, 0x444EFF16, 0xEB0A33D1,
        0x6CA86F6E, 0x00284BA7, 0x08387CFA, 0x5FB37586,
    )

    KDF_SALT = bytes.fromhex(
        "4dd4c2e6b83162090e52b3c7a6733ba41cb2462b829ab58a196b39db57177524"
        "f49baf7f08e8d68d26a72e37c1a95a2f1f05a51892aef2949732b62a38aadd58"
    )


class AesV3:
    """对齐 htv_AesV3.kt 的协议变换器（支持 V3 / V5）。"""

    def __init__(self, key, timestamp, v5=False):
        self.v5 = v5
        word = timestamp & 3
        sbox_src = V5Constants.SBOX if v5 else VendorConstants.SBOX
        self.box = list(sbox_src[word * 256:(word + 1) * 256])
        if v5:
            self.con = ((2, 0, 3, 1), (1, 3, 2, 0), (3, 2, 1, 0), (2, 3, 1, 0))[word]
            self.order = (
                (0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11),
                (0, 9, 14, 11, 4, 13, 2, 3, 8, 1, 6, 15, 12, 5, 10, 7),
                (0, 9, 14, 3, 4, 13, 2, 15, 8, 1, 6, 11, 12, 5, 10, 7),
                (0, 9, 14, 15, 4, 13, 2, 3, 8, 1, 6, 11, 12, 5, 10, 7),
            )[word]
            initial = (0xBBB5DE72, 0xD4638D5B, 0x92A5F73B, 0x89F8A1C9)[word]
        else:
            self.con = ((1, 0, 2, 3), (2, 0, 3, 1), (0, 1, 3, 2), (1, 0, 2, 3))[word]
            self.order = (
                (0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3),
                (0, 9, 14, 15, 4, 13, 2, 7, 8, 1, 6, 3, 12, 5, 10, 11),
                (0, 9, 14, 7, 4, 13, 2, 11, 8, 1, 6, 3, 12, 5, 10, 15),
                (0, 9, 14, 11, 4, 13, 2, 7, 8, 1, 6, 15, 12, 5, 10, 3),
            )[word]
            initial = (0xCA025DDC, 0x823DC546, 0xC9420583, 0xC298225F)[word]

        initial_signed = initial - 0x100000000 if initial >= 0x80000000 else initial
        init_block = _le32(initial) * 4
        expanded = list(_xor_bytes(init_block, key)) + [0] * 32
        rounds = 8
        for i in range(4, 12):
            at = 4 * (i - 1)
            a, b, c, d = expanded[at], expanded[at + 1], expanded[at + 2], expanded[at + 3]
            if (i & 3) == 0:
                t = ((initial_signed >> (rounds & 24)) ^ self.box[b]) & 255
                b = self.box[c]
                c = self.box[d]
                d = self.box[a]
                a = t
            rounds += 2
            expanded[at + 4] = a ^ expanded[at - 12]
            expanded[at + 5] = b ^ expanded[at - 11]
            expanded[at + 6] = c ^ expanded[at - 10]
            expanded[at + 7] = d ^ expanded[at - 9]
        self.keys = [expanded[i * 4:i * 4 + 4] for i in range(12)]

    def _block(self, value):
        rows = [[value[i * 4 + j] for j in range(4)] for i in range(4)]
        con = self.con
        box = self.box
        order = self.order
        keys = self.keys

        def add_con(offset):
            for i in range(4):
                ki = keys[offset + i]
                ri = rows[i]
                for j in range(4):
                    ri[j] ^= ki[con[j]]

        add_con(0)
        for rnd in (1, 2):
            for i in range(4):
                for j in range(4):
                    rows[i][j] = box[rows[i][j]]
            before = [r[:] for r in rows]
            for i in range(4):
                rows[i] = before[con[i]][:]
            flat = [rows[i][j] for i in range(4) for j in range(4)]
            for i in range(16):
                rows[i // 4][i % 4] = flat[order[i]]
            if rnd == 1:
                for i in range(4):
                    old = rows[i][:]
                    rows[i] = [old[con[j]] for j in range(4)]
                for i in range(4):
                    t = rows[0][i] ^ rows[1][i] ^ rows[2][i] ^ rows[3][i]
                    u = rows[0][i]
                    rows[0][i] ^= t ^ _xtime(rows[0][i] ^ rows[1][i])
                    rows[1][i] ^= t ^ _xtime(rows[1][i] ^ rows[2][i])
                    rows[2][i] ^= t ^ _xtime(rows[2][i] ^ rows[3][i])
                    rows[3][i] ^= t ^ _xtime(rows[3][i] ^ u)
            add_con(rnd * 4)

        for i in range(4):
            for j in range(4):
                rows[i][j] ^= keys[4 + i][j]
        return bytes(rows[i][j] for i in range(4) for j in range(4))

    def encrypt(self, source, iv):
        if len(source) < 248:
            raise ValueError("AesV3 source must be >= 248 bytes")
        plaintext = bytearray(32)
        wire = (6, 5, 3, 4, 2, 7, 1, 0) if self.v5 else (5, 6, 2, 4, 3, 1, 0, 7)
        compact = (1, 7, 3, 6, 2, 0, 4, 5) if self.v5 else (1, 6, 0, 7, 2, 4, 5, 3)
        for i in range(31):
            acc = 0
            base = i * 8
            for j in range(8):
                acc |= ((source[base + j] >> wire[j]) & 1) << compact[j]
            plaintext[i] = acc
        plaintext[31] = 1
        first = self._block(_xor_bytes(bytes(plaintext[:16]), iv))
        key = first + self._block(_xor_bytes(bytes(plaintext[16:32]), first))
        out = bytearray(source)
        for i in range(31):
            base = i * 8
            ki = key[i]
            for j in range(8):
                at = base + j
                out[at] = (out[at] & (~(1 << wire[j]) & 0xFF)) | (((ki >> compact[j]) & 1) << wire[j])
        return bytes([key[-1]]) + bytes(out)


def _varint(val):
    n = val & 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while n > 127:
        out.append((n & 127) | 128)
        n >>= 7
    out.append(n)
    return bytes(out)


def _proto(*fields):
    out = bytearray()
    for item in fields:
        tag, value = item[0], item[1]
        ftype = item[2] if len(item) > 2 else "string"
        if ftype == "sint":
            n = int(value)
            out.extend(_varint(tag << 3))
            out.extend(_varint((-n * 2 - 1) if n < 0 else (n * 2)))
        elif ftype == "float":
            out.extend(_varint((tag << 3) | 5))
            out.extend(struct.pack("<f", float(value)))
        else:
            b = value if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8")
            if b:
                out.extend(_varint((tag << 3) | 2))
                out.extend(_varint(len(b)))
                out.extend(b)
    return bytes(out)


def _encode_query_part(val):
    return urllib.parse.quote(str(val), safe="-_.~")


def _encode_query(values):
    return "&".join(f"{_encode_query_part(k)}={_encode_query_part(v)}" for k, v in values.items())


class HgSigner:
    """对齐 htv_Signer.kt 的红果 V3/V5 请求签名器。"""

    def __init__(self, device=None, mobile_v5=False, process_nonce=None):
        self.device = dict(device or VendorConstants.DEVICE)
        self.mobile_v5 = mobile_v5
        self.process_started = int(time.time() * 1000)
        if process_nonce is None:
            raw_nonce = os.urandom(18)
            process_nonce = base64.urlsafe_b64encode(raw_nonce).decode("ascii").rstrip("=")
        self.process_nonce = process_nonce
        if len(process_nonce) == 25 and process_nonce.startswith("A"):
            self.device_token = process_nonce
        else:
            self.device_token = "A" + (process_nonce + "A" * 24)[:24]

    @staticmethod
    def _rand32():
        return random.getrandbits(32)

    @staticmethod
    def _get_iv(initial, data):
        val = initial & 0xFFFFFFFF
        for i, b in enumerate(data):
            if (i & 1) == 0:
                val = ((val >> 4) ^ val ^ ((val << 6) & 0xFFFFFFFF) ^ b) & 0xFFFFFFFF
            else:
                val = (~((val >> 7) ^ val ^ (b | ((val << 12) & 0xFFFFFFFF)))) & 0xFFFFFFFF
        return val

    def _iv(self, query_sm3, body_md5, ts):
        return self._get_iv(self._get_iv(self._get_iv(0x20230928, query_sm3), body_md5), _le32(ts))

    def branch(self, query, body, ts):
        q_sm3 = _sm3(query.encode("utf-8"))
        b_md5 = _md5(body) if body is not None else bytes(16)
        nibble = self._iv(q_sm3, b_md5, ts) & 15
        if self.mobile_v5:
            return 0 if nibble == 12 else 1
        return nibble % 3

    @staticmethod
    def _sum_md5(data):
        check = 0x20220420
        for i in range(12):
            temp = ((check >> (3 if (i & 1) == 0 else 5)) ^ check) & 0xFFFFFFFF
            if (i & 1) == 0:
                check = (data[i] ^ ((check << 7) & 0xFFFFFFFF)) & 0xFFFFFFFF
            else:
                check = (~(data[i] | ((check << 11) & 0xFFFFFFFF))) & 0xFFFFFFFF
            check = (check ^ temp) & 0xFFFFFFFF
        return ((check | 4) ^ 0x1000000) & 0xFFFFFFFF

    def hash_f13(self, query_sm3, body_md5, ts):
        nibble = self._iv(query_sm3, body_md5, ts) & 15
        if self.mobile_v5:
            if nibble != 12:
                raise ValueError("Unsupported V5 hash branch")
            iv_v1 = 0x9D4A97C2
        else:
            if nibble % 3 != 0:
                raise ValueError("Unsupported V3 hash branch")
            index = nibble // 3
            iv_v1 = (0xC4A78580, 0xB3C0FD39, 0xC58C5686, 0xC9AA3BA7, 0xF5A7ADF2, 0x963C2ED1)[index]

        count = (iv_v1 + ts) & 0xFFFFFFFF
        tt = [_ror32(v, (count + 1) & 255) for v in VendorConstants.HASH_TABLE]
        shift = (count + 2) & 7
        pad = bytes(((b | (b << 8)) >> shift) & 0xFF for b in (0xFA, 0x45, 0x61, 0xD7))
        data = query_sm3 + body_md5 + _le32(ts) + pad + bytes.fromhex("00000000000001a0")
        di = [_i32_be(data, i) for i in range(0, len(data), 4)]
        for i in range(112):
            x = di[i + 1]
            y = di[i + 14]
            val = (
                di[i]
                + di[i + 9]
                + (_rol32(x, 14) ^ _rol32(x, 25) ^ (x >> 3))
                + (_rol32(y, 13) ^ _rol32(y, 15) ^ (y >> 10))
            ) & 0xFFFFFFFF
            di.append(val)

        initial = [
            _ror32(v, count)
            for v in (
                0x7ABA4FC8, 0x67166507, 0x6403FA00, 0x340F512F,
                984304912, 3005047866, 2874125293, 2152413264,
            )
        ]
        if self.mobile_v5:
            chosen = (96, 1, 3, 4, 0, 6, 5, 2, 0, 7, 7)
        else:
            index = nibble // 3
            chosen = (
                (101, 5, 7, 6, 3, 2, 1, 0, 5, 4, 3),
                (96, 0, 6, 7, 5, 3, 2, 1, 5, 4, 4),
                (96, 7, 6, 2, 1, 4, 0, 5, 4, 3, 5),
                (99, 3, 6, 2, 4, 5, 1, 0, 0, 7, 6),
                (96, 0, 5, 6, 7, 3, 1, 2, 5, 4, 4),
                (100, 2, 0, 3, 5, 4, 6, 7, 2, 1, 5),
            )[index]

        d = list(initial)
        for i in range(chosen[0]):
            base = (iv_v1 + i) & 0xFFFFFFFF
            n1 = (((d[chosen[3]] ^ d[chosen[4]]) & d[chosen[1]]) ^ d[chosen[3]]) & 0xFFFFFFFF
            n2 = (_rol32(d[chosen[1]], 26) ^ _rol32(d[chosen[1]], 21) ^ _rol32(d[chosen[1]], 7)) & 0xFFFFFFFF
            n4 = (di[base & 127] + n1 + n2 + tt[base & 63] + d[chosen[5]]) & 0xFFFFFFFF
            n5 = (_rol32(d[chosen[2]], 30) ^ _rol32(d[chosen[2]], 19) ^ _rol32(d[chosen[2]], 10)) & 0xFFFFFFFF
            n6 = ((d[chosen[2]] & d[chosen[6]]) | ((d[chosen[2]] | d[chosen[6]]) & d[chosen[7]])) & 0xFFFFFFFF
            old = d[chosen[9]]
            d.insert(0, d.pop(7))
            d[chosen[10]] = (n5 + n6 + n4) & 0xFFFFFFFF
            d[chosen[8]] = (old + n4) & 0xFFFFFFFF

        ret = b"".join(_be32((d[i] + initial[i]) & 0xFFFFFFFF) for i in range(8))
        folded = _xor_bytes(ret[:16], ret[16:32])
        tail = self._sum_md5(folded) | (0x20 if self.mobile_v5 else 0)
        return folded + _le32(tail)

    @staticmethod
    def gorgon(query, body, ts, rand_int):
        inp = (
            _md5(query.encode("utf-8"))[:4]
            + (_md5(body)[:4] if body is not None else bytes(4))
            + bytes(4)
            + _le32(67503104)
            + _be32(ts)
        )
        key = (0x4A, 0x40, 0x16, (rand_int >> 8) & 255, 0x47, 0x6C, 1, rand_int & 255)
        s = list(range(256))
        j = 0
        for i in range(256):
            j = (j + s[i] + key[i % 8]) & 255
            s[i] = s[j]
        j = 0
        out = bytearray(len(inp))
        for n in range(len(inp)):
            i = n + 1
            j += s[i]
            y = s[j & 255]
            s[i] = y
            out[n] = inp[n] ^ s[(y + y) & 255]
        for i in range(len(out)):
            v = ((out[i] >> 4) | (out[i] << 4)) & 255
            nxt = out[i + 1 if i + 1 < len(out) else 0]
            rev = _bit_reverse8(nxt ^ v)
            out[i] = (~(rev ^ 20)) & 255
        return (bytes.fromhex("8404") + bytes([rand_int & 255, (rand_int >> 8) & 255, 0x40, 1]) + bytes(out)).hex()

    @staticmethod
    def _xmxor(data, key):
        n = len(data)
        encoded = [0] * n
        for i, v in enumerate(data):
            at = (i * 4) & 28
            d0 = key[at]
            d1 = key[at + 1]
            d2 = (((v << 4) | (v >> 4)) & 255) + d0
            d2 = (~d2) ^ d1
            d2 = (((d2 & 255) << 3) | ((d2 & 255) >> 5)) & 255
            d2 = (d2 + d1) & 255
            d2 = (d2 ^ d0) & 255
            encoded[n - i - 1] = (~d2) & 255
        last = encoded[-1] ^ encoded[-2]
        first = encoded[0]
        encoded[0] = ((~last) + first) & 255
        encoded[1] = ((encoded[0] ^ encoded[-1] ^ 254) + encoded[1]) & 255
        encoded[2] = (
            encoded[2]
            + (((last - first) ^ (((encoded[1] << 3) | (encoded[1] >> 5)) & 255) ^ 2))
        ) & 255
        for i in range(n - 4):
            temp = ((((encoded[i + 2] << 3) | (encoded[i + 2] >> 5)) & 255) ^ encoded[i + 1] ^ (i + 3))
            encoded[i + 3] = ((~temp) + encoded[i + 3]) & 255
        encoded[-1] = encoded[-1] ^ encoded[-2]
        encoded[0] = ((encoded[0] ^ encoded[1]) + sum(encoded[1:])) & 255
        return bytes(encoded)

    def _device_proto_v3(self, identity=None):
        who = identity or self.device
        return _proto(
            (1, 1, "sint"), (2, 2, "sint"), (3, "8662"), (4, who["device_id"]),
            (5, self.process_nonce), (6, "!noperm!"),
            (7, -888888, "sint"), (8, -888888, "sint"), (9, 3, "sint"), (10, -888888, "sint"),
            (11, "!notset!"), (12, "Asia/Shanghai,8"), (13, "zh_CN"), (14, 4, "sint"),
            (16, 0.0, "float"), (17, 0.0, "float"), (18, 0.0, "float"),
            (19, 0.0, "float"), (20, 0.0, "float"), (21, 0.0, "float"),
            (22, "16"), (23, 41, "sint"), (24, 36, "sint"),
            (25, self.process_started, "sint"), (26, self.process_started, "sint"),
            (27, self.process_started, "sint"), (28, self.process_started, "sint"),
            (29, -1, "sint"),
            (30, "25053RT47C"), (31, "Redmi"), (32, "25053RT47C"),
            (33, "25053RT47C"), (34, "Xiaomi"), (35, "Redmi"), (36, "Redmi"),
            (38, 31, "sint"),
        )

    def medusa(self, url, body, ts, identity=None):
        if self.mobile_v5:
            return self.medusa_v5(url, body, ts, identity or self.device)
        who = identity or self.device
        body_md5 = _md5(body) if body is not None else bytes(16)
        q_bytes = url.split("?", 1)[1].encode("utf-8") if "?" in url else b""
        q_sm3 = _sm3(q_bytes)
        q_body_ts = self.hash_f13(q_sm3, body_md5, ts)
        nested = _proto((1, 111, "sint"), (2, 10, "sint"), (3, 694367, "sint"), (5, 586952199, "sint"))
        msg_rand = self._rand32()
        env_launch = random.randint(100, 120)
        env_pid = random.randint(10001, 12000)
        version = who.get("version_name", "7.1.3.32")
        env = _proto(
            (1, env_launch, "sint"), (2, 146331399, "sint"), (3, 146331396, "sint"),
            (5, 7, "sint"), (6, "v04.06.04.03-bugfix"), (7, env_pid, "sint"),
            (12, self._device_proto_v3(who)),
            (13, _proto((1, int(time.time()), "sint"), (2, -2, "sint"), (4, 200, "sint"))),
            (14, version),
        )
        query_hash = _sm3(q_bytes + body_md5 + b"none")
        message = _proto(
            (1, bytes.fromhex("f7e85ffad7d7dc3bd62ac87057cf6118")),
            (2, 3, "sint"), (3, msg_rand, "sint"), (4, "8662"), (5, who["device_id"]),
            (6, "1588093228"), (7, version), (8, "v04.06.04-ml-android"),
            (9, 67503104, "sint"), (10, bytes.fromhex("4001000000000000")),
            (12, ts, "sint"), (13, q_body_ts), (14, q_sm3[:6]),
            (15, nested), (16, self.process_nonce), (17, ts, "sint"),
            (19, query_hash), (20, "none"), (21, 312, "sint"), (23, env),
            (24, '{"cmr":16777216,"cmr2":16777216,"un_h":1879194040,"vpn":0,"kd":0,"fkd":3672518972,"pd":-1872573247,"dyn":"","do":0,"tk":true}'),
        )
        r = self._rand32()
        sign_key = bytes.fromhex("8ebdfa3806ecc5cee79423e6029ed82540bc2218bb7eaef71cb691f7aa8aa2f5")
        h = _sm3(sign_key + _le32(r) + sign_key)
        d1 = (r >> 16) & 255
        seed = _le32((~(((d1 << 11) | (r >> 24)) ^ (d1 >> 5) ^ d1)) & 0xFFFFFFFF)
        transformed = bytearray((bytes.fromhex("4001000000000000") + self._xmxor(message, h))[::-1])
        for i in range(len(transformed)):
            transformed[i] ^= seed[(~i) & 3]
        check = ((q_sm3[0] & 63) << 14) | 0x18000001 | ((q_body_ts[0] & 63) << 8)
        packed = (
            bytes([0x35])
            + _le32(self._rand32())
            + _le32(check)
            + bytes(transformed)
            + bytes([(r >> 16) & 255, (r >> 24) & 255])
        )
        encrypted = AesV3(bytes.fromhex("f1593376766ea98d34f31b057a9d5be4"), ts, v5=False).encrypt(
            packed, bytes.fromhex("1fe109a4125283f418de9e051a969e12")
        )
        version_bytes = bytes.fromhex("03000000f7e85ffad7d7dc3bd62ac87057cf6118")
        prefix = b"".join(_le32(_i32_le(version_bytes, i) ^ ts) for i in range(0, 20, 4))
        return base64.b64encode(prefix + bytes([r & 255, (r >> 8) & 255, 0, 1]) + encrypted).decode("ascii")

    def medusa_v5(self, url, body, ts, who):
        q_bytes = url.split("?", 1)[1].encode("utf-8") if "?" in url else b""
        q_sm3 = _sm3(q_bytes)
        body_md5 = _md5(body) if body is not None else bytes(16)
        f13 = self.hash_f13(q_sm3, body_md5, ts)
        flags = bytes(8)
        version = who.get("version_name", "7.4.7.32")
        brand = who.get("device_brand") or "HONOR"
        dtype = who.get("device_type", "25053RT47C")
        now_ms = int(time.time() * 1000)
        device_info = _proto(
            (1, 1, "sint"), (2, 2, "sint"), (3, "8662"), (4, who["device_id"]),
            (5, self.device_token), (6, "!noperm!"),
            (7, -888888, "sint"), (8, -888888, "sint"), (9, 3, "sint"), (10, -888888, "sint"),
            (11, "!notset!"), (12, "Asia/Shanghai,8"), (13, "zh_CN"), (14, 4, "sint"),
            (16, 0.0, "float"), (17, 0.0, "float"), (18, 0.0, "float"),
            (19, 0.0, "float"), (20, 0.0, "float"), (21, 0.0, "float"),
            (22, who.get("os_version", "16")), (23, 41, "sint"), (24, 36, "sint"),
            (25, self.process_started, "sint"), (26, self.process_started, "sint"),
            (27, self.process_started, "sint"), (28, now_ms, "sint"),
            (29, -1, "sint"), (30, dtype), (31, brand), (32, dtype), (33, dtype),
            (34, brand), (35, brand), (36, brand), (38, 31, "sint"),
        )
        env = _proto(
            (1, random.randint(100, 120), "sint"),
            (2, 247235599, "sint"), (3, 247235596, "sint"),
            (5, 7, "sint"), (6, "v04.10.03.04-bugfix"),
            (7, random.randint(10001, 12000), "sint"),
            (8, who.get("channel", "update_64")),
            (12, device_info),
            (13, _proto((1, ts, "sint"), (2, -2, "sint"), (4, 200, "sint"))),
            (14, version),
        )
        message = _proto(
            (1, V5Constants.MAGIC), (2, 5, "sint"), (3, self._rand32(), "sint"),
            (4, "8662"), (5, who["device_id"]), (6, V5Constants.LICENSE),
            (7, version), (8, "v04.10.03-ml-android"), (9, 0x040A0300, "sint"),
            (10, flags), (12, ts, "sint"), (13, f13), (14, q_sm3[:6]),
            (15, _proto((1, 305, "sint"), (2, 4, "sint"), (3, 694367, "sint"), (5, 1621072674, "sint"))),
            (16, self.device_token),
            (17, ts, "sint"), (20, "none"), (21, V5Constants.FIELD21, "sint"),
            (23, env),
            (24, '{"cmr":16777216,"cmr2":16777216,"un_h":11,"vpn":0,"kd":0,"dyn":"","do":1,"tk":true}'),
        )
        nonce = self._rand32()
        key = V5Constants.SIGN_KEY
        h = _sm3(key + _le32(nonce) + key)
        high = (nonce >> 16) & 255
        seed = _le32((~(((high << 11) | (nonce >> 24)) ^ (high >> 5) ^ high)) & 0xFFFFFFFF)
        transformed = bytearray((flags + self._xmxor(message, h))[::-1])
        for i in range(len(transformed)):
            transformed[i] ^= seed[(~i) & 3]
        check = 0x18000001 | ((q_sm3[0] & 63) << 14) | ((f13[0] & 63) << 8)
        packed = (
            bytes([0xCA])
            + _le32(self._rand32())
            + _le32(check)
            + bytes(transformed)
            + bytes([(nonce >> 16) & 255, (nonce >> 24) & 255])
        )
        encrypted = AesV3(_md5(key[:16]), ts, v5=True).encrypt(packed, _md5(key[16:32]))
        prefix = bytearray(_le32(5) + V5Constants.MAGIC)
        ts_le = _le32(ts)
        for i in range(len(prefix)):
            prefix[i] ^= ts_le[i & 3]
        return base64.b64encode(
            bytes(prefix) + bytes([nonce & 255, (nonce >> 8) & 255, 0, 1]) + encrypted
        ).decode("ascii")

    def helios(self, ts):
        rnd = self._rand32()
        ascii_hex = _md5(_le32(rnd) + b"8662").hex().encode("ascii")
        words = [_i64_le(ascii_hex, i * 8) for i in range(4)]
        table = [words[0]]
        b0 = words.pop(0)
        b8 = words.pop(0)
        for i in range(34):
            x8 = ((_ror64(b8, 8) + b0) & 0xFFFFFFFFFFFFFFFF) ^ i
            words.append(x8)
            x8 = x8 ^ _ror64(b0, 61)
            table.append(x8)
            b0 = x8
            b8 = words.pop(0)
        lic = V5Constants.LICENSE if self.mobile_v5 else "1588093228"
        text = f"{ts}-{lic}-8662".encode("ascii")
        pad_len = 16 - (len(text) % 16)
        data = text + bytes([pad_len] * pad_len)
        out = bytearray(_le32(rnd))
        for at in range(0, len(data), 16):
            a = _i64_le(data, at)
            b = _i64_le(data, at + 8)
            for i in range(34):
                b = table[i] ^ ((a + _ror64(b, 8)) & 0xFFFFFFFFFFFFFFFF)
                a = b ^ _ror64(a, 61)
            out.extend(_le64(a))
            out.extend(_le64(b))
        return base64.b64encode(bytes(out)).decode("ascii")

    def sign(self, base, values, body=None, identity=None):
        """V3 浏览请求签名（用于分集目录、App 搜索）。"""
        now = int(time.time() * 1000)
        ts = now // 1000
        for offset in range(128):
            ticket = now + offset
            params = dict(values)
            params["ts"] = str(ts)
            params["_rticket"] = str(ticket)
            query = _encode_query(params)
            if self.branch(query, body, ts) == 0:
                url = f"{base}?{query}"
                headers = {
                    "User-Agent": VendorConstants.VIDEO_UA if body is not None else VendorConstants.APP_UA,
                    "Accept": "application/json; charset=utf-8,application/x-protobuf",
                    "x-ss-req-ticket": str(ticket),
                    "x-tt-request-tag": "t=0;n=0",
                    "passport-sdk-version": "50561",
                    "sdk-version": "2",
                    "x-xs-from-web": "0",
                    "x-khronos": str(ts),
                    "x-ladon": base64.b64encode(_be32(ts)).decode("ascii"),
                    "x-argus": base64.b64encode(_le32(ts)).decode("ascii"),
                    "x-gorgon": self.gorgon(query, body, ts, random.randint(0, 65535)),
                    "x-helios": self.helios(ts),
                    "x-medusa": self.medusa(url, body, ts, identity),
                    "x-tt-dt": "",
                }
                if body is not None:
                    headers["Content-Type"] = "application/json; charset=UTF-8"
                    headers["x-vc-bdturing-sdk-version"] = "3.7.2.cn"
                    headers["x-ss-stub"] = _md5(body).hex().upper()
                return url, headers
        raise RuntimeError("无法生成 V3 请求签名")

    def sign_playback(self, base, values, body=None, now=None):
        """V5 播放请求签名（用于 video_model/v1 与 video_tab/multi_video_model/v1）。"""
        if now is None:
            now = int(time.time() * 1000)
        ts = now // 1000
        for offset in range(1024):
            ticket = now + offset
            params = dict(values)
            params["_rticket"] = str(ticket)
            query = _encode_query(params)
            if self.branch(query, body, ts) != 0:
                continue
            url = f"{base}?{query}"
            headers = {
                "x-khronos": str(ts),
                "x-helios": self.helios(ts),
                "x-medusa": self.medusa_v5(url, body, ts, params),
            }
            if body is not None:
                headers["Content-Type"] = "application/json; charset=utf-8"
                headers["x-ss-stub"] = _md5(body).hex().upper()
            return url, headers
        raise RuntimeError("无法生成 V5 播放签名")


# ============================================================================
# 匿名设备注册（对齐 htv_DeviceRegister.kt）
# ============================================================================

class DeviceRegister:
    URL = (
        "https://log5-applog-lf.fqnovel.com/service/2/device_register/"
        "?tt_data=a&cronet_version=8d40f833_2026-03-03&ttnet_version=4.2.243.31-douyin&use_store_region_cookie=1"
    )
    CONTENT_TYPE = "application/octet-stream;tt-data=a"
    MAGIC = bytes([0x74, 0x63, 0x05, 0x10, 0x00, 0x00])

    @classmethod
    def tt_encrypt(cls, data):
        rnd = os.urandom(32)
        derived = _sha512(_sha512(rnd) + VendorConstants.KDF_SALT)
        body = _sha512(data) + data
        pad_len = 16 - (len(body) % 16)
        padded = body + bytes([pad_len] * pad_len)
        encrypted = _aes128_cbc_encrypt(derived[:16], derived[16:32], padded)
        return cls.MAGIC + rnd + encrypted

    @classmethod
    def build_payload(cls, cdid, openudid, now_ms=None):
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        obj = {
            "magic_tag": "ss_app_log",
            "header": {
                "display_name": "红果免费短剧",
                "update_version_code": 73932,
                "manifest_version_code": 73932,
                "app_version_minor": "7.3.9.32",
                "aid": 8662,
                "channel": "update_64",
                "package": "com.phoenix.read",
                "app_version": "7.3.9.32",
                "version_code": 73932,
                "sdk_version": "3.7.0-rc.34-fanqie-xiaoshuo",
                "sdk_target_version": 29,
                "git_hash": "3a88f4e",
                "os": "Android",
                "os_version": "16",
                "os_api": 36,
                "device_model": "25053RT47C",
                "device_brand": "Redmi",
                "device_manufacturer": "Xiaomi",
                "cpu_abi": "arm64-v8a",
                "release_build": "b5e187f",
                "density_dpi": 520,
                "display_density": "mdpi",
                "resolution": "1280x2772",
                "language": "zh",
                "timezone": 8,
                "access": "wifi",
                "not_request_sender": 0,
                "carrier": "CHINA MOBILE",
                "mcc_mnc": "46000",
                "rom": "eng.root.20231116.160340",
                "rom_version": "BP2A.250605.031.A3 release-keys",
                "cdid": cdid,
                "sig_hash": "56a962410c494bbaf0b58dba20cae56f",
                "openudid": openudid,
                "clientudid": str(uuid.uuid4()),
                "ipv6_list": [],
                "region": "CN",
                "tz_name": "Asia/Shanghai",
                "tz_offset": 28800,
                "sim_region": "cn",
                "sim_serial_number": [],
                "oaid_may_support": False,
                "req_id": str(uuid.uuid4()),
                "device_platform": "android",
                "custom": {
                    "account_region_src": "fallback",
                    "host_bit": 64,
                    "account_region": "cn",
                    "dragon_device_type": "phone",
                },
                "pre_installed_channel": "",
                "apk_first_install_time": now_ms,
                "is_system_app": 0,
                "sdk_flavor": "china",
                "guest_mode": 0,
            },
            "_gen_time": now_ms,
        }
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return cls.tt_encrypt(gzip.compress(raw))

    @classmethod
    def build_headers(cls, body, now_ms=None):
        if now_ms is None:
            now_ms = int(time.time() * 1000)
        return {
            "User-Agent": VendorConstants.APP_UA,
            "Content-Type": cls.CONTENT_TYPE,
            "log-encode-type": "gzip",
            "x-ss-dp": "8662",
            "x-ss-req-ticket": str(now_ms),
            "x-vc-bdturing-sdk-version": "4.0.3.cn",
            "lc": "101",
            "sdk-version": "2",
            "passport-sdk-version": "5051452",
            "x-neptune": "-8|50:51:59:30:40:47:49:39",
            "x-ss-stub": _md5(body).hex().upper(),
        }


# ============================================================================
# HTTP 工具封装（优先 requests，自动降级 urllib）
# ============================================================================

def _http_request(method, url, headers=None, data=None, timeout=12):
    hdrs = dict(headers or {})
    if requests is not None:
        resp = requests.request(method, url, headers=hdrs, data=data, timeout=timeout)
        set_cookies = []
        raw_hdrs = getattr(resp.raw, "headers", None)
        if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
            set_cookies = raw_hdrs.getlist("Set-Cookie")
        elif "Set-Cookie" in resp.headers:
            set_cookies = [resp.headers["Set-Cookie"]]
        return resp.status_code, resp.text, set_cookies

    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            if resp.headers.get("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            return resp.status, raw.decode("utf-8", errors="replace"), set_cookies
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            if e.headers and e.headers.get("Content-Encoding", "").lower() == "gzip":
                raw = gzip.decompress(raw)
        except Exception:
            pass
        return e.code, raw.decode("utf-8", errors="replace"), []


class SearchKit:
    """App 搜索（tab_type 11 短剧 + 19 漫剧）：设备注册 + V3 签名，来自「红果短剧1」。"""
    NUMERIC_RE = re.compile(r"^[0-9]{1,30}$")
    TAG_RE = re.compile(r"<[^>]+>")

    def __init__(self):
        self._lock = threading.Lock()
        self._search_signer = None
        self._device_session = None
        self._search_cursors = {}
        self._cache_file = os.path.join(tempfile.gettempdir(), "hongguo_device_v55.json")

    def _load_cached_device(self):
        try:
            if not os.path.exists(self._cache_file):
                return None
            with open(self._cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            if time.time() - float(data.get("ts", 0)) > 6 * 3600:
                return None
            if data.get("device_id") and data.get("iid") and data.get("cdid"):
                return data
        except Exception:
            pass
        return None

    def _save_cached_device(self, session):
        try:
            with open(self._cache_file, "w", encoding="utf-8") as f:
                json.dump(session, f, ensure_ascii=False)
        except Exception:
            pass

    def _get_device_session(self, force_refresh=False):
        with self._lock:
            if not force_refresh and self._device_session:
                if time.time() - self._device_session.get("ts", 0) < 6 * 3600:
                    return self._device_session
            if not force_refresh:
                cached = self._load_cached_device()
                if cached:
                    self._device_session = cached
                    return cached

            cdid = str(uuid.uuid4())
            openudid = uuid.uuid4().hex[:16]
            now_ms = int(time.time() * 1000)
            body = DeviceRegister.build_payload(cdid, openudid, now_ms)
            headers = DeviceRegister.build_headers(body, now_ms)
            try:
                status, text, set_cookies = _http_request("POST", DeviceRegister.URL, headers=headers, data=body, timeout=10)
                if status == 200 and text:
                    obj = json.loads(text)
                    did = str(obj.get("device_id_str") or obj.get("device_id") or "")
                    iid = str(obj.get("install_id_str") or obj.get("install_id") or "")
                    if did and iid and did != "0" and iid != "0":
                        cookies = {}
                        for sc in set_cookies:
                            first = sc.split(";", 1)[0].strip()
                            if "=" in first:
                                k, v = first.split("=", 1)
                                if k.strip() and v.strip():
                                    cookies[k.strip()] = v.strip()
                        keep = ("install_id", "ttreq", "store-region", "store-region-src")
                        cookie_str = "; ".join(f"{k}={cookies[k]}" for k in keep if k in cookies)
                        session = {
                            "device_id": did,
                            "iid": iid,
                            "cdid": cdid,
                            "openudid": openudid,
                            "device_token": str(obj.get("device_token") or ""),
                            "cookie": cookie_str,
                            "ts": time.time(),
                        }
                        self._device_session = session
                        self._search_signer = None
                        self._save_cached_device(session)
                        return session
            except Exception:
                pass

            fallback = {
                "device_id": VendorConstants.DEVICE["device_id"],
                "iid": VendorConstants.DEVICE["iid"],
                "cdid": cdid,
                "openudid": openudid,
                "device_token": "",
                "cookie": "",
                "ts": time.time(),
            }
            self._device_session = fallback
            return fallback

    @staticmethod
    def _clean_text(val):
        if not val:
            return ""
        text = SearchKit.TAG_RE.sub("", str(val))
        return html.unescape(text).strip()

    @staticmethod
    def _clean_url(val):
        if not val:
            return ""
        u = str(val).strip()
        if u.startswith("//"):
            return "https:" + u
        return u

    @staticmethod
    def _normalize_kw(text):
        s = unicodedata.normalize("NFKC", str(text or "")).lower()
        return "".join(ch for ch in s if ch.isalnum())

    def _parse_app_search(self, body, tab_type):
        if not body:
            return [], False, "", "", None
        data = json.loads(body.lstrip("\ufeff"))
        code = data.get("code", data.get("Code", -1))
        if code != 0:
            return [], False, "", "", None
        tabs = data.get("search_tabs") or (data.get("data") or {}).get("search_tabs") or []
        tab = None
        for t in tabs:
            if isinstance(t, dict) and int(t.get("tab_type") or 0) == tab_type:
                tab = t
                break
        if not tab:
            return [], False, "", "", None

        rows = tab.get("data") or []
        vods = []
        for cell in rows:
            if not isinstance(cell, dict):
                continue
            cells = [cell]
            lynx = cell.get("lynx_data")
            if isinstance(lynx, str):
                try:
                    lynx = json.loads(lynx)
                except Exception:
                    lynx = None
            if isinstance(lynx, dict) and isinstance(lynx.get("cell_data"), list):
                cells.extend(c for c in lynx["cell_data"] if isinstance(c, dict))

            for row in cells:
                vd = row.get("video_data")
                videos = vd if isinstance(vd, list) else ([vd] if isinstance(vd, dict) else [])
                for video in videos:
                    if not isinstance(video, dict):
                        continue
                    sid = str(
                        video.get("series_id")
                        or row.get("book_id")
                        or row.get("search_result_id")
                        or ""
                    ).strip()
                    if not SearchKit.NUMERIC_RE.match(sid):
                        continue
                    hl = (row.get("search_high_light") or {}).get("title") or {}
                    title = self._clean_text(
                        video.get("series_name")
                        or video.get("series_title")
                        or video.get("title")
                        or hl.get("text")
                        or row.get("cell_name")
                        or ""
                    )
                    if not title:
                        continue
                    cnt = int(video.get("episode_cnt") or 0)
                    pic = self._clean_url(
                        video.get("cover") or video.get("cover_url") or video.get("series_cover") or ""
                    )
                    remarks = f"全{cnt}集" if cnt > 0 else self._clean_text(video.get("rec_text") or "")
                    vods.append({
                        "vod_id": sid,
                        "vod_name": title,
                        "vod_pic": pic,
                        "vod_remarks": remarks,
                    })

        raw_more = tab.get("has_more")
        has_more = (
            raw_more if isinstance(raw_more, bool)
            else (int(raw_more) != 0 if isinstance(raw_more, (int, float))
                  else str(raw_more).lower() in ("1", "true"))
        )
        next_off = tab.get("next_offset")
        try:
            next_off = int(next_off) if next_off is not None and int(next_off) >= 0 else None
        except Exception:
            next_off = None
        return vods, has_more, str(tab.get("search_id") or ""), str(tab.get("passback") or ""), next_off

    def _app_search_tab(self, keyword, page, tab_type):
        session = self._get_device_session()
        values = dict(VendorConstants.DEVICE)
        values["device_id"] = session["device_id"]
        values["iid"] = session["iid"]
        values["cdid"] = session["cdid"]
        for k in ("version_code", "manifest_version_code", "update_version_code", "pv_player"):
            values[k] = "72232"
        values["version_name"] = "7.2.2.32"

        with self._lock:
            if self._search_signer is None:
                self._search_signer = HgSigner(device=values, mobile_v5=False)
            now_ts = time.time()
            expired = [k for k, v in self._search_cursors.items() if now_ts - v["ts"] > 300]
            for k in expired:
                self._search_cursors.pop(k, None)
            cursor = self._search_cursors.get((tab_type, keyword, page - 1)) if page > 1 else None

        if cursor and not cursor.get("has_more"):
            return [], False

        values.update({
            "query": keyword,
            "count": "20",
            "offset": str(cursor["offset"] if cursor and cursor.get("offset") is not None else (page - 1) * 20),
            "tab_type": str(tab_type),
            "bookshelf_search_plan": "4",
            "use_correct": "true",
            "user_is_login": "0",
        })
        if cursor:
            if cursor.get("search_id"):
                values["search_id"] = cursor["search_id"]
            if cursor.get("passback"):
                values["passback"] = cursor["passback"]

        url, headers = self._search_signer.sign(
            "https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/search/tab/v",
            values,
            identity=values,
        )
        if session.get("cookie"):
            headers["Cookie"] = session["cookie"]

        status, text, _ = _http_request("GET", url, headers=headers, timeout=12)
        if status != 200 or not text:
            return [], False
        vods, has_more, sid, passback, next_off = self._parse_app_search(text, tab_type)
        with self._lock:
            self._search_cursors[(tab_type, keyword, page)] = {
                "search_id": sid,
                "passback": passback,
                "offset": next_off,
                "has_more": has_more,
                "ts": time.time(),
            }
        return vods, has_more

    def _prioritize_search(self, vods, keyword):
        q = self._normalize_kw(keyword)
        if not q:
            return vods
        if any("a" <= c <= "z" for c in q) and all(("a" <= c <= "z") or c.isdigit() for c in q):
            return vods
        series_q = re.sub(r"第[零〇一二三四五六七八九十百千万两0-9]+[季部集]", "", q)
        matched = []
        for v in vods:
            t = self._normalize_kw(v["vod_name"])
            if q in t or (len(series_q) >= 2 and series_q in t):
                rank = 0 if t == q else (1 if t.startswith(q) else (2 if q in t else 3))
                matched.append((rank, v))
        if not matched:
            return vods
        matched.sort(key=lambda x: x[0])
        return [v for _, v in matched]

    def search(self, keyword, page):
        """返回 (vods, has_more)；两个 tab 合并去重并按相关度排序。"""
        combined, seen, more = [], set(), False
        for tab_type in (11, 19):
            try:
                items, hm = self._app_search_tab(keyword, page, tab_type)
                more = more or bool(hm)
                for it in items:
                    if it["vod_id"] not in seen:
                        seen.add(it["vod_id"])
                        combined.append(it)
            except Exception:
                continue
        return self._prioritize_search(combined, keyword), more

'''


class Spider(BaseSpider):
    def getName(self):
        return "红果短剧"

    def init(self, extend=""):
        self.cache_dir = os.path.join(tempfile.gettempdir(), "misatv_hongguo_v53")
        os.makedirs(self.cache_dir, exist_ok=True)
        self.dev_file = os.path.join(self.cache_dir, "device.json")
        self.shape_file = os.path.join(self.cache_dir, "shape.json")
        self._dev = None
        self._vid_to_web_token = {}
        self._session = requests.Session()
        self._session.verify = False
        self._kit = None
        self._kit_lock = threading.Lock()

    def isVideoFormat(self, url):
        return False

    def manualVideoCheck(self):
        return False

    def localProxy(self, param):
        return [404, "text/plain", b""]

    # ---------- 站点 HTML / JSON 抓取 ----------

    def _fetch_site_data(self, url: str) -> dict:
        hdrs = {"Referer": SITE_ORIGIN, "User-Agent": BOT_UA}
        try:
            r = self._session.get(url, headers=hdrs, timeout=15)
            txt = r.text or ""
        except Exception:
            return {}
        s = txt.lstrip()
        if s.startswith("{"):
            try:
                return json.loads(s)
            except Exception:
                return {}
        idx = txt.find("_ROUTER_DATA")
        if idx < 0:
            return {}
        eq = txt.find("=", idx)
        st = txt.find("{", eq)
        if st < 0:
            return {}
        depth = 0
        ed = -1
        for i in range(st, len(txt)):
            c = txt[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    ed = i
                    break
        if ed <= st:
            return {}
        try:
            return json.loads(txt[st:ed + 1])
        except Exception:
            return {}

    def _dig(self, data: dict) -> dict:
        out = {"search": None, "rec": None, "rank": None, "detail": None, "sel": None, "cat": None}
        if not isinstance(data, dict):
            return out
        if data.get("searchList"):
            out["search"] = data["searchList"]
        ld = data.get("loaderData") if isinstance(data.get("loaderData"), dict) else data
        for v in ld.values():
            if not isinstance(v, dict):
                continue
            w = v.get("content") if isinstance(v.get("content"), dict) else v
            if w.get("searchList"):
                out["search"] = w["searchList"]
            if w.get("recommendList"):
                out["rec"] = w["recommendList"]
            if w.get("rankList"):
                out["rank"] = w["rankList"]
            if v.get("seriesDetail"):
                out["detail"] = v["seriesDetail"]
            sel_list = w.get("selectorList")
            if isinstance(sel_list, list) and sel_list and isinstance(sel_list[0], dict):
                out["sel"] = sel_list[0].get("items") or []
            cr = v.get("categoryRoute") or w.get("categoryRoute")
            if isinstance(cr, dict) and cr.get("contentType"):
                out["cat"] = cr["contentType"]
        return out

    def _to_vods(self, items: list, is_rank: bool = False) -> list:
        res = []
        for it in items or []:
            if not isinstance(it, dict):
                continue
            vd = it.get("video_data") if isinstance(it.get("video_data"), dict) else {}
            sid = str(it.get("series_id") or it.get("seriesId") or it.get("id") or vd.get("series_id") or "").strip()
            if not sid:
                continue
            name = str(it.get("series_name") or it.get("title") or it.get("name") or vd.get("series_title") or "").strip()
            pic = str(it.get("series_cover") or it.get("cover") or it.get("pic") or vd.get("series_cover") or "").strip()
            if is_rank:
                rk = f"No.{it['rank']} " if it.get("rank") else ""
                rem = f"{rk}{it.get('heatText') or ''} {it.get('scoreText') or ''}".strip()
            else:
                rem = str(it.get("episode_right_text") or vd.get("episode_right_text") or "").strip()
            res.append({"vod_id": sid, "vod_name": name, "vod_pic": pic, "vod_remarks": rem})
        return res

    # ---------- 首页 / 分类 / 搜索 / 详情 ----------

    def homeContent(self, filter=True):
        classes = [{"type_id": tid, "type_name": name} for tid, name in CATEGORIES]
        data = self._fetch_site_data(f"{SITE_ORIGIN}/category/real-drama?page=1")
        o = self._dig(data)
        vods = self._to_vods(o["rec"] or [], False)
        filters = {}
        if o["sel"]:
            vals = [{"n": "全部", "v": ""}]
            for s in o["sel"]:
                if isinstance(s, dict) and s.get("selector_item_id"):
                    vals.append({"n": str(s.get("show_name") or ""), "v": str(s["selector_item_id"])})
            filters["category/real-drama"] = [{"key": "sub", "name": "分类", "value": vals}]
        return {"class": classes, "filters": filters, "list": vods}

    def homeVideoContent(self):
        data = self._fetch_site_data(f"{SITE_ORIGIN}/category/real-drama?page=1")
        o = self._dig(data)
        return {"list": self._to_vods(o["rec"] or [], False)}

    def categoryContent(self, tid, pg, filter=False, extend=None):
        ext = extend if isinstance(extend, dict) else {}
        sub = str(ext.get("sub") or "").strip()
        pg_i = max(1, int(str(pg or "1")))
        path = f"{tid}/{sub}" if (sub and tid.startswith("category/")) else tid
        data = self._fetch_site_data(f"{SITE_ORIGIN}/{path}?page={pg_i}")
        o = self._dig(data)
        is_rank = bool(o["rank"])
        vods = self._to_vods(o["rank"] or o["rec"] or [], is_rank)
        return {
            "list": vods, "page": pg_i,
            "pagecount": pg_i + 1 if len(vods) >= 12 else pg_i,
            "limit": len(vods) or 20, "total": len(vods),
        }

    def _get_kit(self):
        with self._kit_lock:
            if self._kit is None:
                ns = {"__name__": "hongguo_search_kit"}
                exec(compile(_SEARCH_KIT_SRC, "<hongguo_search_kit>", "exec"), ns)
                self._kit = ns["SearchKit"]()
            return self._kit

    def searchContent(self, key, quick=False, pg="1"):
        keyword = str(key or "").strip()
        pg_i = max(1, int(str(pg or "1")))
        if not keyword:
            return {"list": []}
        vods, more = [], False
        # 1) App 搜索接口（官网搜索接口常返回 444/502，搜不出内容）
        try:
            vods, more = self._get_kit().search(keyword, pg_i)
        except Exception:
            vods, more = [], False
        # 2) 兜底：官网搜索接口
        if not vods:
            q = urllib.parse.quote(keyword)
            data = self._fetch_site_data(f"{SITE_ORIGIN}/api/search/result?aid=8662&query={q}&page={pg_i}")
            vods = self._to_vods(self._dig(data)["search"] or [], False)
            more = len(vods) >= 10
        return {
            "list": vods, "page": pg_i,
            "pagecount": pg_i + 1 if more else pg_i,
            "limit": len(vods) or 20, "total": len(vods),
        }

    @staticmethod
    def _is_numeric_vid(v) -> bool:
        s = str(v or "").strip()
        return bool(re.fullmatch(r"[0-9]{1,30}", s)) and s != "0"

    @staticmethod
    def _is_valid_vid(v) -> bool:
        s = str(v or "").strip()
        return bool(re.fullmatch(r"[0-9A-Za-z_-]{1,128}", s)) and s != "0"

    @classmethod
    def _is_complete_numeric_dir(cls, vids, ep_cnt: int) -> bool:
        if not isinstance(vids, list) or not vids:
            return False
        if ep_cnt > 0 and len(vids) < ep_cnt:
            return False
        seen = set()
        for v in vids:
            sv = str(v or "").strip()
            if not cls._is_numeric_vid(sv) or sv in seen:
                return False
            seen.add(sv)
        return True

    def _call_dir_all_items(self, sid: str, dev: dict):
        now_ms = int(time.time() * 1000)
        pairs = [
            ("aid", "8662"), ("app_name", "novelread"), ("version_code", "74532"), ("version_name", "7.4.5.32"),
            ("channel", "update_64"), ("device_platform", "android"), ("device_type", "25053RT47C"),
            ("device_brand", "Redmi"), ("os_version", "16"), ("os_api", "36"),
            ("iid", dev["iid"]), ("cdid", dev["cdid"]), ("device_id", dev["did"]),
            ("_rticket", str(now_ms)), ("book_id", sid),
        ]
        base = "https://reading.snssdk.com/reading/bookapi/directory/all_items/v/"
        try:
            url, sh = _v5_sign_playback(base, pairs, None, now_ms, self._proc_of(dev), field21=312, official=True)
            hdrs = {"User-Agent": V5_PRELOAD_UA, "Accept": "application/json", **sh}
            r = requests.get(url, headers=hdrs, timeout=8, verify=False)
            if r.status_code == 200 and r.text:
                j = r.json()
                data = j.get("data") or {}
                raw_items = data.get("item_data_list") or []
                vids, seen = [], set()
                for it in raw_items:
                    if not isinstance(it, dict):
                        continue
                    iv = str(it.get("item_id") or "").strip()
                    if self._is_numeric_vid(iv) and iv not in seen:
                        seen.add(iv)
                        vids.append(iv)
                if vids:
                    bi = data.get("book_info") or {}
                    meta = {
                        "series_name": str(bi.get("book_name") or ""),
                        "series_cover": str(bi.get("thumb_url") or bi.get("expand_thumb_url") or ""),
                        "series_intro": str(bi.get("abstract") or ""),
                        "episode_cnt": len(vids),
                    }
                    return vids, meta
        except Exception:
            pass
        return None, None

    def _extract_video_list_dir(self, vd: dict):
        if not isinstance(vd, dict):
            return None, None
        rows = vd.get("video_list") or []
        if not isinstance(rows, list) or not rows:
            return None, None
        indexed = []
        for pos, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            iv = str(row.get("vid") or row.get("item_id") or "").strip()
            if not self._is_numeric_vid(iv):
                continue
            try:
                idx = int(row.get("vid_index") or (pos + 1))
            except Exception:
                idx = pos + 1
            indexed.append((idx, pos, iv))
        indexed.sort(key=lambda x: (x[0], x[1]))
        vids, seen = [], set()
        for _, _, iv in indexed:
            if iv not in seen:
                seen.add(iv)
                vids.append(iv)
        if not vids:
            return None, None
        meta = {
            "series_name": str(vd.get("series_title") or vd.get("series_name") or ""),
            "series_cover": str(vd.get("series_cover") or ""),
            "series_intro": str(vd.get("series_intro") or ""),
            "episode_cnt": int(vd.get("episode_cnt") or len(vids)),
        }
        return vids, meta

    def _call_dir_video_detail(self, sid: str, dev: dict):
        now_ms = int(time.time() * 1000)
        body_bytes = json.dumps({
            "series_id": sid,
            "biz_param": {
                "caller_scene": "single_col",
                "detail_page_version": 0,
                "from_video_id": "",
                "need_all_video_definition": False,
                "need_mp4_align": False,
                "source": 4,
                "video_id_type": 1,
            },
        }, separators=(",", ":")).encode("utf-8")
        pairs = [
            ("aid", "8662"), ("app_name", "novelread"), ("version_code", "74532"), ("version_name", "7.4.5.32"),
            ("channel", "update_64"), ("device_platform", "android"), ("device_type", "25053RT47C"),
            ("device_brand", "Redmi"), ("os_version", "16"), ("os_api", "36"),
            ("iid", dev["iid"]), ("cdid", dev["cdid"]), ("device_id", dev["did"]),
            ("_rticket", str(now_ms)),
        ]
        base = "https://reading.snssdk.com/novel/player/video_detail/v1/"
        try:
            url, sh = _v5_sign_playback(base, pairs, body_bytes, now_ms, self._proc_of(dev), field21=312, official=True)
            hdrs = {"User-Agent": V5_PRELOAD_UA, "Accept": "application/json", "Content-Type": "application/json; charset=utf-8", **sh}
            r = requests.post(url, headers=hdrs, data=body_bytes, timeout=8, verify=False)
            if r.status_code == 200 and r.text:
                j = r.json()
                vd = (j.get("data") or {}).get("video_data") or {}
                vids, meta = self._extract_video_list_dir(vd)
                if vids:
                    return vids, meta
        except Exception:
            pass
        return None, None

    def _call_dir_preload_detail(self, sid: str, dev: dict):
        now_ms = int(time.time() * 1000)
        body_bytes = json.dumps({
            "dr_scene": "preload",
            "series_id": sid,
            "biz_param": {
                "detail_page_version": 0,
                "disable_digg_stat": False,
                "disable_video_relate_book": False,
                "need_all_video_definition": False,
                "need_mp4_align": False,
                "source": 7,
                "use_os_player": False,
                "use_server_dns": False,
            },
        }, separators=(",", ":")).encode("utf-8")
        pairs = [
            ("aid", "8662"), ("app_name", "novelread"), ("version_code", "74532"), ("version_name", "7.4.5.32"),
            ("channel", "update_64"), ("device_platform", "android"), ("device_type", "25053RT47C"),
            ("device_brand", "Redmi"), ("os_version", "16"), ("os_api", "36"),
            ("iid", dev["iid"]), ("cdid", dev["cdid"]), ("device_id", dev["did"]),
            ("_rticket", str(now_ms)),
        ]
        base = "https://reading.snssdk.com/novel/player/multi_video_detail/preload/v1"
        try:
            url, sh = _v5_sign_playback(base, pairs, body_bytes, now_ms, self._proc_of(dev), field21=312, official=True)
            hdrs = {"User-Agent": V5_PRELOAD_UA, "Accept": "application/json", "Content-Type": "application/json; charset=utf-8", **sh}
            r = requests.post(url, headers=hdrs, data=body_bytes, timeout=8, verify=False)
            if r.status_code == 200 and r.text:
                j = r.json()
                entry = (j.get("data") or {}).get(sid) or {}
                vd = entry.get("video_data") or {}
                vids, meta = self._extract_video_list_dir(vd)
                if vids:
                    return vids, meta
        except Exception:
            pass
        return None, None

    def _fetch_app_directory(self, sid: str):
        for attempt in range(2):
            dev = self._get_device(force_new=(attempt > 0))
            for fn in (self._call_dir_all_items, self._call_dir_video_detail, self._call_dir_preload_detail):
                vids, meta = fn(sid, dev)
                if vids:
                    return vids, (meta or {})
        return [], {}

    def detailContent(self, ids):
        sid = re.sub(r"[^0-9]", "", str(ids[0] if isinstance(ids, list) and ids else (ids or "")))
        if not sid:
            return {"list": []}
        sd = {}
        try:
            data = self._fetch_site_data(f"{SITE_ORIGIN}/detail?series_id={sid}")
            o = self._dig(data)
            sd = o["detail"] or {}
        except Exception:
            sd = {}
        web_vids = [str(v).strip() for v in (sd.get("vid_list") or []) if self._is_valid_vid(v)]
        try:
            ep_cnt = int(sd.get("episode_cnt") or 0)
        except Exception:
            ep_cnt = 0

        if not hasattr(self, "_vid_to_web_token"):
            self._vid_to_web_token = {}

        app_meta = {}
        if self._is_complete_numeric_dir(web_vids, ep_cnt):
            vid_list = web_vids
        else:
            app_vids, app_meta = self._fetch_app_directory(sid)
            if app_vids:
                vid_list = app_vids
                for i, wv in enumerate(web_vids):
                    if i < len(app_vids) and not self._is_numeric_vid(wv):
                        if len(self._vid_to_web_token) >= 512:
                            self._vid_to_web_token.clear()
                        self._vid_to_web_token[app_vids[i]] = wv
            else:
                vid_list = web_vids

        eps = [f"第{i + 1}集${vid}" for i, vid in enumerate(vid_list) if vid]
        total_cnt = ep_cnt or app_meta.get("episode_cnt") or len(eps)
        vod = {
            "vod_id": sid,
            "vod_name": str(sd.get("series_name") or app_meta.get("series_name") or "红果短剧"),
            "vod_pic": str(sd.get("series_cover") or app_meta.get("series_cover") or ""),
            "vod_remarks": f"共 {total_cnt} 集",
            "vod_content": str(sd.get("series_intro") or app_meta.get("series_intro") or ""),
            "vod_play_from": "红果短剧",
            "vod_play_url": "#".join(eps),
        }
        return {"list": [vod]}

    # ---------- 匿名设备注册 + app_alert_check 激活 & 形态记忆 ----------

    def _get_device(self, force_new=False) -> dict:
        now = int(time.time() * 1000)
        if not force_new and self._dev and self._dev.get("reg") == 1 and (now - self._dev.get("t", 0)) < 7200_000:
            return self._dev
        if not force_new and os.path.exists(self.dev_file):
            try:
                with open(self.dev_file, "r", encoding="utf-8") as f:
                    o = json.load(f)
                if o.get("reg") == 1 and o.get("did") and o.get("iid") and (now - o.get("t", 0)) < 7200_000:
                    self._dev = o
                    return o
            except Exception:
                pass
        raw_nonce = base64.urlsafe_b64encode(os.urandom(18)).decode("ascii").rstrip("=")
        dev = {
            "did": "", "iid": "", "cdid": str(uuid.uuid4()), "egdi": "",
            "openudid": os.urandom(8).hex(),
            "pNonce": ("A" + raw_nonce)[:25],
            "pStart": now, "launch": random.randint(100, 120), "pid": random.randint(10001, 12000),
            "t": now, "reg": 0,
        }
        req_obj = {
            "magic_tag": "ss_app_log",
            "header": {
                "display_name": "红果免费短剧", "update_version_code": 73932, "manifest_version_code": 73932,
                "app_version_minor": "7.3.9.32", "aid": 8662, "channel": "update_64", "package": "com.phoenix.read",
                "app_version": "7.3.9.32", "version_code": 73932, "sdk_version": "3.7.0-rc.34-fanqie-xiaoshuo",
                "sdk_target_version": 29, "git_hash": "3a88f4e", "os": "Android", "os_version": "16", "os_api": 36,
                "device_model": "25053RT47C", "device_brand": "Redmi", "device_manufacturer": "Redmi",
                "cpu_abi": "arm64-v8a", "release_build": "b5e187f", "density_dpi": 520, "display_density": "mdpi",
                "resolution": "1280x2772", "language": "zh", "timezone": 8, "access": "wifi", "not_request_sender": 0,
                "carrier": "CHINA MOBILE", "mcc_mnc": "46000", "rom": "eng.root.20231116.160340",
                "rom_version": "W528JS release-keys", "cdid": dev["cdid"],
                "sig_hash": "56a962410c494bbaf0b58dba20cae56f", "openudid": dev["openudid"],
                "clientudid": str(uuid.uuid4()), "ipv6_list": [], "region": "CN", "tz_name": "Asia/Shanghai",
                "tz_offset": 28800, "sim_region": "cn", "sim_serial_number": [], "oaid_may_support": False,
                "req_id": str(uuid.uuid4()), "device_platform": "android",
                "custom": {"account_region_src": "fallback", "host_bit": 64, "account_region": "cn", "dragon_device_type": "phone"},
                "pre_installed_channel": "", "apk_first_install_time": now, "is_system_app": 0,
                "sdk_flavor": "china", "guest_mode": 0,
            },
            "_gen_time": now,
        }
        enc = _tt_encrypt_gzip(json.dumps(req_obj, separators=(",", ":")))
        stub = hashlib.md5(enc).hexdigest().upper()
        reg_q = "/service/2/device_register/?tt_data=a&cronet_version=8d40f833_2026-03-03&ttnet_version=4.2.243.31-douyin&use_store_region_cookie=1"
        hdrs = {
            "User-Agent": REGISTER_UA, "Accept": "application/json",
            "Content-Type": "application/octet-stream;tt-data=a", "log-encode-type": "gzip",
            "x-ss-dp": "8662", "x-ss-req-ticket": str(now), "x-vc-bdturing-sdk-version": "4.0.3.cn",
            "lc": "101", "sdk-version": "2", "passport-sdk-version": "5051452",
            "x-neptune": "-8|50:51:59:30:40:47:49:39", "x-ss-stub": stub,
        }
        for host in ("https://log5-applog-lf.fqnovel.com", "https://is.snssdk.com"):
            try:
                r = requests.post(host + reg_q, headers=hdrs, data=enc, timeout=5, verify=False)
                if r.status_code == 200 and r.content:
                    raw = _tt_decrypt(r.content)
                    j = json.loads(raw.decode("utf-8", errors="ignore"))
                    did = str(j.get("device_id_str") or j.get("device_id") or "")
                    iid = str(j.get("install_id_str") or j.get("install_id") or "")
                    if did and did != "0" and iid and iid != "0":
                        dev["did"], dev["iid"], dev["reg"] = did, iid, 1
                        egdi = j.get("klink_egdi") or (j.get("data") or {}).get("klink_egdi") or ""
                        if isinstance(egdi, str):
                            dev["egdi"] = egdi.strip()
                        # 设备激活（aston314 / OOIUa v0.8.0）
                        try:
                            act_url = (
                                "https://log5-applog-lf.fqnovel.com/service/2/app_alert_check/"
                                f"?aid=8662&app_name=novelread&channel=update_64&device_id={did}&iid={iid}"
                                f"&device_platform=android&os=android&version_code=73932&version_name=7.3.9.32&_rticket={int(time.time()*1000)}"
                            )
                            requests.get(act_url, headers={"User-Agent": REGISTER_UA, "Accept": "application/json"}, timeout=3, verify=False)
                        except Exception:
                            pass
                        break
            except Exception:
                continue
        if dev["reg"] == 1:
            self._dev = dev
            try:
                with open(self.dev_file, "w", encoding="utf-8") as f:
                    json.dump(dev, f)
            except Exception:
                pass
        return dev

    def _shape_order(self) -> list:
        pref = ""
        try:
            if os.path.exists(self.shape_file):
                with open(self.shape_file, "r", encoding="utf-8") as f:
                    pref = str((json.load(f) or {}).get("pref") or "")
        except Exception:
            pref = ""
        if pref in HD_SHAPES:
            return [pref] + [s for s in HD_SHAPES if s != pref]
        return list(HD_SHAPES)

    def _save_shape(self, shape: str):
        if shape not in HD_SHAPES:
            return
        try:
            with open(self.shape_file, "w", encoding="utf-8") as f:
                json.dump({"pref": shape, "t": int(time.time())}, f)
        except Exception:
            pass

    # ---------- 模型响应解析 & 轨道挑选 ----------

    def _parse_model_tracks(self, body_text: str, vid: str):
        try:
            root = json.loads(body_text)
        except Exception:
            return []
        code = root.get("code", root.get("Code", 0))
        if isinstance(code, int) and code != 0:
            return []
        data = root.get("data")
        if not isinstance(data, dict):
            return []
        exp_id = str(data.get("video_id") or "")
        if exp_id and exp_id != vid:
            return []
        entries = data.get("video_model_data") or data.get("1004") or data
        entry = entries.get(vid) if isinstance(entries, dict) else None
        if not isinstance(entry, dict) and ("video_model" in data or "video_list" in data):
            entry = data
        if not isinstance(entry, dict) and isinstance(entries, dict):
            for v in entries.values():
                if isinstance(v, dict) and ("video_model" in v or "video_list" in v):
                    entry = v
                    break
        if not isinstance(entry, dict):
            return []
        raw_vm = entry.get("video_model", entry)
        if isinstance(raw_vm, str):
            try:
                vm = json.loads(raw_vm)
            except Exception:
                return []
        elif isinstance(raw_vm, dict):
            vm = raw_vm
        else:
            return []
        seed_str = str(entry.get("key_seed") or data.get("key_seed") or vm.get("key_seed") or "")
        seed_b = base64.b64decode(seed_str + "=" * ((-len(seed_str)) % 4)) if seed_str else None
        tracks = self._extract_tracks(vm, seed_b)
        if tracks:
            return tracks
        fb = vm.get("fallback_api")
        fb_url = fb if isinstance(fb, str) else ""
        if fb_url.startswith("http"):
            for codec in ("1", "3"):
                try:
                    sep = "&" if "?" in fb_url else "?"
                    r = requests.get(f"{fb_url}{sep}codec_type={codec}", headers={"Accept": "application/json"}, timeout=5, verify=False)
                    if r.status_code == 200 and r.text:
                        j2 = r.json()
                        vi = (j2.get("video_info") or {}).get("data") or j2.get("video_info") or j2.get("data") or {}
                        tracks2 = self._extract_tracks(vi, seed_b)
                        if tracks2:
                            return tracks2
                except Exception:
                    continue
        return []

    def _extract_tracks(self, vm: dict, seed_b) -> list:
        if not isinstance(vm, dict):
            return []
        vl = vm.get("video_list") or (vm.get("dynamic_video") or {}).get("dynamic_video_list") or []
        items = list(vl.values()) if isinstance(vl, dict) else (vl if isinstance(vl, list) else [])
        out = []
        for it in items:
            if not isinstance(it, dict):
                continue
            meta = it.get("video_meta") or {}
            if isinstance(meta, str):
                try:
                    meta = json.loads(meta)
                except Exception:
                    meta = {}
            codec = str(it.get("codec_type") or meta.get("codec_type") or "").lower()
            if "bytevc2" in codec or "bvc2" in codec:
                continue
            urls = []
            for cand in (it.get("main_url"), it.get("backup_url_1"), it.get("backup_url")):
                u = _try_decode_media_url(cand, seed_b)
                if u and u not in urls:
                    urls.append(u)
            if not urls:
                continue
            ei = it.get("encrypt_info") or {}
            if isinstance(ei, str):
                try:
                    ei = json.loads(ei)
                except Exception:
                    ei = {}
            spade = str(it.get("spade_a") or ei.get("spade_a") or (meta.get("encrypt_info") or {}).get("spade_a") or "")
            key = spade_to_key(spade) if spade else ""
            if spade and not key:
                continue
            if not spade and ei.get("encrypt") is True:
                continue
            defn = str(it.get("definition") or meta.get("definition") or "").lower()
            out.append({"urls": urls, "url": urls[0], "key": key, "def": defn, "codec": codec, "direct": (not key)})
        return out

    def _pick_best_track(self, tracks: list):
        if not tracks:
            return None
        for q in QUALITY_ORDER:
            for t in tracks:
                if t["def"] == q:
                    return t
        return tracks[0]

    # ---------- v52 四路 1080P 高清路由 + 官网 360P 末级兜底 ----------

    def _proc_of(self, dev: dict) -> dict:
        return {
            "nonce": dev["pNonce"],
            "started": dev["pStart"],
            "launch": dev.get("launch", 110),
            "pid": dev.get("pid", 11001),
        }

    def _call_official_tab_v5(self, vid: str, dev: dict):
        """路由 1（aston314 2026-11-24 a2b34528 / OOIUa v0.8.0）：完整设备参数 + officialProto 信封 video_tab GET"""
        if dev.get("reg") != 1:
            return None
        now_ms = int(time.time() * 1000)
        pairs = [
            ("device_platform", "android"), ("os", "android"), ("ssmix", "a"), ("cdid", dev["cdid"]),
            ("channel", "vivo_8662_64"), ("aid", "8662"), ("app_name", "novelread"),
            ("version_code", "74332"), ("version_name", "7.4.3.32"),
            ("manifest_version_code", "74332"), ("update_version_code", "74332"),
            ("resolution", "1920*1080"), ("dpi", "280"), ("device_type", "PGT-AN10"), ("device_brand", "HONOR"),
            ("language", "zh"), ("os_api", "31"), ("os_version", "12"), ("ac", "wifi"), ("host_abi", "arm64-v8a"),
            ("dragon_device_type", "phone"), ("pv_player", "74332"), ("compliance_status", "0"),
            ("need_personal_recommend", "1"), ("player_so_load", "1"), ("is_android_pad_screen", "0"),
            ("rom_version", "V417IR+release-keys"), ("iid", dev["iid"]), ("device_id", dev["did"]),
        ]
        if dev.get("egdi"):
            pairs.append(("klink_egdi", dev["egdi"]))
        pairs.extend([
            ("video_id", vid), ("video_id_type", "0"), ("device_level", "1"),
            ("need_all_video_definition", "1"), ("need_mp4_align", "0"), ("use_os_player", "0"),
            ("video_platform", "1024"), ("source", "0"), ("from_video_id", ""),
            ("_rticket", str(now_ms)),
        ])
        base = "https://api5-normal-sinfonlineb.fqnovel.com/reading/bookapi/video_tab/multi_video_model/v1/"
        try:
            url, sh = _v5_sign_playback(base, pairs, b"", now_ms, self._proc_of(dev), field21=312, official=True)
            sh.pop("x-ss-stub", None)
            sh.pop("Content-Type", None)
            hdrs = {"User-Agent": V5_TAB_UA_739, "Accept": "application/json", **sh}
            r = requests.get(url, headers=hdrs, timeout=5, verify=False)
            if r.status_code == 200 and r.text:
                tracks = self._parse_model_tracks(r.text, vid)
                if tracks:
                    return tracks
        except Exception:
            pass
        return None

    def _current_app_pairs(self, dev: dict, now_ms: int) -> list:
        return [
            ("aid", "8662"), ("app_name", "novelread"),
            ("version_code", "74532"), ("version_name", "7.4.5.32"),
            ("update_version_code", "74532"), ("manifest_version_code", "74532"),
            ("os", "android"), ("ssmix", "a"), ("channel", "update_64"),
            ("device_platform", "android"), ("device_type", "25053RT47C"),
            ("device_brand", "Redmi"), ("os_version", "16"), ("os_api", "36"),
            ("ac", "wifi"), ("language", "zh"), ("host_abi", "arm64-v8a"),
            ("iid", dev["iid"]), ("cdid", dev["cdid"]), ("device_id", dev["did"]),
            ("_rticket", str(now_ms)),
        ]

    def _call_video_model_current(self, vid: str, dev: dict):
        """路由 2（tsukiyo-zero 0.1.40 2026-11-24 d859244b）：reading.snssdk.com 单集 POST /novel/player/video_model/v1/"""
        if dev.get("reg") != 1:
            return None
        now_ms = int(time.time() * 1000)
        pairs = self._current_app_pairs(dev, now_ms)
        payload = json.dumps({
            "video_id": vid,
            "biz_param": {
                "detail_page_version": 0, "device_level": 2, "disable_digg_stat": False,
                "disable_video_relate_book": False, "need_all_video_definition": True,
                "need_mp4_align": False, "use_os_player": False, "use_server_dns": False,
                "video_platform": 1024,
            },
        }, separators=(",", ":")).encode("utf-8")
        gz = gzip.compress(payload)
        for base in (
            "https://reading.snssdk.com/novel/player/video_model/v1/",
            "https://api5-normal-sinfonlineb.fqnovel.com/novel/player/video_model/v1/",
        ):
            try:
                url, sh = _v5_sign_playback(base, pairs, gz, now_ms, self._proc_of(dev), field21=312, official=False)
                hdrs = {"User-Agent": V5_PRELOAD_UA, "Accept": "application/json", "Content-Encoding": "gzip", **sh}
                r = requests.post(url, headers=hdrs, data=gz, timeout=5, verify=False)
                if r.status_code == 200 and r.text:
                    tracks = self._parse_model_tracks(r.text, vid)
                    if tracks:
                        return tracks
            except Exception:
                continue
        return None

    def _call_preload_v5(self, vid: str, dev: dict):
        """路由 3（N3urda 0.16.14 / tsukiyo 0.1.38）：POST /novel/player/multi_video_model/preload/v1"""
        if dev.get("reg") != 1:
            return None
        now_ms = int(time.time() * 1000)
        pairs = self._current_app_pairs(dev, now_ms)
        payload = json.dumps({
            "biz_param": {
                "detail_page_version": 0, "device_level": 2, "disable_digg_stat": False,
                "disable_video_relate_book": False, "need_all_video_definition": True,
                "need_mp4_align": False, "use_os_player": False, "use_server_dns": False,
                "video_platform": 1024,
            },
            "mixed_video_id_map": {"1004": [vid]},
            "dr_scene": "preload",
        }, separators=(",", ":")).encode("utf-8")
        gz = gzip.compress(payload)
        for base in (
            "https://reading.snssdk.com/novel/player/multi_video_model/preload/v1",
            "https://api5-normal-sinfonlineb.fqnovel.com/novel/player/multi_video_model/preload/v1",
        ):
            try:
                url, sh = _v5_sign_playback(base, pairs, gz, now_ms, self._proc_of(dev), field21=312, official=False)
                hdrs = {"User-Agent": V5_PRELOAD_UA, "Accept": "application/json", "Content-Encoding": "gzip", **sh}
                r = requests.post(url, headers=hdrs, data=gz, timeout=5, verify=False)
                if r.status_code == 200 and r.text:
                    tracks = self._parse_model_tracks(r.text, vid)
                    if tracks:
                        return tracks
            except Exception:
                continue
        return None

    def _call_player_v5(self, vid: str, dev: dict):
        """路由 4：POST /novel/player/multi_video_model/player/v1 (field21=369/312)"""
        if dev.get("reg") != 1:
            return None
        now_ms = int(time.time() * 1000)
        pairs = [
            ("aid", "8662"), ("app_name", "novelread"), ("version_code", "74332"),
            ("version_name", "7.4.3.32"), ("manifest_version_code", "74332"),
            ("channel", "vivo_8662_64"), ("device_platform", "android"),
            ("device_type", "PGT-AN10"), ("os_version", "12"), ("update_version_code", "74332"),
            ("iid", dev["iid"]), ("cdid", dev["cdid"]), ("device_id", dev["did"]),
            ("_rticket", str(now_ms)),
        ]
        payload = json.dumps({
            "biz_param": {
                "detail_page_version": 0, "device_level": 1, "disable_digg_stat": False,
                "disable_video_relate_book": False, "need_all_video_definition": True,
                "need_mp4_align": False, "use_os_player": False, "use_server_dns": False,
                "video_platform": 1024,
            },
            "mixed_video_id_map": {"1004": [vid]},
            "dr_scene": "player",
        }, separators=(",", ":")).encode("utf-8")
        gz = gzip.compress(payload)
        for base, f21 in (
            ("https://api5-normal-sinfonlineb.fqnovel.com/novel/player/multi_video_model/player/v1", 369),
            ("https://api5-normal-sinfonlinea.fqnovel.com/novel/player/multi_video_model/player/v1", 312),
        ):
            try:
                url, sh = _v5_sign_playback(base, pairs, gz, now_ms, self._proc_of(dev), field21=f21, official=False)
                hdrs = {"User-Agent": V5_SINGLE_UA, "Accept": "application/json", "Content-Encoding": "gzip", **sh}
                r = requests.post(url, headers=hdrs, data=gz, timeout=5, verify=False)
                if r.status_code == 200 and r.text:
                    tracks = self._parse_model_tracks(r.text, vid)
                    if tracks:
                        return tracks
            except Exception:
                continue
        return None

    def _call_web_fallback(self, vid: str):
        try:
            r = requests.post(
                f"{SITE_ORIGIN}/api/video/protected/fallback-play-info",
                headers={"User-Agent": WEB_UA, "Accept": "application/json", "Content-Type": "application/json", "Referer": f"{SITE_ORIGIN}/"},
                json={"item_id": vid},
                timeout=6,
                verify=False,
            )
            if r.status_code == 200 and r.text:
                j = r.json()
                sc = (j.get("base_resp") or {}).get("StatusCode", j.get("code", 0))
                mu = str(j.get("main_url") or "").replace("\\u0026", "&")
                if int(sc) == 0 and mu.startswith("http"):
                    return [{"urls": [mu], "url": mu, "key": "", "def": "360p", "codec": "h264", "direct": True}]
        except Exception:
            pass
        return None

    def playerContent(self, flag, id, vipFlags=None):
        raw_vid = str(id or "").strip()
        if not self._is_valid_vid(raw_vid):
            return {"parse": 0, "url": ""}
        tracks = None
        if self._is_numeric_vid(raw_vid):
            runners = {
                "official-tab-v5": self._call_official_tab_v5,
                "video-model-current": self._call_video_model_current,
                "preload-v5": self._call_preload_v5,
                "player-v5": self._call_player_v5,
            }
            order = self._shape_order()
            for attempt in range(2):
                dev = self._get_device(force_new=(attempt > 0))
                for shape in order:
                    tracks = runners[shape](raw_vid, dev)
                    if tracks:
                        self._save_shape(shape)
                        break
                if tracks:
                    break
            if not tracks:
                tracks = self._call_web_fallback(raw_vid)
            if not tracks:
                web_tok = getattr(self, "_vid_to_web_token", {}).get(raw_vid)
                if web_tok:
                    tracks = self._call_web_fallback(web_tok)
        else:
            tracks = self._call_web_fallback(raw_vid)
        best = self._pick_best_track(tracks or [])
        if not best:
            return {"parse": 0, "url": ""}
        if best["direct"] or not best["key"]:
            return {
                "parse": 0,
                "url": best["url"],
                "header": {"Referer": f"{SITE_ORIGIN}/", "User-Agent": WEB_UA},
            }
        local_url = _register_stream(best["urls"], best["key"], V5_SINGLE_UA)
        return {"parse": 0, "url": local_url, "header": {}}