#!/usr/bin/env python3
"""TTF/OTF hinting 画像 —— Minecraft2Shell (FreeType Ins_SHZ 越界写) 复核工具.

与 PCL 内 ModM2sGuard.vb 使用完全相同的字段偏移与评分公式，可用于独立核对
VB 侧的判定结果。

字段偏移依据 OpenType 规范：
  maxp v1.0  numGlyphs@4  maxZones@14  maxStorage@18  maxFunctionDefs@20
             maxInstructionDefs@22  maxStackElements@24  maxSizeOfInstructions@26
  glyf 简单字形   numberOfContours@0  bbox@2..9  endPts@10..  instructionLength@10+2*n
  glyf 复合字形   WE_HAVE_INSTRUCTIONS(0x0100) 之后跟 instructionLength
  head        indexToLocFormat@50（大端 int16；短格式值需 ×2）

用法:
    python ttf_hintscan.py <file|dir|zip|jar> [...]
"""
from __future__ import annotations

import collections
import os
import struct
import sys
import zipfile

BUDGET_ENTRY = 32 * 1024 * 1024
BUDGET_TOTAL = 256 * 1024 * 1024
BUDGET_ENTRIES = 4096

OP_NPUSHB, OP_NPUSHW, OP_PUSHB, OP_PUSHW = 0x40, 0x41, 0xB0, 0xB8
OP_IDEF, OP_SHZ, OP_SHPIX = 0x89, 0x36, 0x38

SEVERITY = ["Clean", "Suspicious", "Dangerous", "Malicious"]


def opcode_histogram(code: bytes) -> collections.Counter:
    """跳过 push 立即数后统计指令码。"""
    hist: collections.Counter = collections.Counter()
    i, n = 0, len(code)
    while i < n:
        op = code[i]
        hist[op] += 1
        if op == OP_NPUSHB:
            if i + 1 >= n:
                break
            i += 2 + code[i + 1]
        elif op == OP_NPUSHW:
            if i + 1 >= n:
                break
            i += 2 + code[i + 1] * 2
        elif OP_PUSHB <= op <= OP_PUSHB + 7:
            i += 1 + (op - OP_PUSHB + 1)
        elif OP_PUSHW <= op <= OP_PUSHW + 7:
            i += 1 + (op - OP_PUSHW + 1) * 2
        else:
            i += 1
    return hist


def read_tables(data: bytes) -> dict[str, bytes]:
    off = 0
    sig = struct.unpack(">I", data[:4])[0]
    if sig == 0x74746366:  # ttcf，取第一个 face
        off = struct.unpack(">I", data[12:16])[0]
        sig = struct.unpack(">I", data[off:off + 4])[0]
    if sig not in (0x00010000, 0x74727565, 0x4F54544F, 0x74797031):
        raise ValueError(f"不是 sfnt 字体（signature=0x{sig:08X}）")

    num = struct.unpack(">H", data[off + 4:off + 6])[0]
    if num <= 0 or num > 512:
        raise ValueError(f"表目录数量异常（{num}）")
    if off + 12 + num * 16 > len(data):
        raise ValueError("表目录超出文件范围")

    tables: dict[str, bytes] = {}
    for i in range(num):
        p = off + 12 + i * 16
        tag = data[p:p + 4].decode("latin-1")
        t_off, t_len = struct.unpack(">II", data[p + 8:p + 16])
        if t_off + t_len > len(data):
            continue
        tables[tag] = data[t_off:t_off + t_len]
    return tables


def scan_glyf(data: bytes, tables: dict, num_glyphs: int):
    """返回 (字形指令总字节, 带有指令的字形数, 复合字形指令个数, 指令直方图)."""
    hist: collections.Counter = collections.Counter()
    if not all(k in tables for k in ("loca", "glyf", "head")):
        return 0, 0, 0, hist
    loca, glyf, head = tables["loca"], tables["glyf"], tables["head"]
    if len(head) < 52 or num_glyphs <= 0:
        return 0, 0, 0, hist

    long_fmt = struct.unpack(">h", head[50:52])[0] == 1
    terminator = (4 if long_fmt else 2) * (num_glyphs + 1)
    if len(loca) < terminator:
        return 0, 0, 0, hist

    if long_fmt:
        offs = list(struct.unpack(f">{num_glyphs + 1}I", loca[:4 * (num_glyphs + 1)]))
    else:
        offs = [v * 2 for v in struct.unpack(f">{num_glyphs + 1}H", loca[:2 * (num_glyphs + 1)])]

    total_bytes = 0
    glyph_count = 0
    composite_count = 0

    def take(start: int, length: int, limit: int):
        nonlocal total_bytes, glyph_count
        if length <= 0 or start < 0 or start >= len(glyf):
            return False
        length = min(length, limit - start)
        if length <= 0:
            return False
        code = glyf[start:start + length]
        total_bytes += length
        glyph_count += 1
        hist.update(opcode_histogram(code))
        return True

    for gi in range(num_glyphs):
        s, e = offs[gi], offs[gi + 1]
        if e <= s or e > len(glyf) or s < 0:
            continue
        glen = e - s
        if s + 10 > len(glyf):
            continue
        ncont = struct.unpack(">h", glyf[s:s + 2])[0]
        if ncont == 0:
            continue
        if ncont > 0:
            p = s + 10 + ncont * 2
            if p + 2 > s + glen:
                continue
            ilen = struct.unpack(">H", glyf[p:p + 2])[0]
            take(p + 2, ilen, s + glen)
        else:
            p = s + 10
            flags = 0
            guard = 0
            while True:
                guard += 1
                if guard > 64 or p + 4 > s + glen:
                    break
                flags = struct.unpack(">H", glyf[p:p + 2])[0]
                p += 4
                p += 4 if flags & 0x0001 else 2      # ARG_1_AND_2_ARE_WORDS
                if flags & 0x0008:                   # WE_HAVE_A_SCALE
                    p += 2
                elif flags & 0x0040:                 # WE_HAVE_AN_X_AND_Y_SCALE
                    p += 4
                elif flags & 0x0080:                 # WE_HAVE_A_TWO_BY_TWO
                    p += 8
                if not flags & 0x0020:               # MORE_COMPONENTS
                    break
            if flags & 0x0100 and p + 2 <= s + glen:
                ilen = struct.unpack(">H", glyf[p:p + 2])[0]
                if take(p + 2, ilen, s + glen):
                    composite_count += 1
    return total_bytes, glyph_count, composite_count, hist


def scan_font(data: bytes, name: str = "") -> dict:
    info = {"file": name, "size": len(data), "parsed": False, "reason": "", "score": 0,
            "severity": "Clean", "notes": []}
    if data is None or len(data) < 12:
        info["reason"] = "文件过短"
        return info
    try:
        tables = read_tables(data)
        if "maxp" not in tables:
            raise ValueError("缺少 maxp 表")
        maxp = tables["maxp"]
        if len(maxp) < 32:
            raise ValueError(f"maxp 表长度不足（{len(maxp)} 字节）")

        num_glyphs = struct.unpack(">H", maxp[4:6])[0]
        max_zones = struct.unpack(">H", maxp[14:16])[0]
        max_storage = struct.unpack(">H", maxp[18:20])[0]
        max_inst_defs = struct.unpack(">H", maxp[22:24])[0]
        max_stack = struct.unpack(">H", maxp[24:26])[0]
        max_size_instr = struct.unpack(">H", maxp[26:28])[0]

        fpgm = tables.get("fpgm", b"")
        prep = tables.get("prep", b"")
        src_hist = opcode_histogram(fpgm)
        src_hist.update(opcode_histogram(prep))

        glyf_bytes, glyph_hits, composites, glyf_hist = scan_glyf(data, tables, num_glyphs)
        all_hist = src_hist + glyf_hist

        info.update(parsed=True, numGlyphs=num_glyphs, maxZones=max_zones, maxStorage=max_storage,
                    maxInstructionDefs=max_inst_defs, maxStackElements=max_stack,
                    maxSizeOfInstructions=max_size_instr, fpgm=len(fpgm), prep=len(prep),
                    glyfBytes=glyf_bytes, glyphsWithInstr=glyph_hits, composites=composites,
                    hasIDEF=bool(src_hist.get(OP_IDEF)),
                    zoneShift=bool(all_hist.get(OP_SHZ) or all_hist.get(0x37) or all_hist.get(OP_SHPIX)))
    except Exception as exc:  # noqa: BLE001
        info["reason"] = str(exc)
        return info

    # ---- 与 ModM2sGuard.M2sScoreFont 完全一致的评分 ----
    score = 0
    notes = info["notes"]
    if len(fpgm) or len(prep) or glyf_bytes:
        score += 10
    if max_inst_defs > 0:
        score += 40
        notes.append(f"maxInstructionDefs={max_inst_defs}，声明了自定义指令语义")
    if max_storage >= 4096:
        score += 25
        notes.append(f"maxStorage={max_storage}，解释器存储区异常膨胀")
    if max_stack >= 4096:
        score += 25
        notes.append(f"maxStackElements={max_stack}，解释器 VM 栈异常膨胀")
    if len(fpgm) >= 1024 and 0 < num_glyphs <= 64:
        score += 25
        notes.append(f"仅 {num_glyphs} 个字形却携带 {len(fpgm)} 字节 fpgm")
    if len(fpgm) >= 512 and num_glyphs > 0 and len(fpgm) // num_glyphs >= 200:
        score += 20
        notes.append(f"fpgm 均摊每字形 {len(fpgm) // num_glyphs} 字节")
    if max_size_instr >= 1024 and glyf_bytes < max_size_instr // 4:
        score += 10
        notes.append(f"maxSizeOfInstructions={max_size_instr} 与实际 {glyf_bytes} 字节不匹配")
    if max_zones > 2:
        score += 10
        notes.append(f"maxZones={max_zones} 超出规范上限 2")

    score = min(score, 100)
    info["score"] = score
    info["severity"] = ("Malicious" if score >= 100 else
                        "Dangerous" if score >= 50 else
                        "Suspicious" if score >= 15 else "Clean")
    if info["severity"] == "Clean" and notes:
        info["notes"] = ["携带常规 hinting 字节码，未发现与本漏洞利用结构相符的特征"]
    return info


def iter_fonts(path: str):
    low = path.lower()
    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for f in files:
                if f.lower().endswith((".ttf", ".otf", ".ttc", ".otc")):
                    yield ("file", os.path.join(root, f))
    elif low.endswith((".zip", ".jar")):
        yield ("zip", path)
    elif low.endswith((".ttf", ".otf", ".ttc", ".otc")):
        yield ("file", path)


def scan_zip(path: str) -> list[dict]:
    out = []
    total = 0
    try:
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if n.lower().endswith((".ttf", ".otf", ".ttc", ".otc"))][:BUDGET_ENTRIES]
            for n in names:
                if total >= BUDGET_TOTAL:
                    break
                with z.open(n) as fh:
                    blob = fh.read(min(BUDGET_ENTRY, BUDGET_TOTAL - total))
                total += len(blob)
                out.append(scan_font(blob, f"{os.path.basename(path)}!/{n}"))
    except Exception as exc:  # noqa: BLE001
        out.append({"file": path, "parsed": False, "reason": f"zip 读取失败: {exc}", "severity": "Clean",
                    "score": 0, "notes": []})
    return out


def main(argv: list[str]) -> int:
    targets = argv[1:] or ["."]
    results: list[dict] = []
    for t in targets:
        if not os.path.exists(t):
            print(f"[!] 不存在: {t}", file=sys.stderr)
            continue
        for kind, item in iter_fonts(t):
            if kind == "zip":
                results.extend(scan_zip(item))
            else:
                with open(item, "rb") as fh:
                    results.append(scan_font(fh.read(), item))

    counts = collections.Counter(r["severity"] for r in results)
    flagged = [r for r in results if r.get("score", 0) >= 50]

    for r in flagged[:8]:
        print(f"\n=== {r['file']} ===")
        print(f"  score={r['score']} severity={r['severity']}")
        for k in ("numGlyphs", "maxStackElements", "maxStorage", "maxInstructionDefs",
                  "fpgm", "prep", "glyfBytes", "composites"):
            if k in r:
                print(f"  {k}: {r[k]}")
        for n in r["notes"]:
            print(f"  ! {n}")

    print("\n---- 汇总 ----")
    print(f"扫描字体数: {len(results)}")
    for sev in reversed(SEVERITY):
        print(f"  {sev:<11} {counts.get(sev, 0)}")
    sizes = collections.Counter(r["size"] for r in results if r.get("parsed"))
    burst = [n for n, c in sizes.items() if c >= 8]
    if burst:
        print(f"  同尺寸变体>=8 的组: {len(burst)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
