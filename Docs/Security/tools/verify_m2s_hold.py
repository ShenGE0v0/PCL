#!/usr/bin/env python3
"""Minecraft2Shell 动态复现尝试（未成功，原因未定）。

⚠️ 这是一个**失败尝试的记录**，不是漏洞验证工具，也不构成任何结论。

本脚本让 144 个 PoC 字体同时驻留，先整批发 F 再整批发 A，试图在独立进程里
触发 FreeType 的 Ins_SHZ 越界写。实测未观察到 calc.exe 启动或进程崩溃。

不构成结论的原因：脚本只统计 calc.exe 数量与 FT_Load_Glyph 返回码，没有
验证是否真的走到 Ins_SHZ 分支、TT_ExecContextRec 与点缓冲是否相邻、
越界是否发生但未形成可用链。作者本人也只声称该 PoC 针对特定构建。

用途：给后来者一个可改进的起点。若要让它具备判定力，至少需要补充：
  - 在 FT_Load_Glyph 前后 dump TT_ExecContextRec 关键字段（error / zp2.cur）
  - 用 DebugActiveProcess 或 PageHeap 捕获越界写异常
  - 对照一个已知受影响的 FreeType 构建，确认脚本本身能命中

用法:
    python verify_m2s_hold.py <freetype.dll> <resource-pack.zip> [--no-hinting]
"""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import zipfile

FT_LOAD_DEFAULT = 0x0
FT_LOAD_NO_HINTING = 0x2


def calc_count() -> int:
    try:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq calc.exe", "/NH"],
            capture_output=True, text=True, timeout=10,
        ).stdout
        return out.lower().count("calc.exe")
    except Exception:  # noqa: BLE001
        return -1


class FT:
    def __init__(self, path: str):
        d = ctypes.CDLL(path)
        self.dll = d
        d.FT_Init_FreeType.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
        d.FT_Init_FreeType.restype = ctypes.c_int
        d.FT_Done_FreeType.argtypes = [ctypes.c_void_p]
        d.FT_New_Memory_Face.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long,
                                        ctypes.c_long, ctypes.POINTER(ctypes.c_void_p)]
        d.FT_New_Memory_Face.restype = ctypes.c_int
        d.FT_Set_Char_Size.argtypes = [ctypes.c_void_p, ctypes.c_long, ctypes.c_long,
                                       ctypes.c_uint, ctypes.c_uint]
        d.FT_Set_Char_Size.restype = ctypes.c_int
        d.FT_Load_Glyph.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int32]
        d.FT_Load_Glyph.restype = ctypes.c_int
        d.FT_Get_Char_Index.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        d.FT_Get_Char_Index.restype = ctypes.c_uint
        d.FT_Library_Version.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_int)] * 3
        self.lib = ctypes.c_void_p()
        rc = d.FT_Init_FreeType(ctypes.byref(self.lib))
        if rc:
            raise RuntimeError(f"init rc={rc}")
        a, b, c = ctypes.c_int(), ctypes.c_int(), ctypes.c_int()
        d.FT_Library_Version(self.lib, ctypes.byref(a), ctypes.byref(b), ctypes.byref(c))
        self.version = (a.value, b.value, c.value)

    def new_face(self, blob: bytes):
        buf = ctypes.create_string_buffer(blob, len(blob))
        face = ctypes.c_void_p()
        rc = self.dll.FT_New_Memory_Face(self.lib, buf, len(blob), 0, ctypes.byref(face))
        if rc:
            return None, buf, rc
        self.dll.FT_Set_Char_Size(face, 0, 16 * 64, 96, 96)
        return face, buf, 0


def main() -> int:
    dll, pack = sys.argv[1], sys.argv[2]
    flags = FT_LOAD_NO_HINTING if "--no-hinting" in sys.argv else FT_LOAD_DEFAULT
    ft = FT(dll)
    print(f"dll={os.path.basename(dll)} freetype={'.'.join(map(str, ft.version))} flags=0x{flags:x}")

    with zipfile.ZipFile(pack) as z:
        names = sorted(n for n in z.namelist() if n.endswith(".ttf"))
        blobs = [z.read(n) for n in names]

    before = calc_count()
    print(f"faces={len(blobs)} calc before={before}")

    # 阶段 1: 全部 face 驻留（模拟资源包加载后的常驻状态）
    faces, bufs = [], []
    for b in blobs:
        f, buf, rc = ft.new_face(b)
        if f:
            faces.append(f)
            bufs.append(buf)
    print(f"resident faces: {len(faces)}")

    # 阶段 2: 整批发 F（grooming -> WS 分配 glyfStorage）
    idx_f = [ft.dll.FT_Get_Char_Index(f, ord("F")) for f in faces]
    idx_a = [ft.dll.FT_Get_Char_Index(f, ord("A")) for f in faces]
    r_f = [ft.dll.FT_Load_Glyph(f, i, flags) for f, i in zip(faces, idx_f)]
    print(f"F loads ok={sum(1 for r in r_f if r == 0)}/{len(r_f)}  calc={calc_count()}")

    # 阶段 3: 整批发 A（IDEF 恢复程序写入 ROP 并改回调）
    r_a = []
    for f, i in zip(faces, idx_a):
        r_a.append(ft.dll.FT_Load_Glyph(f, i, flags))
        after = calc_count()
        if after > before:
            print(f">>> CALC LAUNCHED  before={before} after={after}")
            break
    print(f"A loads ok={sum(1 for r in r_a if r == 0)}/{len(r_a)}  calc={calc_count()}")
    ft.dll.FT_Done_FreeType(ft.lib)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
