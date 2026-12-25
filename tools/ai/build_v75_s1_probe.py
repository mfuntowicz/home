#!/usr/bin/env python3
"""Build and pin the standalone S1 host and skeleton before any board contact.

    python3 -B tools/ai/build_v75_s1_probe.py NEW-BUILD-DIRECTORY
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
DSP = ROOT / "dsp/hexagon/hmx"
AI = ROOT / "tools/ai"
HOST, SKEL = "v75_s1_probe", "libhome_hmx_probe.so"
CLANG = Path(os.environ.get("CLANG", Path.home() / ".local/llvm-hexagon/bin/clang"))
OBJDUMP = CLANG.with_name("llvm-objdump")
ZIG = Path(os.environ.get("ZIG", Path.home() / ".zig/latest/zig"))
FLAGS = "--target=hexagon -mcpu=hexagonv75 -mhvx=v75 -mhvx-length=128b -mhvx-ieee-fp -O3 -fno-fast-math -ffp-contract=off".split()
CFLAGS = "-std=c11 -ffreestanding -fPIC -G0 -fno-vectorize -fno-slp-vectorize -fvisibility=hidden".split()
ZFLAGS = "-target aarch64-linux-gnu -mcpu cortex_a78c -O fast -lc -dynamic -fllvm -flld".split()
HEADER_SHA = "422d8a21bdbd59e23b1b47a37817bcddf61e1335d068ce98506b485b33bb4ff2"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    h = sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def save(path, data):
    with path.open("x", encoding="utf-8") as f:
        print(json.dumps(data, indent=2, allow_nan=False), file=f)


def header_ops(header):
    # Use the generated prototype's own instruction spelling and availability,
    # dropping only the register-file widths (not the qf16/hf/sf types).
    guards, ops = {}, {}
    for intrinsic in ("Vh_vdeal_Vh", "W_vshuff_VVR", "V_vand_VV", "V_vmux_QVV",
                      "Wh_vlut16_VbVhR_nomatch", "Vqf16_vmpy_VhfVhf", "Vqf16_vadd_Vqf16Vhf",
                      "Vhf_equals_Vqf16", "Q_vcmp_gt_VhfVhf", "Vhf_vcvt_VsfVsf", "Wsf_vcvt_Vhf", "Vhf_vsub_VhfVhf"):
        macro = "Q6_" + intrinsic
        before, sep, _ = header.partition("#define " + macro + "(")
        require(sep, "missing HVX definition: " + macro)
        context, block = before.rsplit("/* ====", 1)
        guard = context.rstrip().splitlines()[-1]
        key = guard[4:] if guard.startswith("#if ") else "__HVX__"
        guards.setdefault(key, []).append(macro)
        syntax = re.search(r"Assembly Syntax:\s+(\S+)", block)[1]
        ops[intrinsic] = re.sub(r"(?<=[a-z])(?:32|8|4)\b", "", syntax)
    return guards, ops


def audit(disassembly, header, inputs):
    require(digest(header) == HEADER_SHA == inputs["hvx_header"], "wrong HVX header")
    guards, ops = header_ops(header.read_text())
    text = disassembly.read_text()

    def body(name):
        marker = f" <{name}>:\n"
        require(text.count(marker) == 1, "missing linked symbol: " + name)
        return text.split(marker)[1].split("\n\n")[0]

    wrapper, locked = body("home_v75_s1"), body("measure_locked")
    require(not re.search(r"\b(?:v\d+|vmem|q\d+)\b", wrapper) and
            wrapper.index("<qurt_hvx_lock@plt>") < wrapper.index("<measure_locked>") < wrapper.index("<qurt_hvx_unlock@plt>"),
            "vector work outside lock")
    require("<qurt_thread_get_id@plt>" in locked and "<transaction>" in locked and
            "<s1_product>" in body("transaction"), "missing S1 locked path")
    paths = {}

    def register(match):
        token = match[0]
        pattern = token[0].lower() + (r"\d+:\d+" if token == "Vdd" else r"\d+")
        return f"(?P<{token}>{pattern})"

    def path(name, *intrinsics):
        require(f"<s1_{name}>" in (body("transaction") if name == "product" else locked), name + " not called")
        code = re.sub(r"\s+", "", body("s1_" + name))
        require(".hf+=" not in code, "fused half arithmetic: " + name)
        paths[name] = []
        found = []
        for intrinsic in intrinsics:
            syntax = ops[intrinsic]
            pattern = re.sub("Vdd|Vd|Vu|Vv|Qd|Qt|Rt", register, re.escape(syntax))
            matches = list(re.finditer(pattern, code))
            require(matches, f"{name} missing {syntax}")
            found.append(matches)
            paths[name].append(syntax)
        return found

    path("lookup", "Wh_vlut16_VbVhR_nomatch")
    require("#0x7f" in body("s1_lookup"), "no runtime table alignment measurement")
    cvt, deal = path("narrow", "Vhf_vcvt_VsfVsf", "Vh_vdeal_Vh")
    require(cvt[0]["Vd"] == deal[0]["Vu"], "disconnected narrow")
    cvt, shuffle = path("widen", "Wsf_vcvt_Vhf", "W_vshuff_VVR")
    require(cvt[0]["Vdd"] == shuffle[0]["Vu"] + ":" + shuffle[0]["Vv"][1:], "disconnected widen")
    mul, add, half = path("affine", "Vqf16_vmpy_VhfVhf", "Vqf16_vadd_Vqf16Vhf", "Vhf_equals_Vqf16")
    require(mul[0]["Vd"] == add[0]["Vu"] and {x["Vu"] for x in half} == {mul[0]["Vd"], add[0]["Vd"]},
            "wrong Qfloat dependency")
    mul, half = path("product", "Vqf16_vmpy_VhfVhf", "Vhf_equals_Vqf16")
    require(mul[0]["Vd"] == half[0]["Vu"], "disconnected product")
    mask, cmp, sub, mux = path("reflect", "V_vand_VV", "Q_vcmp_gt_VhfVhf", "Vhf_vsub_VhfVhf", "V_vmux_QVV")
    predicates = re.findall(r"(q\d+)=and\((q\d+),(q\d+)\)", re.sub(r"\s+", "", body("s1_reflect")))
    require(len(cmp) == 2 and any(c["Vv"] == mask[0]["Vd"] for c in cmp) and
            all(any(c["Qd"] in (a, b) and any(m["Qt"] == q for m in mux) for q, a, b in predicates) for c in cmp) and
            any(m.start() > sub[0].start() and m["Vu"] == sub[0]["Vd"] for m in mux), "disconnected reflection")
    return dict(header_sha256=inputs["hvx_header"], flags=inputs["flags"], macros=inputs["macros"], guards=guards, paths=paths)


def build(out):
    out.mkdir()
    version = subprocess.check_output([CLANG, "--version"], text=True)
    require("443d69222de81c39c48b8167acb5fafb6f9affdd" in version, "require pinned Hexagon LLVM")
    require(subprocess.check_output([ZIG, "version"], text=True).strip() == "0.17.1", "require Zig 0.17.1")
    include = Path(subprocess.check_output([CLANG, "-print-resource-dir"], text=True).strip()) / "include"
    header = include / "hvx_hexagon_protos.h"
    require(digest(header) == HEADER_SHA, "wrong HVX header")
    raw = subprocess.check_output([CLANG, *FLAGS, *CFLAGS, "-dM", "-E", "-"], input="", text=True)
    (out / "macros.txt").write_text(raw)
    macros = {key: int(value) for key, value in re.findall(r"^#define (__(?:HVX|HEXAGON_ARCH|HVX_ARCH|HVX_LENGTH|HVX_IEEE_FP)__) (\d+)$", raw, re.M)}
    sources = [*DSP.glob("*.h"), DSP / "hmx_probe.c", DSP / "hmx_gemm.c", DSP / "v75_s1.c",
               AI / "build_hexagon_hmx_probe.sh", AI / "hmx_probe.zig", AI / "v75_s1_probe.zig", Path(__file__).resolve()]
    inputs = dict(clang=version.splitlines()[0], zig="0.17.1", flags=FLAGS, cflags=CFLAGS, zig_flags=ZFLAGS,
                  macros=macros, hvx_header=HEADER_SHA, tools={p.name: digest(p) for p in (CLANG, ZIG, OBJDUMP)},
                  sources={str(p.relative_to(ROOT)): digest(p) for p in sorted(sources)},
                  headers={p.name: digest(p) for p in sorted(include.glob("*hexagon*.h"))})
    save(out / "build-inputs.json", inputs)
    ident = digest(out / "build-inputs.json")
    obj = out / "v75_s1.o"
    subprocess.run([CLANG, *FLAGS, *CFLAGS, f'-DHOME_V75_S1_BUILD_ID="{ident}"', "-c", DSP / "v75_s1.c", "-o", obj], check=True)
    env = dict(os.environ, CLANG=str(CLANG), ZIG=str(ZIG), V75_S1_OBJ=str(obj), HMX_CONTEXT_OBJ="", H5_SESSION="", H5_MAPPING="")
    subprocess.run([AI / "build_hexagon_hmx_probe.sh", out], env=env, check=True)
    asm = out / "linked.asm"
    with asm.open("xb") as f:
        subprocess.run([OBJDUMP, "--mcpu=hexagonv75", "--mattr=+hvxv75,+hvx-length128b,+hvx-ieee-fp,+hmx",
                        "-d", "--no-show-raw-insn", SKEL], cwd=out, check=True, stdout=f)
    save(out / "codegen.json", audit(asm, header, inputs))
    skeleton = digest(out / SKEL)
    module = out / "build_id.zig"
    module.write_text(f'pub const id = "{ident}";\npub const skeleton = "{skeleton}";\n')
    subprocess.run([ZIG, "build-exe", *ZFLAGS, "--dep", "build_id", f"-Mroot={AI / 'v75_s1_probe.zig'}",
                    f"-Mbuild_id={module}", f"-femit-bin={out / HOST}"], check=True)
    pins = dict(build_id=ident, loaded_host_sha256=digest(out / HOST), loaded_skeleton_sha256=skeleton,
                disassembly_sha256=digest(asm))
    save(out / "pins.json", pins)
    print(json.dumps(pins, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output.resolve())
