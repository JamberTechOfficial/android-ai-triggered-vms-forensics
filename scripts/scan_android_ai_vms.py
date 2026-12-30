#!/usr/bin/env python3
"""
scan_android_ai_vms.py — Read-only forensic scanner for server-triggered VMs,
dynamic payload engines, and native RASP libraries across Android AI apps.

Supports:
  1. Static APK inspection (--apk /path/to/base.apk [split_config.arm64_v8a.apk ...])
  2. Rooted Android live cache sweep (--live) inspecting:
       - Google DroidGuard (app_dg_cache/*/the.apk & third-party app_pccache/*/pcam.jar)
       - ByteDance MetaSec (files/.msdata/mssdk/*/.dy/tasks/*/.m + XOR-0x08 WASI check + .mss_* cross-app hash)
       - OpenAI ChatGPT (valdi_cache/global/javascript/bytecode.valdiarchive)
       - Anthropic Claude (assets/tables.bin)

Zero external dependencies (Python 3 stdlib only). Strictly read-only.
"""

import argparse
import glob
import hashlib
import json
import math
import os
import re
import sys
import zipfile
from collections import Counter


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_apk(apk_path: str) -> dict:
    res = {
        "apk": os.path.basename(apk_path),
        "findings": [],
        "benign_filtered": [],
    }
    with zipfile.ZipFile(apk_path, "r") as z:
        names = z.namelist()

        # 1. Anthropic Umber Finch check
        if "assets/tables.bin" in names:
            blob = z.read("assets/tables.bin")
            ent = round(shannon_entropy(blob), 6)
            res["findings"].append({
                "engine": "anthropic-umber-finch",
                "artifact": "assets/tables.bin",
                "size_bytes": len(blob),
                "entropy": ent,
                "sha256": sha256_bytes(blob),
            })

        # 2. Native .so checks (MetaSec, Persona RASP, OpenAI Valdi, DroidGuard)
        for fn in names:
            if not fn.endswith(".so"):
                continue
            base = os.path.basename(fn)
            if base == "libpersonaintegrity.so":
                sb = z.read(fn)
                res["findings"].append({
                    "engine": "persona-native-rasp",
                    "artifact": fn,
                    "size_bytes": len(sb),
                    "sha256": sha256_bytes(sb),
                    "has_persona_egm8_ratchet": b"persona-egm8/v1" in sb,
                    "has_mbedtls": b"mbedtls_ssl" in sb,
                    "has_proc_ns_checks": b"/proc/self/ns/mnt" in sb,
                })
            elif base.startswith("libmetasec"):
                sb = z.read(fn)
                res["findings"].append({
                    "engine": "bytedance-metasec",
                    "artifact": fn,
                    "size_bytes": len(sb),
                    "sha256": sha256_bytes(sb),
                    "has_navi_vm": b"navi_vm" in sb,
                    "has_riskapp_db": b"mssdk_riskapp_db" in sb,
                })
            elif base == "libopenai_xplat_export.so":
                sb = z.read(fn)
                res["findings"].append({
                    "engine": "openai-valdi-quickjs",
                    "artifact": fn,
                    "size_bytes": len(sb),
                    "sha256": sha256_bytes(sb),
                    "has_module_updates_bootstrap": b"ModuleUpdatesBootstrap" in sb,
                })
            elif re.fullmatch(r"libd[0-9A-Fa-f]{12}\.so", base):
                sb = z.read(fn)
                res["findings"].append({
                    "engine": "google-droidguard-polymorphic-vm",
                    "artifact": fn,
                    "size_bytes": len(sb),
                    "entropy": round(shannon_entropy(sb), 4),
                    "sha256": sha256_bytes(sb),
                    "has_initNative": b"DroidGuard_initNative" in sb,
                })

        # 3. DEX signature checks
        dex_markers = {
            "anthropic-umber-finch-dex": [b"device_check_token", b"android_mossy_pebble", b"anthropic-sync"],
            "openai-sentinel-dex": [b"/backend-api/sentinel/chat-requirements", b"X-Sentinel-Payload", b"OpenAI-Sentinel-Chat-Requirements-Token"],
            "persona-rasp-dex": [b"Lcom/persona/integrity/internal/NativeProbe;", b"nativeStartContinuousDetection"],
            "bytedance-metasec-dex": [b"Lcom/bytedance/mobsec/metasec/ov/MS;", b"onCallToAddSecurityFactor"],
            "google-droidguard-dex": [b"Lcom/google/ccc/abuse/droidguard/DroidGuard;"],
        }
        hit_map = {k: set() for k in dex_markers}
        for fn in names:
            if not fn.endswith(".dex"):
                continue
            raw = z.read(fn)
            for eng, needles in dex_markers.items():
                for n in needles:
                    if n in raw:
                        hit_map[eng].add(n.decode("utf-8", "replace"))
            if b"InMemoryDexClassLoader" in raw and b"com/facebook/ads/internal/dynamicloading" in raw:
                res["benign_filtered"].append(f"{fn}: InMemoryDexClassLoader attributed to Facebook Audience Network SDK")

        for eng, hits in hit_map.items():
            if hits:
                res["findings"].append({"engine": eng, "matched_markers": sorted(hits)})

        # 4. Known benign high-entropy filters
        wasm_cnt = sum(1 for fn in names if fn.endswith(".wasm"))
        sz_cnt = sum(1 for fn in names if fn.endswith(".7z") and "locale" in fn.lower())
        if wasm_cnt:
            res["benign_filtered"].append(f"{wasm_cnt} .wasm asset(s) detected (inspect exports before classifying)")
        if sz_cnt:
            res["benign_filtered"].append(f"{sz_cnt} localized .7z resource pack(s) filtered as benign")

    return res


def decode_metasec_task_xor08(task_path: str) -> dict:
    raw = open(task_path, "rb").read()
    x8 = bytes(b ^ 0x08 for b in raw)
    wasi_markers = [
        "wasi_snapshot_preview1",
        "emscripten_notify_memory_growth",
        "__wasm_apply_data_relocs",
        "__wasi_proc_exit",
        "_initialize",
        "malloc",
        "calloc",
        "realloc",
    ]
    found = [m for m in wasi_markers if m.encode("ascii") in x8]
    return {
        "task_id": os.path.basename(os.path.dirname(task_path)),
        "size_bytes": len(raw),
        "entropy": round(shannon_entropy(raw), 4),
        "sha256": sha256_bytes(raw),
        "xor_0x08_wasi_wasm_markers": found,
    }


def scan_live_device() -> dict:
    out = {
        "droidguard_app_dg_cache": [],
        "droidguard_third_party_app_pccache_count": 0,
        "droidguard_third_party_samples": [],
        "bytedance_metasec_dynamic_tasks": [],
        "bytedance_shared_mss_hashes": {},
        "openai_valdi_bytecode_cache": [],
    }

    # 1. app_dg_cache
    for apk in sorted(glob.glob("/data/user/0/*/app_dg_cache/*/the.apk")):
        pkg = apk.split("/")[4]
        try:
            with zipfile.ZipFile(apk) as z:
                sos = [fn for fn in z.namelist() if fn.endswith(".so")]
            out["droidguard_app_dg_cache"].append({
                "package": pkg,
                "cache_hash": os.path.basename(os.path.dirname(apk)),
                "size_bytes": os.path.getsize(apk),
                "native_libs": sos,
            })
        except Exception as e:
            out["droidguard_app_dg_cache"].append({"package": pkg, "error": str(e)})

    # 2. Third-party app_pccache
    pccaches = sorted(glob.glob("/data/user/0/*/app_pccache"))
    out["droidguard_third_party_app_pccache_count"] = len(pccaches)
    for jar in sorted(glob.glob("/data/user/0/*/app_pccache/*/*/pcam.jar"))[:10]:
        pkg = jar.split("/")[4]
        try:
            with zipfile.ZipFile(jar) as z:
                sos = [fn for fn in z.namelist() if fn.endswith(".so")]
                has_dg = b"Lcom/google/ccc/abuse/droidguard/DroidGuard;" in z.read("classes.dex") if "classes.dex" in z.namelist() else False
            out["droidguard_third_party_samples"].append({
                "package": pkg,
                "size_bytes": os.path.getsize(jar),
                "native_libs": sos,
                "is_google_droidguard_vm": has_dg,
            })
        except Exception:
            pass

    # 3. ByteDance MetaSec live .dy/tasks & shared .mss_* blobs
    for task_m in sorted(glob.glob("/data/user/0/*/files/.msdata/mssdk/*/.dy/tasks/*/.m")):
        pkg = task_m.split("/")[4]
        info = decode_metasec_task_xor08(task_m)
        info["package"] = pkg
        out["bytedance_metasec_dynamic_tasks"].append(info)

    mss_map = {}
    for mss in sorted(glob.glob("/data/user/0/*/files/.msdata/mssdk/*/.mss_*")):
        pkg = mss.split("/")[4]
        h = sha256_bytes(open(mss, "rb").read())[:16]
        mss_map.setdefault(h, []).append({"package": pkg, "filename": os.path.basename(mss)})
    out["bytedance_shared_mss_hashes"] = {k: v for k, v in mss_map.items() if len(v) > 1}

    # 4. OpenAI Valdi OTA QuickJS bytecode cache
    for bc in sorted(glob.glob("/data/user/0/*/files/valdi_cache/global/javascript/bytecode.valdiarchive")):
        pkg = bc.split("/")[4]
        out["openai_valdi_bytecode_cache"].append({
            "package": pkg,
            "size_bytes": os.path.getsize(bc),
        })

    return out


def main():
    ap = argparse.ArgumentParser(description="Read-only forensic auditor for Android AI server-triggered VMs & native RASP.")
    ap.add_argument("--apk", nargs="+", help="One or more APK files to inspect statically.")
    ap.add_argument("--live", action="store_true", help="Inspect live dynamic VM caches on a rooted Android device (requires root).")
    ap.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = ap.parse_args()

    if not args.apk and not args.live:
        ap.print_help()
        sys.exit(1)

    result = {}
    if args.apk:
        result["apk_scans"] = [scan_apk(p) for p in args.apk]
    if args.live:
        result["live_device_scan"] = scan_live_device()

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
