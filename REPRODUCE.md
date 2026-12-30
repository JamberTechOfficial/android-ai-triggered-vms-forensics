# Independent Verification & Reproduction Guide (Multi-AI Android VMs & RASP)

> **Why are raw `.apk`, `.so`, `.m`, and `.valdiarchive` files not committed directly in this repository?**  
> Those files are proprietary copyrighted binaries distributed by Google, ByteDance, OpenAI, Persona, and Anthropic (and dynamic cache files such as `the.apk` or `.dy/tasks/*.m` are served per-device and may contain device-specific metadata). Redistributing full raw binaries on a public GitHub repository invites DMCA copyright takedowns. Instead, this repository publishes **exact cryptographic digests ([`evidence/SHA256SUMS.txt`](./evidence/SHA256SUMS.txt))**, **factual header/tail hex proofs + XOR-`0x08` WASI symbol offsets ([`evidence/hex_and_xor_proofs.txt`](./evidence/hex_and_xor_proofs.txt))**, **complete ELF symbol tables ([`evidence/elf_and_dex_symbol_tables.json`](./evidence/elf_and_dex_symbol_tables.json))**, and a **standalone zero-dependency scanner ([`scripts/scan_android_ai_vms.py`](./scripts/scan_android_ai_vms.py))** so any researcher can independently extract matching binaries from their own device/APKs and reproduce every finding 100%.

---

## 1. Automated Scan (Static APK or Live Rooted Device)

```bash
# Static scan of any pulled APK (no root required):
python3 scripts/scan_android_ai_vms.py --apk /path/to/base.apk /path/to/split_config.arm64_v8a.apk --json

# Live read-only sweep of dynamic VM caches on a rooted Android device:
su -c 'python3 scripts/scan_android_ai_vms.py --live --json'
```

---

## 2. Reproduce Each Tier-1 Finding Manually

### A. Google DroidGuard (`app_dg_cache` & Third-Party `app_pccache`)
```bash
# List server-pushed polymorphic DroidGuard APKs in GMS and third-party apps
su -c 'ls -la /data/user/0/com.google.android.gms/app_dg_cache/*/the.apk'
su -c 'ls -d /data/user/0/*/app_pccache'

# Inspect randomized native VM library name & exports inside any cached the.apk or pcam.jar
unzip -l /path/to/the.apk
readelf -Ws /path/to/libd*.so | grep -E "JNI_OnLoad|DroidGuard_"
```

### B. ByteDance MetaSec (`navi_vm` XOR-`0x08` WASI/WASM Task Proof)
```bash
# Inspect live dynamic task blobs on a rooted device with TikTok installed
su -c 'ls -la /data/user/0/com.zhiliaoapp.musically/files/.msdata/mssdk/ov/.dy/tasks/*/'

# Decode XOR-0x08 WASI/WebAssembly runtime symbols directly from any task .m file
python3 -c '
import re, sys
b = open(sys.argv[1], "rb").read()
x8 = bytes(c ^ 0x08 for c in b)
print([m.decode() for m in re.findall(rb"[ -~]{6,}", x8)])
' /path/to/task_209.m

# Verify identical cross-app hardware fingerprint blob across TikTok & CapCut
su -c 'sha256sum /data/user/0/com.zhiliaoapp.musically/files/.msdata/mssdk/ov/.mss_* /data/user/0/com.lemon.lvoverseas/files/.msdata/mssdk/ov/.mss_*'
```

### C. OpenAI ChatGPT (`libpersonaintegrity.so` RASP & Valdi OTA QuickJS)
```bash
# Pull ChatGPT ARM64 split APK (no root needed via ADB)
adb pull "$(adb shell pm path com.openai.chatgpt | grep arm64 | cut -d: -f2 | tr -d '\r')" ./chatgpt_arm64.apk

# Extract libpersonaintegrity.so & verify SHA-256 against evidence/SHA256SUMS.txt
unzip -p ./chatgpt_arm64.apk lib/arm64-v8a/libpersonaintegrity.so > ./libpersonaintegrity.so
sha256sum ./libpersonaintegrity.so

# Verify exported RASP probes & persona-egm8/v1 double-ratchet protocol markers
strings ./libpersonaintegrity.so | grep -E "persona_rasp_|persona-egm8/v1|/proc/self/ns/"

# On a rooted device, inspect the live compiled Valdi OTA QuickJS bytecode cache
su -c 'ls -lh /data/user/0/com.openai.chatgpt/files/valdi_cache/global/javascript/bytecode.valdiarchive'
```
