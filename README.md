# Beyond Umber Finch: Forensic Audit of Server-Triggered VMs, Dynamic Payload Engines & Native RASP Across Android AI Apps

![Beyond Umber Finch — Android Multi-AI Server-Triggered VMs & RASP Audit](./assets/social-preview.png)

[![Release v1.2.0](https://img.shields.io/badge/release-v1.2.0-22c55e?style=flat-square)](https://github.com/JamberTechOfficial/android-ai-triggered-vms-forensics/releases/tag/v1.2.0)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25800986.svg)](https://doi.org/10.5281/zenodo.25800986)
[![Scope](https://img.shields.io/badge/Scanned-20%20AI%20Apps%20%2B%208%20WebAPKs%20%2B%202%20CLIs-3b82f6?style=flat-square)](#audit-scope)
[![Tier 1 Engines](https://img.shields.io/badge/Tier%201%20Dynamic%20VMs%20%2F%20RASP-4%20Found%20(3%20Active)-ef4444?style=flat-square)](#tier-1-comparison-matrix)
[![Companion Repo](https://img.shields.io/badge/Part%201-Umber%20Finch%20Android-f59e0b?style=flat-square)](https://github.com/JamberTechOfficial/umber-finch-android-forensics)
[![Sanitized](https://img.shields.io/badge/PII%20%26%20Binaries-Zero%20Included-10b981?style=flat-square)](#privacy-objectivity--legal-notice)

> **Companion to Part 1:** [`JamberTechOfficial/umber-finch-android-forensics`](https://github.com/JamberTechOfficial/umber-finch-android-forensics) (Anthropic Claude Android `assets/tables.bin` + `Lh32/*` VM deep dive).  
> **Forensic Verdict:** Anthropic's **Umber Finch** is **not an isolated architecture**. Across **20 AI & AI-runtime Android packages**, **8 Chrome WebAPKs**, **2 local AI CLIs**, **14 Android Keystore UIDs**, and a device-wide dynamic VM cache sweep on a rooted Samsung Galaxy S20 (`SM-G980F`, Android 13), we identified **4 Tier-1 server-triggered / dynamic-VM / native-RASP architectures** — **3 of which were actively executing on-device**, while Claude's module remained dormant.

---

## Key Discoveries at a Glance

1. **Google DroidGuard (`com.google.android.gms`, Play Store, YouTube & 18 third-party apps) — ACTIVE (ran 20 min before scan):**
   - Server dynamically pushes **signed polymorphic mini-APKs** (`the.apk`, `344–361 KB`) containing a differently named obfuscated native VM binary per build (`libd7C385AEB9A59.so`, `libdF9E877526B21.so`, `libdAA3CC40A9882.so`, `libdF3C3742283BF.so`).
   - Live `dg.db` proves active flows for **`hades_persephone_risk`** (Google SafetyCore/Hades), **`fast`** (Play Integrity backing Gemini, ChatGPT, Whisk, Suno), and **`ad_attest`**.
   - **Third-Party Spread (`app_pccache`):** The exact same `Lcom/google/ccc/abuse/droidguard/DroidGuard;` polymorphic VM (`pcam.jar` + `libd626B26297664.so`) is also pushed directly into **18 non-Google apps' private data directories** — including **CapCut** (`com.lemon.lvoverseas`).

2. **ByteDance MetaSec (`com.zhiliaoapp.musically` TikTok & `com.lemon.lvoverseas` CapCut) — ACTIVE (Live Server-Pushed WASM VM Payloads Decoded!):**
   - Two live server-pushed dynamic VM tasks recovered on disk under `files/.msdata/mssdk/ov/.dy/tasks/{209,238}/.m` (`88,078 B` & `86,593 B`).
   - **XOR `0x08` Decode Proof:** Decoding Protobuf Field 3 of `tasks/209/.m` (`88,033 B`) reveals an **Emscripten WebAssembly / WASI module** (`wasi_snapshot_preview1`, `emscripten_notify_memory_growth`, `__wasm_apply_data_relocs`, `__wasi_proc_exit`, `_initialize`, `entry`, `sub_10002`) executed inside `libmetasec_ov.so`'s embedded **`navi_vm`** alongside request signing (`x-argus`, `x-ladon`, `x-gorgon`, `x-khronos`).
   - **Cross-App Identity Sync Proof:** Encrypted blob `.mss_9b8ed9956d7e60469912dd239a0251f93cd1e80d` (`630 B`, ent `7.683`) shares the **exact identical SHA-256 prefix (`14ec8073d025a170`) across both TikTok and CapCut**, and both hold AndroidKeyStore alias **`HEF_TPK`**.

3. **OpenAI ChatGPT (`com.openai.chatgpt`) — 3-Layer Stack (Sentinel + Live OTA QuickJS + Bundled Native Persona RASP):**
   - **Layer A (ACTIVE):** `/backend-api/sentinel/chat-requirements` + `sentinel/heartbeat`, `OpenAI-Sentinel-Chat-Requirements-Token`, `X-Sentinel-Payload`, Proof-of-Work, Play Integrity, and a live hardware-backed AndroidKeyStore DPoP signing key (`openai.login.dpop.<redacted>`).
   - **Layer B (ACTIVE):** Snap **Valdi QuickJS** runtime (`libopenai_xplat_export.so`, `9.38 MB`) downloading OTA JavaScript bundles from `https://android.chat.openai.com/public-api/` (policy v`657`) compiled on-device to `valdi_cache/global/javascript/bytecode.valdiarchive` (**`8.36 MB`**) with `DeviceIntegrityService` bridged directly into the JS runtime.
   - **Layer C (BUNDLED / KYC-GATED):** **`libpersonaintegrity.so`** (`469,640 B`, Persona KYC SDK `com.withpersona.sdk2`) — a full native RASP engine probing `ANTIDEBUG`, `ATTESTATION`, `CUSTOM_ROM`, `EMULATOR`, `HOOK`, `INJECTION`, `ROOT`, `VIRTUALIZATION` via `/proc/self/ns/*` and `/proc/self/attr/current`, equipped with its **own standalone `mbedTLS 1.3` stack** and custom double-ratchet encrypted telemetry protocol **`persona-egm8/v1`** bypassing Java/OkHttp proxies.

4. **Anthropic Claude (`com.anthropic.claude` v1.261214.19) — DORMANT & CONTAINED:**
   - Pre-bundled encrypted `assets/tables.bin` (`59,190 B`, ent `7.9968`) decrypted via server key (`organizations/{org}/device_check_token` / `anthropic-sync`) into `Lh32/j` bytecode VM (139 APIs, Keystore `sync_2`). Documented in full in [Part 1](https://github.com/JamberTechOfficial/umber-finch-android-forensics).

---

## Tier 1 Comparison Matrix

| # | Vendor & Engine | Server Trigger / Handshake | Payload Delivery / Decryption | Execution Engine | Key Inspection Surface | S20 Status |
|---|---|---|---|---|---|---|
| **1** | **Google DroidGuard** (`GMS`, Play Store, YouTube, 18× `app_pccache` apps) | Gemini, SafetyCore (`hades_persephone_risk`), Play Integrity (`fast`), AdMob (`ad_attest`) | Server pushes **polymorphic signed mini-APK** (`the.apk` / `pcam.jar`) with per-build random `libd<12-HEX>.so` | `DexClassLoader` → ART `.odex`/`.vdex` + obfuscated native JNI VM | OpenGL `GLES20`/`egl.cfg`, Sensors, `MotionEvent`, direct `syscall`/`dlsym`/`mmap`/`__system_property_get` | **ACTIVE** (`2026-12-30T16:07Z`) |
| **2** | **ByteDance MetaSec** (`TikTok` & `CapCut`) | `onCallToAddSecurityFactor` + server dynamic task push | Protobuf-wrapped **XOR-`0x08` WASI/WASM** modules (`.dy/tasks/{209,238}/.m`) | `libmetasec_ov.so` (`navi_vm`) + `libsscronet.so` (`x-argus`/`x-ladon`/`x-gorgon`/`x-khronos`) | `mssdk_riskapp_db`, root/hook signals, cross-app `.mss_*` fingerprint + Keystore `HEF_TPK` | **ACTIVE** (`2026-12-29T12:54Z`) |
| **3** | **OpenAI ChatGPT** (Sentinel + Valdi OTA + Persona RASP) | `/backend-api/sentinel/chat-requirements`, Valdi policy v`657`, Persona KYC trigger | (A) Play Integrity + PoW + DPoP <br> (B) OTA QuickJS (`8.36 MB`) <br> (C) Native RASP over `mbedTLS 1.3` (`persona-egm8/v1`) | Kotlin + Keystore DPoP + Valdi QuickJS (`libopenai_xplat_export.so`) + `libpersonaintegrity.so` | Integrity/PoW + `ROOT`/`HOOK`/`INJECTION`/`EMULATOR`/`ANTIDEBUG`/`CUSTOM_ROM` via `/proc/self/ns/*` | **(A/B) ACTIVE**; **(C) KYC-Gated** |
| **4** | **Anthropic Claude** (*Umber Finch*) | GrowthBook (`android_mossy_pebble`, `android_tawny_lichen`) or `anthropic-sync` header | Pre-bundled `assets/tables.bin` decrypted via `AES/GCM/NoPadding` using server-issued key | 70-class `Lh32/*` JS-like bytecode VM (139 APIs, Keystore `sync_2`) | Hardware/Keystore/DRM/OMAPI, `getprop`, GPU `glReadPixels`, localhost/mDNS (guardrailed) | **DORMANT & CONTAINED** |

---

## Execution Architecture Comparison

```mermaid
flowchart LR
    subgraph G["1. Google DroidGuard (ACTIVE)"]
        G1["Server Push<br/>Signed Polymorphic APK"] --> G2["app_dg_cache/the.apk<br/>& 18x app_pccache/pcam.jar"]
        G2 --> G3["DexClassLoader +<br/>libd&lt;12-HEX&gt;.so Native VM"]
    end

    subgraph B["2. ByteDance MetaSec (ACTIVE)"]
        B1["Server Push<br/>Protobuf + XOR-0x08"] --> B2[".dy/tasks/{209,238}/.m<br/>Emscripten WASI/WASM"]
        B2 --> B3["libmetasec_ov.so (navi_vm)<br/>+ x-argus/x-ladon/x-gorgon"]
    end

    subgraph O["3. OpenAI ChatGPT (3-Layer)"]
        O1["Sentinel /chat-requirements<br/>+ Valdi OTA Policy v657"] --> O2["Play Integrity + DPoP<br/>+ 8.36 MB QuickJS Cache"]
        O3["Persona KYC Trigger"] --> O4["libpersonaintegrity.so<br/>mbedTLS 1.3 + persona-egm8/v1"]
    end

    subgraph A["4. Anthropic Umber Finch (DORMANT)"]
        A1["GrowthBook Flag /<br/>anthropic-sync Header"] --> A2["AES-GCM Key -> Decrypt<br/>Bundled assets/tables.bin"]
        A2 --> A3["Lh32/j Bytecode VM<br/>(139 APIs + Guardrails)"]
    end
```

---

## Honest Taxonomy: Separating True Dynamic VMs from Standard SDKs & False Positives

A disciplined forensic audit must **never** lump benign WASM parsers, standard Play Integrity SDKs, or ad-network loaders together with hidden server-pushed VMs:

- **Tier 2 (Standard Attestation / Anti-Bot / On-Device ML — Not Covert VMs):**
  - **Google SafetyCore** (`libtartarus_core.so`, `13.6 MB` LiteRT/MediaPipe Hades/Tartarus classifier)
  - **Google Gemini (`bard`) + Google App** (delegates to GMS DroidGuard; `googleapp_sentinel_events.db` verified as benign `ComplianceEventEntity` local counter)
  - **Suno AI** (`device_attestation/nonce` + Play Integrity + hCaptcha)
  - **Adobe Express** (Arkose Labs + reCAPTCHA; `InMemoryDexClassLoader` verified as **Facebook Audience Network SDK**)
  - **Canva** & **Google Whisk** (standard Play Integrity)
  - **OpenAI Codex CLI** (`309 MB` Rust) & **Antigravity CLI** (`288 MB` Go) — standard CLI attestation/telemetry; zero encrypted VM blobs
- **Tier 3 (Verified Benign False Positives — Ruled Out):**
  - **Notion AI** (7 `.wasm` modules = Skia/PDF, Mermaid/math, SQLite WASM, Office DOCX/XLSX parsers)
  - **Samsung Bixby** (`Generated_*.jar` = benign `IUsageStatsWatcher$Stub_1_Proxy` AIDL proxy)
  - **Samsung SmartSuggestions & Rubin** (40 high-entropy assets = standard 7-Zip `.7z` locale packs)
  - **Microsoft Designer**, **Speechma**, **Android System Intelligence (`as` / `as.oss`)**, **Samsung Vision Intelligence**, and **all 8 Chrome WebAPKs**

---

## Audit Scope & Repository Contents

| Path | Description |
|---|---|
| [`REPORT.md`](./REPORT.md) | Complete technical forensic report with DEX classes, ELF exports/imports, SHA-256 digests, XOR-`0x08` WASI decoding proof, Keystore audit, and Tier 2/3 verifications |
| [`REPRODUCE.md`](./REPRODUCE.md) | Step-by-step commands to independently extract each artifact from your own APKs/device and verify every hash, symbol, and XOR-`0x08` decode |
| [`evidence/VERIFICATION_LINKS.md`](./evidence/VERIFICATION_LINKS.md) | VirusTotal SHA-256 permalinks for public APK binaries, APK archive references, and Zenodo DOI citation metadata ([`CITATION.cff`](./CITATION.cff)) |
| [`evidence/multi_ai_evidence_sanitized.json`](./evidence/multi_ai_evidence_sanitized.json) | Machine-readable, zero-PII structured forensic dataset covering all 20 packages, 4 Tier-1 engines, and Tier 2/3 classifications |
| [`evidence/SHA256SUMS.txt`](./evidence/SHA256SUMS.txt) | Exact SHA-256 cryptographic verification manifest for all Tier-1 artifacts (DMCA-safe — no raw binaries redistributed) |
| [`evidence/hex_and_xor_proofs.txt`](./evidence/hex_and_xor_proofs.txt) | DMCA-safe 64-byte ELF/archive header proofs, Protobuf TLV layout, and exact byte offsets of XOR-`0x08` decoded WASI/WASM symbols & `persona-egm8/v1` markers |
| [`evidence/elf_and_dex_symbol_tables.json`](./evidence/elf_and_dex_symbol_tables.json) | Complete factual ELF dynamic export & import tables for `libd7C385AEB9A59.so`, `libd626B26297664.so`, `libpersonaintegrity.so`, `libmetasec_ov.so`, and `libopenai_xplat_export.so` |
| [`scripts/scan_android_ai_vms.py`](./scripts/scan_android_ai_vms.py) | Standalone, zero-dependency, read-only Python 3 scanner to inspect rooted Android devices (`--live`) or extracted APKs (`--apk`) for all 4 engines |
| [`assets/social-preview.png`](./assets/social-preview.png) | Publication OpenGraph overview card (`1280×640`) |

---

## Reproduce This Audit Yourself (Read-Only Scanner)

```bash
# Scan an extracted APK (base.apk or split_config.arm64_v8a.apk) without root:
python3 scripts/scan_android_ai_vms.py --apk /path/to/base.apk

# Scan a rooted Android device's live dynamic VM caches & MetaSec tasks (read-only):
su -c 'python3 scripts/scan_android_ai_vms.py --live --json'
```

---

## Privacy, Objectivity & Legal Notice

- **Defensive Research & Objective Framing:** Server-pushed VMs, OTA bytecode engines, and native RASP libraries are widely deployed by major technology vendors for **anti-abuse, anti-bot, fraud prevention, KYC integrity, and rapid UI delivery** — their presence does not automatically imply malicious spyware. However, executing opaque, remotely updated native/WASM/JS bytecode outside public APK review carries material **transparency, auditability, and privacy governance** implications worthy of independent documentation.
- **Zero Proprietary Binaries & Zero PII:** No APKs, `.so` files, `.dex` files, `.m` payloads, or SQLite databases are distributed here. All personal emails, account UUIDs, OAuth/DPoP identifiers, exact device build strings, and personal WebAPK URLs have been redacted prior to publication.
- Conducted exclusively on the author's own device.
