# Full Technical Forensic Report: Server-Triggered VMs, Dynamic Payload Engines & Native RASP Across Android AI Applications

**Audit Date:** December 30, 2026  
**Target Device:** Samsung Galaxy S20 (`SM-G980F`, Android 13 / API 33, rooted via Magisk `uid=0`)  
**Companion Report (Part 1):** [`JamberTechOfficial/umber-finch-android-forensics`](https://github.com/JamberTechOfficial/umber-finch-android-forensics)  
**Methodology:** Read-only static APK/DEX/ELF binary parsing, entropy screening, Android Keystore (`persistent.sqlite`) alias inventory, SQLite schema inspection, Protobuf/XOR payload analysis, and device-wide filesystem sweep of dynamic code caches.

---

## 1. Executive Summary & Scope

After verifying the Android counterpart of Anthropic's **"Umber Finch"** (`assets/tables.bin` + 70-class `Lh32/*` VM inside `com.anthropic.claude` v1.261214.19), we expanded the investigation device-wide to answer a broader question:

> *How many other AI apps, AI runtimes, and AI CLIs installed on a real-world Android device ship server-triggered VMs, remotely pushed executable payloads, OTA bytecode runtimes, or deep native RASP inspection engines — and how does each one actually trigger and execute?*

### Complete Audit Inventory
- **20 Android AI & AI-runtime packages scanned:**
  `com.openai.chatgpt`, `com.anthropic.claude`, `com.google.android.apps.bard`, `com.google.android.googlequicksearchbox`, `com.google.android.gms`, `com.google.android.safetycore`, `com.google.android.apps.labs.whisk`, `com.google.android.as`, `com.google.android.as.oss`, `com.suno.android`, `com.microsoft.designer`, `com.speechma.app`, `notion.id`, `com.canva.editor`, `com.adobe.spark.post`, `com.lemon.lvoverseas`, `com.zhiliaoapp.musically`, `com.samsung.android.bixby.agent`, `com.samsung.android.visionintelligence`, `com.samsung.android.smartsuggestions`, `com.samsung.android.rubin.app` *(20 + Claude baseline = 21 packages total)*.
- **14 Android Keystore (`persistent.sqlite`) package UIDs audited.**
- **8 Chrome WebAPKs (`org.chromium.webapk.*`)** binary `AndroidManifest.xml` AXML string pools parsed.
- **2 local Termux arm64 AI CLIs** inspected (`@openai/codex` `codex-linux-arm64` `309 MB`; Google Antigravity CLI `agy` `288 MB`).
- **Device-wide dynamic VM cache sweep** across all `/data/user/0/*/` directories (`app_dg_cache`, `app_pccache`, `files/.msdata`, `files/valdi*`).

---

## 2. Tier 1 — True Server-Triggered VMs, Dynamic Payload Engines & Native RASP

### 2.1 Google DroidGuard (`com.google.android.gms`, Play Store, YouTube & 18 Third-Party Apps)

**Classification:** Server-Pushed Polymorphic Native VM (Anti-Abuse & Attestation)  
**Live Status on Device:** **ACTIVE** (last execution timestamp `2026-12-30T16:07:48.874Z`, ~20 minutes prior to forensic capture)

#### How It Triggers & Executes
Unlike Anthropic's Umber Finch (which ships a static encrypted payload inside the APK and fetches an AES-GCM key from the server), Google's **DroidGuard** delivers a **brand-new signed, polymorphic mini-APK (`the.apk`) directly from Google's servers** at runtime:
1. **Trigger:** Any client requesting Play Integrity (`fast`), Google SafetyCore/Hades risk evaluation (`hades_persephone_risk`), or Google Ads attestation (`ad_attest`) invokes GMS DroidGuard.
2. **Dynamic Code Push & ART Compilation:** GMS downloads a signed `344–361 KB` APK into `/data/user/0/com.google.android.gms/app_dg_cache/<40-hex-SHA1>/the.apk`, loads it via `DexClassLoader`, and Android Runtime (ART) compiles it into `oat/arm64/the.odex` and `the.vdex` (verified on-disk inside `com.android.vending` and `com.google.android.youtube` as well).
3. **Polymorphic Native VM Binary:** Each server-pushed APK ships an obfuscated native ARM64 VM library with a **randomized per-build filename** (`libd<12-HEX>.so`, read via `library.txt`).

#### Verified On-Device Artifacts (`app_dg_cache`)
Four distinct polymorphic DroidGuard APKs were recovered live inside `/data/user/0/com.google.android.gms/app_dg_cache/`:

| Cache Directory (SHA-1) | `the.apk` Size | Randomized Native VM `.so` | `.so` Size | Last Run (`t` mtime UTC) |
|---|---:|---|---:|---|
| `95D18CA2AB3796263A81495A676A815A478D0767` | `344,671 B` | `libd7C385AEB9A59.so` | `281,872 B` | **`2026-12-30T16:07:48Z`** |
| `6A92237061178548AFBE58EEE2E20B8F52A34F6A` | `344,671 B` | `libdF9E877526B21.so` | `281,840 B` | `2026-12-10T18:43:33Z` |
| `B793C3510B601C36846F6484DC6066524724AC59` | `344,671 B` | `libdAA3CC40A9882.so` | `281,872 B` | `2026-12-17T21:47:01Z` |
| `4649CC62441432C82B6AB570127A388D61F331E7` | `361,055 B` | `libdF3C3742283BF.so` | `298,224 B` | `2026-12-16T15:37:36Z` |

- **Active `libd7C385AEB9A59.so` Forensic Profile:**
  - **SHA-256:** `09b4da6f5616d55c88a0039f9aa2f9673b9d2bc2b27cc14711227618d38b7a1d`
  - **Shannon Entropy:** `6.9725 bits/byte` (heavily obfuscated; minimal readable strings)
  - **ELF Exports (only 4):** `JNI_OnLoad`, `Java_com_google_ccc_abuse_droidguard_DroidGuard_initNative`, `Java_com_google_ccc_abuse_droidguard_DroidGuard_closeNative`, `__clear_cache`
  - **Notable ELF Imports:** `syscall`, `dlsym`, `mmap`, `mremap`, `open`, `fstat`, `environ`, `__system_property_get`, `arc4random`, `getauxval`, `OPENSSL_memory_alloc`
- **Inner `classes.dex` (`32,404 B`) Defined Classes:**
  - `Lcom/google/ccc/abuse/droidguard/DroidGuard;` & `DroidGuard$RuntimeEnvironment;`
  - `Lcom/google/ccc/abuse/droidguard/droidguasso/a` through `l` (GPU/EGL rendering fingerprinter: `GLES20`, `/system/lib/egl/egl.cfg`, `/vendor/lib/egl`)
  - `Lcom/google/ccc/abuse/droidguard/events/a` through `g` (`SensorManager`, `SensorEvent`, `MotionEvent`)
  - `Lcom/google/android/build/data/PropertiesServiceHolder;`
- **Live SQLite Flow Proof (`/data/user/0/com.google.android.gms/databases/dg.db`, `main` table):**
  - `hades_persephone_risk/<redacted>` → bound to `95D18CA2AB3796263A81495A676A815A478D0767`
  - `fast/<redacted>` → bound to `95D18CA2AB3796263A81495A676A815A478D0767`
  - `ad_attest/<redacted>` → bound to `95D18CA2AB3796263A81495A676A815A478D0767`

#### Major Discovery: Third-Party `app_pccache` Injection Across 18 Non-Google Apps
A device-wide sweep revealed that the **exact same Google DroidGuard polymorphic VM** is not restricted to GMS (`app_dg_cache`), Play Store (`com.android.vending`), or YouTube (`com.google.android.youtube`). Google's Ads/Integrity client SDK also pushes identical polymorphic DroidGuard containers (renamed `pcam.jar` + `pcbc`) into **`18` third-party apps' private `app_pccache` directories** — including **CapCut (`com.lemon.lvoverseas`)**:
- `/data/user/0/com.lemon.lvoverseas/app_pccache/5/22794CBC092B28F200C193832CA41FB745F9BAD7/pcam.jar` (`410,207 B`) → contains `libd626B26297664.so` (`348,752 B`) + `classes.dex` (`32,776 B`) with **100% identical** `Lcom/google/ccc/abuse/droidguard/DroidGuard;`, `droidguasso/*`, and `events/*` classes.
- `/data/user/0/com.lemon.lvoverseas/app_pccache/5/E4CEC59D8DB88AEF98B16746D9F18C0D9FE938D9/pcam.jar` (`361,055 B`) → contains `libdC15DF865DA03.so` (`298,304 B`).

---

### 2.2 ByteDance MetaSec (`com.zhiliaoapp.musically` TikTok & `com.lemon.lvoverseas` CapCut)

**Classification:** Embedded Virtual Machine (`navi_vm`) Executing Server-Pushed XOR-Obfuscated WASI/WASM Bytecode Tasks + Cross-App Hardware Fingerprinting  
**Live Status on Device:** **ACTIVE** (state updated `2026-12-29T12:54:59Z`; 2 live dynamic tasks stored on disk)

#### How It Triggers & Executes
Architecturally, **ByteDance MetaSec (`libmetasec_ov.so`)** is the closest active counterpart to Anthropic's Umber Finch found on the device:
1. **Java-to-Native Bridge:** Both TikTok (`57` `Lms/bd/o/*` classes) and CapCut (`104` classes) route HTTP and WebSocket traffic through `Lcom/bytedance/mobsec/metasec/ov/MS;`, `MSB;`, `Lms/bd/o/a0;` (native dispatcher methods `Bill`, `Francies`, `Louis`, `Zeoy`), `onCallToAddSecurityFactor`, and `onCallToWsRequestOpaque` / `onCallToWSPayloadOpaque`.
2. **Native VM Engine:** `libmetasec_ov.so` (`1.83 MB` in TikTok, `1.93 MB` in CapCut) embeds **`navi_vm`** (strings: `METASEC`, `mssdk_riskapp_db`, `mssdk_setting`, `navi_vm`, `vm_call_time_cost`, `vm_error_call_detail_info`, `vm_registered_bc_cnt`, `vm_session_count`) paired with `libsscronet.so`, dynamically computing signed request headers **`x-argus`**, **`x-ladon`**, **`x-gorgon`**, and **`x-khronos`**.
3. **Server-Pushed Dynamic Tasks (`.dy/tasks/`):** ByteDance's backend pushes Protobuf-wrapped dynamic bytecode tasks saved under `/data/user/0/com.zhiliaoapp.musically/files/.msdata/mssdk/ov/.dy/tasks/<task_id>/{.m, .t}`.

#### Live Payload Decoding Proof (`XOR 0x08` WASI / WebAssembly Module)
Two live server-pushed tasks were inspected on disk:

| Task ID | Path | Size | SHA-256 | Protobuf Layout |
|---|---|---:|---|---|
| **`209`** | `.../.dy/tasks/209/.m` | `88,078 B` | `2ac8772e04c87805f3f618f0d23ac784c9d0591314f393b4613daa338976e071` | `f1=14, f2=2, f3=bytes(88033), f4=md5(5c01c43ee11f373507347cc474ff666e), f5=2012` |
| **`238`** | `.../.dy/tasks/238/.m` | `86,593 B` | `83979e4d84c578b792d5b6e42728e3d517929e87251aa62571b53ce5241ae40d` | `f1=18, f2=2, f3=bytes(86548), f4=md5(6a6807480222ffc04de886b1db377ecd), f5=2016` |

Inspecting raw strings in `tasks/209/.m` revealed XOR-obfuscated identifiers (`eme{m|`, `eiddgk`, `kiddgk`, `i{aW{fix{`g|Wxzm~am`). Applying a single-byte **`XOR 0x08`** transform to Field 3 cleanly decodes standard **Emscripten WebAssembly / WASI** runtime imports and exports:
- `wasi_snapshot_preview1`
- `emscripten_notify_memory_growth`
- `__wasm_apply_data_relocs`
- `__wasi_proc_exit`
- `_initialize`, `entry`, `sub_10002`
- `malloc`, `calloc`, `realloc`, `dlfree`, `memset`

This provides direct binary proof that MetaSec downloads remotely compiled WASI/WASM modules onto the device and executes them inside `libmetasec_ov.so`'s embedded `navi_vm`.

#### Cross-App Hardware Identity Sync Proof (TikTok ↔ CapCut)
- In both `/data/user/0/com.zhiliaoapp.musically/files/.msdata/mssdk/ov/` and `/data/user/0/com.lemon.lvoverseas/files/.msdata/mssdk/ov/`, the encrypted state blob **`.mss_9b8ed9956d7e60469912dd239a0251f93cd1e80d`** (`630 B`, entropy `7.683`) has the **exact same SHA-256 prefix (`14ec8073d025a170`) across both apps**.
- Android Keystore (`persistent.sqlite`) audit proves both TikTok (UID `10355`) and CapCut (UID `10325`) hold active Keystore alias **`HEF_TPK`** (plus CapCut `SecCache`).

---

### 2.3 OpenAI ChatGPT (`com.openai.chatgpt`) — 3-Layer Stack

**Classification:** Hybrid Attestation (Sentinel + DPoP) + Live OTA QuickJS Bytecode (Valdi) + Bundled Native RASP (`libpersonaintegrity.so`)  
**Live Status on Device:** Layers A & B **ACTIVE** (`2026-12-26`); Layer C **BUNDLED / KYC-GATED** (no active Persona session artifacts observed)

OpenAI ChatGPT Android does **not** ship a Claude-style hidden `tables.bin` scanner, but static + runtime inspection revealed three distinct high-privilege integrity and dynamic execution layers:

#### Layer A — OpenAI Sentinel, Proof-of-Work & Hardware DPoP (ACTIVE)
- **Server Endpoints:** `/backend-api/sentinel/chat-requirements` (`Lcd0;->invokeSuspend`, `Lcom/openai/valdi/integrity/b;->a`) and `sentinel/heartbeat` (`Lt8q;->invokeSuspend`).
- **Headers & Telemetry:** `OpenAI-Sentinel-Chat-Requirements-Token`, `X-Sentinel-Payload`, `OAI-Device-Id`, `OAI-Client-Type`, `OAI-Package-Name`, fallback tag `oai-android-play-integrity-token-failed`, plus `proof_of_work_start_time` / `proof_of_work_end_time` and `ChatgptAdSentinelPayload`.
- **Hardware Keystore Proof:** Android Keystore (`persistent.sqlite`, UID `10321`) holds an active hardware-backed DPoP keypair (`openai.login.dpop.<redacted-uuid>`, `state=1`) signing `dpop+jwt` requests.

#### Layer B — Live Server-Pushed OTA JavaScript Bytecode (Valdi QuickJS — ACTIVE)
- **Native Engine:** `lib/arm64-v8a/libopenai_xplat_export.so` (`9,388,104 B`, SHA-256 `73c763398d9d92f2d83e907e399d5194ec40c1826c7fd39eac256a71a85b9b6c`) embeds Snap's open-source **Valdi** QuickJS runtime (`Java_com_snapchat_client_valdi_1core_JSRuntime_*`) plus `Java_com_openai_valdi_moduleupdates_ModuleUpdatesBootstrap_create`.
- **Live OTA Delivery Proof:** `shared_prefs/valdi_dynamic_delivery_endpoint_policies.xml` and `valdi_dynamic_delivery.xml` show active OTA bundle delivery from `https://android.chat.openai.com/public-api/` (policy version **`657`**, verified `package_sha256`: `a4e2ce7af0ed0129bf8be6096dd648ac384314ad8d83d44abae01e7e9246a5a4`).
- **Compiled On-Device Bytecode Cache:** `/data/user/0/com.openai.chatgpt/files/valdi_cache/global/javascript/bytecode.valdiarchive` (**`8,367,820 B`**, updated `2026-12-26T07:17:31Z`).
- **Integrity Bridge:** `Lcom/openai/valdi/integrity/DeviceIntegrityService;` bridges Sentinel directly into this OTA JS runtime. *(Objective note: Valdi's primary role is cross-platform UI/feature OTA delivery rather than covert surveillance, but architecturally it executes remotely updated bytecode on-device.)*

#### Layer C — Native RASP + Custom Double-Ratchet Telemetry (`libpersonaintegrity.so` — Bundled / KYC-Gated)
Inside `split_config.arm64_v8a.apk`, ChatGPT bundles Persona's identity/age verification SDK (`com.withpersona.sdk2`), which includes a standalone native RASP shared library:
- **Binary:** `lib/arm64-v8a/libpersonaintegrity.so` (`469,640 B`, SHA-256 `8f2e99b02da2fbe7b1de5ec96bac94c81e3a484656765dfb48c180f7fbf14894`).
- **Exported RASP & Continuous Detection APIs:**
  - `persona_rasp_abi_version`, `persona_rasp_activation_profile`, `persona_rasp_transaction_create/run/reconcile/cancel/destroy`
  - `Java_com_persona_integrity_internal_NativeProbe_nativeStartContinuousDetection`
  - `Java_com_persona_integrity_internal_NativeProbe_nativeStartNativeClassTrigger`
  - `Java_com_persona_integrity_internal_NativeProbe_nativeRunDetectionOnce`
  - `Java_com_persona_integrity_internal_NativeTransactionProbe_nativeRunProtectedTransaction`
  - `Java_com_persona_integrity_internal_NativeTransactionProbe_nativeFlushNativeTelemetry`
- **Verified DEX `Lcom/persona/integrity/Signal$Category;` Enum:**
  `ANTIDEBUG`, `ATTESTATION`, `CUSTOM_ROM`, `EMULATOR`, `ERROR`, `HOOK`, `INJECTION`, `ROOT`, `VIRTUALIZATION`.
- **Direct `/proc` & Linux Namespace Inspection:** Reads `/proc/self/attr/current` (SELinux domain), `/proc/self/ns/{mnt,pid,pid_for_children,user,cgroup}`, `/proc/self/fd`, `/proc/self/task`, `/proc/self/auxv`, `/proc/self/stat`, `/proc/self/cmdline`, `/proc/self/exe`.
- **Standalone Encrypted Transport Bypassing Java/OkHttp:** Embeds its own **`mbedTLS 1.3`** stack and custom double-ratchet protocol **`PNR1persona-egm8/v1`** (`persona-egm8/v1 handshake`, `c2s`, `ratchet-ck`, `ratchet-key`, `ratchet-salt`, `ratchet-seed`; headers `X-Persona-Channel-Id`, `X-Persona-Channel-Protocol: 1`, `X-Persona-Open-Id`, `X-Persona-Transaction-Id`, `X-Persona-Batch-Ordinal`; hardware attestation `attestationChainDer`).

---

### 2.4 Anthropic Claude (`com.anthropic.claude` v1.261214.19 — "Umber Finch" Baseline)

**Classification:** Pre-Bundled Encrypted Payload + Server-Triggered Embedded JS-Like Bytecode VM  
**Live Status on Device:** **DORMANT & CONTAINED** (`disabled-user`, `enabled=3`)

Full bytecode disassembly, 5 dormancy proofs, and GrowthBook flag audit are documented in the companion repository: [`JamberTechOfficial/umber-finch-android-forensics`](https://github.com/JamberTechOfficial/umber-finch-android-forensics).
- `assets/tables.bin` (`59,190 B`, `STORED`, entropy `7.996802`, SHA-256 `002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f`)
- Decrypted via `Lh32/ch;->G` (`AES/GCM/NoPadding`) with server key from `organizations/{organization}/device_check_token` / `anthropic-sync` header under GrowthBook flags `android_mossy_pebble` / `android_tawny_lichen`.
- Executed in 70-class `Lh32/*` VM (`139` aligned APIs, Keystore `sync_2`, verified client guardrails `Ld73/b3` path denylist + `Lh32/c8`/`Lh32/cd` SHA-256 allowlist).

---

## 3. Tier 2 — Standard Attestation, Anti-Bot & On-Device ML Runtimes

These packages contain integrity or safety components that are **not** covert server-pushed VMs and are categorized separately for technical accuracy:

| Package / Binary | Observed Mechanism | Forensic Verification |
|---|---|---|
| `com.google.android.safetycore` | `libtartarus_core.so` (`13.6 MB`) | Verified LiteRT/TFLite/MediaPipe on-device `ImageClassifierGraph` & `TextClassifierGraph` (Hades/Tartarus client safety classifier), paired with `hades_persephone_risk` in GMS DroidGuard. |
| `com.google.android.apps.bard` + `com.google.android.googlequicksearchbox` | Gemini launcher + Google App | `bard` is a thin wrapper (`1 .so`). Core Gemini runs in Google App and delegates device integrity to GMS DroidGuard. `googleapp_sentinel_events.db` was inspected and verified as `com.google.android.libraries.search.trust.logging.ComplianceEventEntity` (local compliance event counter, **not** a VM). |
| `com.suno.android` | `device_attestation/nonce` + Play Integrity + hCaptcha | Standard `StandardIntegrityManager` + `com.hcaptcha.sdk`; Keystore alias `suno_user_prefs_key`. |
| `com.adobe.spark.post` | Arkose Labs + reCAPTCHA + Branch | `adobe-api.arkoselabs.com`, `www.recaptcha.net`. Verified `classes5.dex` `InMemoryDexClassLoader` belongs to **Facebook Audience Network SDK** (`com.facebook.ads.internal.dynamicloading`), not a hidden Adobe VM. |
| `com.canva.editor` & `com.google.android.apps.labs.whisk` | Play Integrity | Standard `StandardIntegrityManager`; Whisk holds Keystore alias `recck`. |
| OpenAI Codex CLI (`codex-linux-arm64`, `309 MB`) | Rust CLI binary | Standard `AttestationService` (MCP/realtime) + OpenTelemetry + `/etc/machine-id`; no encrypted VM blob. |
| Antigravity CLI (`agy`, `288 MB`) | Go CLI binary | Standard Google Clearcut (`machine_id`, `turnstile_token` for verification); no encrypted VM blob. |

---

## 4. Tier 3 — Verified Clean & Benign False Positives

Every initial heuristic hit was manually inspected to eliminate false alarms:
- **`notion.id` (7 `.wasm` modules):** All 7 binaries verified benign — Skia/PDF renderers, Rust Mermaid/math helpers, SQLite WASM, and Office DOCX/XLSX parsers.
- **`com.samsung.android.bixby.agent` (`cache/Generated_-1791377945.jar`):** Inspected inner `classes.dex` — verified standard dynamic AIDL proxy (`Lcom/samsung/android/app/usage/IUsageStatsWatcher$Stub_1_Proxy;`).
- **`com.samsung.android.smartsuggestions` & `com.samsung.android.rubin.app` (40 high-entropy assets):** All verified standard 7-Zip (`377abcaf271c`) localized language packs (`assets/localeapks_zipped/*.7z`).
- **`com.microsoft.designer` & `com.speechma.app`:** Clean (only standard MSAL `AdalKey` in Designer Keystore).
- **`com.google.android.as`, `com.google.android.as.oss`, `com.samsung.android.visionintelligence`:** Clean.
- **8 Chrome WebAPKs (`org.chromium.webapk.*`):** Parsed binary AXML manifests — no hidden third-party AI PWAs present.

---

## 5. Android Keystore (`persistent.sqlite`) Audit Summary (Redacted)

| Package | UID | Observed Keystore Alias(es) | Purpose |
|---|---:|---|---|
| `com.google.android.gms` | `10233` | 353 keys (incl. `mobstore_encrypt`, `auth_account:*`, Play/Pay keys) | System Google services & attestation |
| `com.openai.chatgpt` | `10321` | `openai.login.dpop.<redacted-uuid>` | Hardware-backed DPoP JWT request signing |
| `com.lemon.lvoverseas` | `10325` | `HEF_TPK`, `SecCache` | ByteDance MetaSec / secure cache |
| `com.zhiliaoapp.musically` | `10355` | `HEF_TPK`, `KEY_LOGIN_METHOD_2`, `ONE_TAP_LOGIN_TOKEN_PROVIDER_KEY` | ByteDance MetaSec + login tokens |
| `com.suno.android` | `10344` | `suno_user_prefs_key` | Local preferences encryption |
| `com.microsoft.designer` | `10365` | `AdalKey` | Standard Microsoft MSAL token cache |
| `com.google.android.apps.labs.whisk` | `10424` | `recck` | App credential/cache encryption |
| `com.anthropic.claude` | `10426` | *(0 keys — `sync_2` never created)* | Confirms Umber Finch dormancy |
| `com.adobe.spark.post` | `10443` | `_androidx_security_master_key_` | Standard Jetpack EncryptedSharedPreferences |

---

## 6. Reproducibility & Verification

Researchers can run [`scripts/scan_android_ai_vms.py`](./scripts/scan_android_ai_vms.py) in read-only mode against any APK or rooted Android device to independently verify all signatures documented above. All machine-readable evidence is archived in [`evidence/multi_ai_evidence_sanitized.json`](./evidence/multi_ai_evidence_sanitized.json).
