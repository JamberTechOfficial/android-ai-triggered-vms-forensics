# Independent Third-Party Verification Links (VirusTotal, APK Archives & Zenodo)

To maintain strict copyright compliance and researcher privacy, no raw proprietary binaries or per-device dynamic caches are redistributed on GitHub. Use the SHA-256 verification links and package citations below to verify public APK artifacts independently.

## 1. Public Play Store Binary Permalinks (VirusTotal SHA-256 Lookups)

> **Privacy Rule:** Only **public, uniform APK-shipped binaries** (identical for every Play Store user) should ever be queried or submitted on public threat-intelligence portals. **Never** submit per-device dynamic caches (`dg.db`, `the.apk`, `.dy/tasks/*.t`, `bytecode.valdiarchive`) to public portals because server-pushed artifacts can contain device-specific identifiers.

| Public APK Artifact | Package | Size | SHA-256 | VirusTotal Lookup |
|---|---|---:|---|---|
| `assets/tables.bin` | `com.anthropic.claude` (v1.261214.19) | `59,190 B` | `002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f` | [VirusTotal SHA-256](https://www.virustotal.com/gui/file/002125268202d3d78b7336ad40b2a99dcca2b5818bdbe6eb54cb157f2203407f) |
| `lib/arm64-v8a/libpersonaintegrity.so` | `com.openai.chatgpt` (arm64 split) | `469,640 B` | `8f2e99b02da2fbe7b1de5ec96bac94c81e3a484656765dfb48c180f7fbf14894` | [VirusTotal SHA-256](https://www.virustotal.com/gui/file/8f2e99b02da2fbe7b1de5ec96bac94c81e3a484656765dfb48c180f7fbf14894) |
| `lib/arm64-v8a/libopenai_xplat_export.so` | `com.openai.chatgpt` (arm64 split) | `9,388,104 B` | `73c763398d9d92f2d83e907e399d5194ec40c1826c7fd39eac256a71a85b9b6c` | [VirusTotal SHA-256](https://www.virustotal.com/gui/file/73c763398d9d92f2d83e907e399d5194ec40c1826c7fd39eac256a71a85b9b6c) |
| `lib/arm64-v8a/libmetasec_ov.so` | `com.zhiliaoapp.musically` (TikTok) | `1,832,712 B` | `eb658e11bda2c6e94555ab1cc852bd874ff2aa566975d7fcfc32072dfd8fa59a` | [VirusTotal SHA-256](https://www.virustotal.com/gui/file/eb658e11bda2c6e94555ab1cc852bd874ff2aa566975d7fcfc32072dfd8fa59a) |

## 2. Official APK Archives (APKMirror / AndroZoo / Google Play)
Independent researchers can obtain unmodified official APKs directly via Google Play, APKMirror, or academic AndroZoo datasets and reproduce every finding using [`REPRODUCE.md`](../REPRODUCE.md) and [`scripts/scan_android_ai_vms.py`](../scripts/scan_android_ai_vms.py):
- `com.openai.chatgpt` (`versionCode: 2634921`)
- `com.anthropic.claude` (`versionCode: 26121419`)
- `com.zhiliaoapp.musically` (`versionCode: 2024800070`)
- `com.lemon.lvoverseas` (`versionCode: 20801600`)
- `com.google.android.gms` (`versionCode: 265031029`)

## 3. Permanent Academic Archive (CERN / Zenodo DOI)
- **Version DOI (`v1.2.0`):** [`10.5281/zenodo.25800986`](https://doi.org/10.5281/zenodo.25800986) ([Zenodo Record](https://zenodo.org/records/25800986))
- **Concept DOI (All Versions):** [`10.5281/zenodo.25800985`](https://doi.org/10.5281/zenodo.25800985)
- **Companion Part 1 DOI:** [`10.5281/zenodo.25800982`](https://doi.org/10.5281/zenodo.25800982)
- **Citation Metadata:** [`CITATION.cff`](../CITATION.cff) & [`.zenodo.json`](../.zenodo.json) (reports, sanitized JSON, symbol tables, and scanner scripts — zero proprietary binaries).
