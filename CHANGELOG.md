# AlwaysStrong changelog

## v1.0.14

**Expanded keybox info in the WebUI: certificate validity, recipient/issuer, algorithms and attestation details.**

- **Certificate details.** The "Сведения о keybox" card now lists every certificate chain from `keybox.xml` and `keybox_strongbox.xml` (grouped by key algorithm, duplicate shared certificates shown once): who it was issued to (Subject) and by whom (Issuer), serial number, validity dates with remaining days (or expired / not yet valid), signature algorithm, public key type and size/curve, and the CA flag.
- **Attestation details.** If a certificate carries the Android KeyDescription extension (`1.3.6.1.4.1.11129.2.1.17`), the card shows its attestation security level (Software/TEE/StrongBox), KeyMint/Keymaster version and attestation version. Certificates carrying RKP `provisioningInfo` are marked.
- **Validity warnings.** Expired certificates, certificates expiring within 30 days, and not-yet-valid certificates produce warnings in the same card and count in the warning badge.
- `keybox_diag.sh` now emits `KEY <file> <algorithm>` lines and tags each `CERT` with its key algorithm; private keys are still never read/printed. Decoding is local in the WebUI.

## v1.0.13

**Fix: Keybox diagnostics now load reliably and show the provisioning data directly from the keybox.**

- **Direct certificate decoding.** The WebUI's "Keybox provisioning info" card no longer depends on catching a one-time engine log line inside the last 6000 lines of logcat (which had usually scrolled away on a busy device, leaving the card empty). New `keybox_diag.sh` extracts only the `<Certificate>` elements (never private keys) and the WebUI decodes the X.509 RKP `provisioningInfo` extension (`1.3.6.1.4.1.11129.2.1.30`, DER + CBOR) itself, showing the 30-day certificate count, manufacturer, boot/build verdicts, build fingerprint, verified boot hash and attested entity.
- **Reliable Refresh.** Tapping Refresh always starts a fresh read (even if an earlier read is still running), shows a loading state, has a 12-second client timeout and confirms completion with a toast. Engine policy falls back to the live `strongbox_force_broken` state if its boot-time log line is gone.
- **Engine log + local warnings.** The helper reads the full tag-filtered TEESimulator log buffer (not a global tail window) with a timeout, and the WebUI also derives the cross-device, high-issuance and non-APPROVED boot-verdict warnings locally from the decoded provisioningInfo when those log lines are missing. Shared-strongbox and parse-error warnings still come from the engine log.
- **Clearer states.** If the keybox has no RKP provisioningInfo extension (ordinary/factory keybox), the card says so explicitly, while still showing file sizes, live StrongBox policy and any warnings. Russian/Turkish/English strings updated.
- `collect_logs.sh` uses the same helper (without certificate blobs) for its StrongBox / RKP section.

## v1.0.12

**Engine v6.0.1-375 + installer/Play-stack hardening and optional status notifications.**

- **Bundled engine bumped to TEESimulator-RS v6.0.1-375.** Selective port of Evokerr/AlwaysStrong's engine patch: PKCS#8 keybox keys (public key taken from the entry's attestation certificate) and no caching of empty keybox parses; crypto audit for AES-GCM tag/nonce, HMAC MAC length, RSA block-mode normalization to ECB, explicit digest/MGF errors instead of SHA-256 fallbacks, and `AEADBadTagException` mapped to `VERIFICATION_FAILED`; `RSA_OAEP_MGF_DIGEST` emitted in generateKey authorizations with SHA-1 default when omitted; `clearNamespaceKeys` also drops cached TEE responses/patched chains and `generateKey` drops the old cache only after the replacement exists; guarded `USAGE_COUNT_LIMIT`; serialized persistence with `0600` key files and fsync before atomic rename; APEX VINTF fragments, AIDL KeyMint HAL without `<version>` treated as v1, SDK 37 (Android 17 / KeyMint 5.0) version mappings, unknown EC curve tolerance.
- **`as_killpi` Play-stack recycling.** Replaces bare `killall`/`am force-stop`: Play Store gets `am force-stop` (clears `:background`/`:quick_launch` children), GMS gets `am kill` (reaches the isolated DroidGuard sandbox without force-stop's dependency cascade that kills the root manager app), and `killall -9` remains as a fallback for ROMs where the `am` binder call fails. Used by Action, hourly keybox refresh, fingerprint import, spoof re-apply and uninstall.
- **Installer resilience.** `install_file` unlinks before unzip (avoids `ETXTBSY` when overwriting a running binary on in-place upgrade), `mkdirp` creates directories component-by-component (works around busybox `mkdir -p /` failure in broken KernelSU-Next sandboxes), and helper extraction failures for `aswatcher`/`asfetch` warn instead of aborting the whole install. Imported fingerprints persist as `custom.pif.prop` and are restored automatically after a module reinstall.
- **Opt-in status notifications.** New WebUI toggle Advanced → "Status notification" (`status_notify`, default off). Turning it on posts one notification immediately via the new `status_fetch.sh notify` mode; hourly checks post only when the status changes (manual Action posts each check). Notifications run as shell uid 2000 and reuse one self-replacing tag, and work even when the description status prefix is off.
- **Detector target apps.** Known attestation/root detector packages are included in `target.txt` whenever installed, regardless of Auto targeting; they default to generate mode (`!`) except Duck Detector, which stays auto. Explicit per-app modes still win.
- **Faster fingerprint import.** Config/state updates batch through `as_set_multi`/`st_set_multi` and "OK" is reported before recycling Play Integrity.
- `build.sh` pins `hexcsl/TEESimulator-RS` release `v6.0.1-375` (`TEESimulator-RS-v6.0.1-375-Release-NoEnhanced.zip`).

## v1.0.11

**WebUI: StrongBox switch and keybox diagnostics.** The new engine features are now visible and controllable from the module WebUI, not only logcat/shell:

- **StrongBox switch.** New row "Present StrongBox as broken" toggles `/data/adb/tricky_store/strongbox_force_broken` live (`touch` / `rm -f`); the engine FileObserver applies it without a reboot. State is read from the marker file and persisted by the file itself.
- **Keybox provisioning info and warnings.** New expandable "Keybox provisioning info" card lists `keybox.xml` and `keybox_strongbox.xml` presence/size, the engine's decoded RKP `provisioningInfo` fields (30-day certificate count, manufacturer, boot/build verdict, build fingerprint, verified boot hash, attested entity), engine policy lines (`StrongBox policy`, `RkpOnly`), and every keybox/StrongBox warning (wrong device identity, high issuance count, NOT_APPROVED, shared StrongBox keybox). Warning count is shown as a badge; the panel has a Refresh button and parses `logcat -d` tail live.
- **Diagnostic bundle.** `collect_logs.sh` now includes StrongBox policy marker/keybox state, `rkp_only_original.txt`, and the same TEESimulator provisioning/warning log lines.
- Russian translations added for the new UI strings.

**中文** — WebUI 新增 StrongBox 开关与 keybox 诊断面板；诊断包同时收录 StrongBox 策略与 RKP provisioning 警告日志。

## v1.0.10

**Attestation hardening from upstream canary-77 + strongbox-keybox.** The bundled engine is now source-built TEESimulator-RS v6.0.1-373, porting the useful pieces we found in JingMatrix/TEESimulator `dev` and `strongbox-keybox` (without touching the broken real TEE RKP):

- **RKP keybox `provisioningInfo` support.** The engine decodes OID 1.3.6.1.4.1.11129.2.1.30, logs the documented 30-day certificate issuance count, manufacturer, boot verdict, fingerprint and boot hash, warns when the keybox was provisioned for another device, high issuance count (abuse signal) or non-APPROVED state, and uses the keybox's verified-boot hash in the Root of Trust when it states one.
- **StrongBox level isolation.** New optional `/data/adb/tricky_store/keybox_strongbox.xml` signs StrongBox-level keys with their own batch key; without it a one-time warning flags the shared TEE keybox contradiction. A new `strongbox_force_broken` marker (create it, e.g. `su -c 'touch /data/adb/tricky_store/strongbox_force_broken'`) presents StrongBox as unavailable to target apps (`HARDWARE_TYPE_UNAVAILABLE`, existing StrongBox keys read back as missing) so they fall back to TEE; remove the file to restore. Other apps keep the real StrongBox.
- **StrongBox version ceiling.** Attestation and KeyMint versions resolve per VINTF HAL instance: StrongBox now reads the `strongbox` instance instead of reusing the TEE/default version ceiling.
- **RKP-only property cleanup.** Deletes `remote_provisioning.tee.rkp_only` and `remote_provisioning.strongbox.rkp_only` while active and re-checks every 30s (OnePlus Android 16 vendor props re-assert them); original values are recorded in `rkp_only_original.txt`. A reboot without the module restores vendor defaults.

- `build.sh` pins `hexcsl/TEESimulator-RS` release `v6.0.1-373` (`TEESimulator-RS-v6.0.1-373-Release-NoEnhanced.zip`).
- Still includes the software-key StrongBox op-window fix (v1.0.8) and `canAttestDeviceIds` fix (v1.0.9).

## v1.0.9

**Device-ID capability fix.** The bundled engine is now source-built TEESimulator-RS v6.0.1-371, which includes the `canAttestDeviceIds` port from Enginex0: when the real TEE cannot attest device IDs/properties (including a dead TEE), `generateKey` returns `CANNOT_ATTEST_IDS` instead of forging that capability. This removes the over-capability tell that can leave Play Integrity at `MEETS_BASIC_INTEGRITY` even with a valid keybox and fingerprint.

- `build.sh` pins `hexcsl/TEESimulator-RS` release `v6.0.1-371` (`TEESimulator-RS-v6.0.1-371-Release-NoEnhanced.zip`).
- Still includes the software-key StrongBox op-window fix from v1.0.8.

## v1.0.8

**Source-built engine.** The attestation engine is no longer a vendored, pre-patched zip. TEESimulator-RS v6.0.1-369 is built by this repository's engine workflow from the source fix on `main`, then consumed as a normal release.

- **Fix:** `KeyMintSecurityLevelInterceptor` no longer applies the synthetic four-operation StrongBox window to software keys minted by the in-process TA. Those are not hardware operations, and active software operations are already bounded by `pruneOpsForUid()`. This removes the `KeyStoreException -29/-31 TOO_MANY_OPERATIONS` failure that left React Native keychain apps (e.g. Цифра Банк) stuck on their splash screen.
- Removed the `engine/` directory with the previously vendored binary zip; `build.sh` now downloads `TEESimulator-RS-v6.0.1-369-Release-NoEnhanced.zip` from `hexcsl/TEESimulator-RS`.
- Update manifests continue to point at this fork.

## v1.0.7

**Engine patch** — the bundled TEESimulator-RS v6.0.1-367 engine is now the locally patched build. `KeyMintSecurityLevelInterceptor.trackAndEnforceOpLimit()` returns `null`, which disables the synthetic StrongBox 4-operation limiter. This fixes apps that perform more than four StrongBox operations at startup — notably `react-native-keychain` based banking apps such as Цифра Банк, which were hanging on their splash screen with `KeyStoreException -29 ... TOO_MANY_OPERATIONS`.

- The patched engine is vendored at `engine/TEESimulator-RS-v6.0.1-367-Release-NoEnhanced-patched.zip`; `build.sh` uses it by default (`--tee-file` still overrides) and the CI packages it into all three lines.
- The update manifests and `module.prop` now point at this fork (`hexcsl/TEESimulator-RS`) so installed modules do not pull the unpatched upstream build.

**中文** — 本版内置的 TEESimulator-RS v6.0.1-367 引擎已替换为本地补丁版：`trackAndEnforceOpLimit()` 直接返回 `null`，关闭合成的 StrongBox 4 次操作限制，修复 react-native-keychain 类银行应用（如 Цифра Банк）启动时 `TOO_MANY_OPERATIONS` 卡在启动页的问题。

## v1.0.6

**Fork build** — repacked around the `MashiroSann/TEESimulator-RS` engine; every script, automation loop and the WebUI still come from AlwaysStrong.

- **New attestation engine pin.** TEESimulator-RS v6.0.1-367 (Release / NoEnhanced core, arm64-v8a): the fixes since v6.0.1-307 are in, without the standalone TEESimulator-RS WebUI or its automation daemon — AlwaysStrong owns keybox refresh, fingerprint refresh, target list, props and the panel.
- **One UI only.** The module ships AlwaysStrong's `webroot`; the TEESimulator-RS WebUI is not packaged, so there is no second panel to open or keep in sync.
- **Built by GitHub Actions.** The `alwaysstrong` branch builds all three lines (default / `-inject` / `-nopif`) on every push, and tags `v1.*` publish a release.

**中文** — 本版改用 `MashiroSann/TEESimulator-RS` 引擎重新打包，脚本、自动化与 WebUI 全部沿用 AlwaysStrong。

- **引擎更新至 TEESimulator-RS v6.0.1-367**（Release / NoEnhanced 核心，arm64-v8a）：包含自 v6.0.1-307 以来的修复，但不含独立的 TEESimulator-RS WebUI 与其自动化后端——keybox 刷新、指纹刷新、目标列表、属性伪装与面板统一由 AlwaysStrong 负责。
- **只保留一套 UI**：模块内置 AlwaysStrong 的 `webroot`，不再打包 TEESimulator-RS 的 WebUI，避免两个面板并存。
- **由 GitHub Actions 构建**：`alwaysstrong` 分支每次推送构建三条产品线（默认 / `-inject` / `-nopif`），`v1.*` 标签发布 Release。

## v1.0.5

**New**
- **New WebUI design.** The whole panel is redrawn, with an Advanced tab, a theme picker (System / Light / Dark) and a native file picker that sorts, filters to `.xml` and remembers the last folder.
- **Beta fingerprint picker.** Advanced lists Google's current Pixel beta/canary fingerprints; the ones that still pass STRONG (the Pixel 6 series) are badged and sorted to the top.
- **Import your own fingerprint.** Drop a `pif.json` / `pif.prop` to use it as the active fingerprint; the WebUI shows its device name with a button to revert to automatic.
- **"Get security patch" button.** Fills the System / Vendor / Boot patch fields from the active fingerprint's own date.
- **Widevine L1 restore (opt-in).** Advanced action to restore Widevine L1 on Qualcomm devices that lost it.
- **DenyList hides root from the Play stack (Magisk).** The Google Play processes are added to the DenyList at boot so a hider scrubs the module's mounts out of them (entries only, Enforce is never touched).
- **15 languages, fully translated.** Every screen is covered in all 15 languages, not just English and Turkish.

**Changed**
- **The attested security patch follows the fingerprint.** It is written verbatim to system / vendor / boot instead of the current month, with per-partition manual overrides.
- **Automatic and manual fingerprint are mutually exclusive.** Turning Fingerprint on drops a picked or imported one; picking or importing one turns it off.
- **Faster Action on a manual tap.** The cosmetic pauses between steps are trimmed; the bounded network work is unchanged.
- **One config directory.** Every setting lives in one `key=value` file under `alwaysstrong/`, written out in full on install, boot and reset; old marker files are imported and cleared.
- **Faster WebUI.** The first screen loads in one root call and paints its last state instantly, and old WebViews / odd DPIs render correctly (plain `rgba`, font boosting off, long labels wrap).

**Fixes**
- **TEESimulator reaches STRONG on an unlocked bootloader.** The adapter writes the `overrides.json` root of trust (Verified + locked, non-zero boot key, resolved VBMeta digest) on every config push.
- **The panel no longer freezes on a setting change.** Picking or importing a fingerprint, flipping a spoof flag or the patch toggle now runs its work in the background; the control updates at once.
- **An imported or beta fingerprint is the one attested.** The patch sync and Action read the engine's active fingerprint before the stale auto-fetch copy, and importing clears the old copy.
- **Action fetches a STRONG-capable fingerprint.** It pulls a Pixel 6-series Canary fingerprint (the identities that still hold STRONG) instead of the newest Pixel; fallbacks are Pixel 6a / 6.
- **Custom target apps survive a reboot.** The builder now reads the WebUI-added packages list, so a hand-added app sticks.
- **Stable vbmeta digest.** `ro.boot.vbmeta.digest` is resolved deterministically instead of ever falling back to a random value.
- **A shorter check interval takes effect at once.** Writing the interval tells the refresh loop to drop its current wait and restart.
- **Target list taps register.** A tap only has to stay within 12 px; the long-press (per-app keybox / mode) is unaffected, and no Copy / Share bar opens over the dialog.
- **Status indicator comes back at once.** Turning it on fetches and stamps the status right away instead of waiting for the next hourly run.
- **Reset to defaults.** One button puts every WebUI setting back to fresh-install state and re-runs Action, keeping your keybox.
- **Action works on newer Magisk Alpha.** It re-executes under the manager's busybox, so the ash-only line no longer kills it under `mksh`, and the Action rows line up again.
- **Honest keybox status.** Action asks the mirror every tap instead of trusting any keybox-looking file.
- **TEESimulator (JingMatrix) reloads on a keybox / target change** instead of waiting for the first hourly tick. Collect logs is richer and every probe is time-bounded so the button cannot hang.

**Upstream**
- PlayIntegrityFork CI #623 (post-v18, Canary-print fixes), PlayIntegrityFix inject-s v4.9 (from v4.7). TEESimulator-RS kept at v6.0.1-307 per the Telegram poll.

**Builds**
- Three release zips: `AlwaysStrong-<ver>.zip` (default / Fork), `-inject.zip`, `-nopif.zip` (Lite). The TrickyStoreOSS and TEESimulator (JingMatrix) engines stay nightly-only, see `docs/ADVANCED.md`.

## v1.0.4

**New**
- **Lite build** (`-nopif`): hardware attestation + auto keybox, no bundled fingerprint spoof — for setups where the bundled PlayIntegrityFork conflicts with Google Play Services. Drives your own PlayIntegrityFork / Fix if you have one.
- **WebUI Advanced tab**: import your own fingerprint (`pif.json` / `pif.prop`), toggle any spoof flag by name, add custom target packages, select all / unselect unnecessary.
- **Zero-touch first boot**: the first boot after install runs the Action by itself, so a fresh install lands `STRONG` without opening the module.
- Upstream releases now auto-publish (PlayIntegrityFork / PlayIntegrityFix / TEESimulator-RS bumps become a release on their own).

**Fixes**
- **Action no longer gets stuck on a black screen.** Every network step is bounded and falls back to the next downloader; limits are progress-based, so slow networks are never cut off. The native fetcher prefers IPv4 and retries over the other address family when a connection stalls.
- Custom ROMs: ROM version no longer shows "unknown", the LineageOS fast-charging toggle is back, and the security patch follows OTAs again (the aggressive hides are opt-in in the Advanced tab).
- Uninstalling a Lite build no longer removes your own PlayIntegrityFork / Fix.
- The system security-patch date follows the attested patch again (as in v1.0.3), so attestation checkers no longer report "OS patch differs". It never moves the date backwards, and a new **Advanced → Spoof security patch** toggle turns it off.

**Upstream**
- PlayIntegrityFork v18, TEESimulator-RS v6.0.1-307.

**Builds**
- Releases ship three zips: `AlwaysStrong-<ver>.zip` (default), `-inject.zip`, `-nopif.zip` (Lite). The TrickyStoreOSS / TEESimulator (JingMatrix) engines are nightly-only — see `docs/ADVANCED.md`.

## v1.0.3

- Added a second build, `-inject`, running on PlayIntegrityFix inject-s. A lot of you asked for it. Try it if the default doesn't reach STRONG on your device.
- Per-app keybox: assign a different keybox to specific apps from the WebUI, instead of one keybox for everything. Import your own keybox files, pick which app gets which, and the rest keep using the default — handy when one app needs a separate key.
- Collect logs button in the WebUI (also `sh action.sh logs`) that saves a diagnostic report to `/sdcard` for issue reports.
- Updated TEESimulator-RS to v6.0.1-307.
- Bug fixes.

## v1.0.2

New keybox mirror, a far more reliable fetcher, a custom-keybox file picker in the WebUI, strong-integrity fixes, and a faster, steadier Action.

**Strong integrity**
- **The fingerprint reaches PlayIntegrityFork.** PIF's zygisk reads `custom.pif.prop` from the module dir; every fetch path — native, autopif4, and the shipped fallback — now runs `migrate.sh` to produce that file and enforces the STRONG spoof settings (`spoofProvider=0`, `spoofVendingFinger=1`), so STRONG holds with a valid keybox (3 green).
- **Strong survives the hourly refresh.** The hourly fingerprint refresh regenerated `custom.pif.prop` but skipped re-applying the STRONG spoof settings, so ~1 h after boot the fingerprint silently reverted to a weak config (`spoofProvider=1`, `spoofVendingFinger=0`) and STRONG dropped even though the WebUI still showed 3 green. The native fetch now enforces the STRONG settings itself, and the hourly loop re-enforces them, so every refresh stays strong.
- **Faster fingerprint.** The fast native crawl (~10s) is primary; autopif4 — whose crawl stalls up to ~1 min on some devices — is the fallback.

**ROM spoof**
- The disable list now matches PlayIntegrityFork's current engines (adds `persist.sys.pp.*`, plus AOSPA / PixelOS / Afterlife detection). Uninstalling AlwaysStrong now restores the ROM's own spoof engines — the persist props it set are cleared on uninstall (only if still unchanged), so removing the module frees PixelProps / pihooks / entryhooks again.

**Keybox & status**
- Moved to the new mirror: keybox from `http://evoker.qzz.io/key`, status from `/status`.
- The WebUI status now shows which keybox is in use (e.g. `evokerrkey27`) alongside the health.

**Custom keybox (WebUI)**
- New "Custom keybox" toggle — use your own keybox instead of the auto one.
- Built-in file manager to pick a keybox from storage: breadcrumb path, folder navigation, file size + date, and sort (name / newest / oldest).
- While custom keybox is on, the module stops auto-fetching (Action shows "custom keybox — skip fetch").

**Fingerprint**
- The fingerprint is now fetched by a native crawl of the same Google servers PlayIntegrityFork uses — fast and reliable on devices where autopif4's busybox-wget crawl used to hang. autopif4 is kept as a bounded fallback, and shipped static fingerprints guarantee one always lands.
- The Action never shows a bare "offline": a failed primary is shown once as "trying with fallback", and it drops through quickly (bounded timeouts).

**Fetcher (asfetch)**
- Rewritten to connect IPv4-first — fixes "keybox missing" and stuck downloads on networks that advertise IPv6 in DNS but have no working IPv6 route.
- Handles http + https, redirects, chunked responses, and custom request headers.
- Every download (keybox, status, fingerprint crawl, WebUI) falls back across asfetch → busybox wget → curl → wget, so it works on every device.

**Misc**
- Removed the "recheck in ~1 min" line from the Action output.

## v1.0.1

Hotfix, same upstream as v1.0.0.

- Added a native fetcher (Rust/rustls) so the keybox downloads on every device — busybox's TLS was stalling on the mirror.
- Action button no longer hangs, and it stops force-enabling Magisk's Enforce DenyList.
- Smaller banner / lighter zip.

## v1.0.0

Initial release.

- Bundles TEESimulator-RS v6.0.1-282 (Rust TEE simulator, hardware attestation injection)
- Bundles PlayIntegrityFork v17 (zygisk Build/property spoofing for GMS DroidGuard)
- Installer removes conflicting standalone modules (TrickyStore, PIF, USNF, MHPC, etc.)
- Bootloader / verified-boot prop spoofing in `post-fs-data.sh`
- Late OEM-specific prop spoofing in `service.sh` (Samsung, Realme, OnePlus, Xiaomi, Oppo)
- Action button refreshes fingerprint via `autopif4` and restarts PI processes via `killpi`
- Optional keybox auto-fetch (`keybox_fetch.sh`) — set `KEYBOX_URL` to any raw HTTPS URL
- Daemon classpath renamed to `tee_classes.dex` so PIF zygisk's `classes.dex` lookup doesn't collide
- `build.sh` / `build.ps1` download pinned upstream release ZIPs and repackage — rebuild on any upstream release by bumping the version variables
