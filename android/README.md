# IonStack-HW Android app (NOH-AN01-192)

One-tap root orchestration for the Huawei Mate 40 Pro (kernel 5.10.43,
HarmonyOS 4), packaging the CVE-2026-43499 exploit built by this repo.
Package name matches LSPrivilege (`org.lsposed.lsprivilege`).

## How it runs (no Shizuku, no shell connection)

The app runs the exploit **in its own untrusted_app process**, LSPrivilege
app-mode style:

- Before the exploit lands it only touches userspace (futex PI race,
  socketpair spray) and `/dev/ashmem` — all allowed for untrusted_app.
- The exploit's `pr_*` macros are unbuffered on stdout, so the app parses
  the KASLR base and the fake-policydb pointer straight from the child's
  stdout. No hand-copied addresses.
- Once the hvc3 permissive redirect lands, the borrowed policy covers
  every domain, so the app can drive the exploit's root channel files
  (`kwant`/`root_cmd` under `/data/local/tmp`) for sig_enforce, insmod,
  and the ksud late-load.
- `su_priv` (reboot-magic shim) is intentionally not used: the app's
  seccomp filter blocks `reboot(2)`. Acceptance goes through the
  root_cmd channel instead.

## Build

```sh
# 1) Build the exploit (repo root)
make PROJECT=NOH-AN01-192

# 2) Build the APK (android/)
cd android
./gradlew assembleDebug
# → app/build/outputs/apk/debug/app-debug.apk
```

The `prepareDeviceAssets` task copies `build/NOH-AN01-192/bin/cve-2026-43499`
into the APK assets as `cve.so`; it fails with a readable message when the
Makefile products are missing.

## Install & use

```sh
adb install app/build/outputs/apk/debug/app-debug.apk

# External artifacts (KernelSU module + ksud) — drop once:
adb shell mkdir -p /sdcard/Android/data/org.lsposed.lsprivilege/files/IonRoot
adb push vendor_fs_notify.ko /sdcard/Android/data/org.lsposed.lsprivilege/files/IonRoot/
adb push libksud.so        /sdcard/Android/data/org.lsposed.lsprivilege/files/IonRoot/

# Then open the app and tap Run.
```

The import dir is the app's own external-files dir, so **no storage
permission** is required. The module/ksud are not bundled into the APK on
purpose: drop in new builds (Run18, Run19, ...) without rebuilding the app.

## Exit codes

| code | meaning |
|---|---|
| 0 | root delivered / module already loaded |
| 1 | generic failure (see log) |
| 2 | this boot is poisoned — reboot before retrying |
| 3 | slide harvest exhausted — reboot and try another boot |
| 4 | exploit failed |
| 5 | root runner channel timed out |
| 6 | insmod failed |
| 7 | missing artifacts (see imports row) |
| 8 | unsupported kernel |
