package org.lsposed.lsprivilege

/**
 * NOH-AN01-192 (Huawei Mate 40 Pro, kernel 5.10.43, HarmonyOS 4) device
 * profile. Offsets mirror noh192-adapt/probe17.sh in the KernelSU workspace;
 * they are fixed for this build, only the KASLR base and the fake policydb
 * pointer vary per boot.
 *
 * Execution model (mirrors the LSPrivilege app mode): the exploit runs
 * directly in the app's own untrusted_app domain via ProcessBuilder.
 * Everything before the hvc3 permissive redirect is plain userspace
 * (futex PI race, socketpair spray) or goes through /dev/ashmem — all
 * allowed for untrusted_app. Once the exploit lands, the borrowed
 * permissive policy covers EVERY domain, so the app may then touch the
 * root channel files under /data/local/tmp that the exploit hardcodes.
 */
object DeviceProfile {
    /** uname -r prefix this orchestration supports. */
    const val KERNEL_PREFIX = "5.10.43"

    // ── Fixed kernel image offsets (added to the per-boot KASLR base) ──
    // selinux_state lives at BASE + 0x3ebb068; its policy slot is +0x50 and
    // its avc slot is +0x48 (probe17.sh header comment).
    const val OFF_SELINUX_STATE = 0x3ebb068L
    const val OFF_POLICY_SLOT = OFF_SELINUX_STATE + 0x50L // 0x3ebb0b8
    const val OFF_AVC_SLOT = OFF_SELINUX_STATE + 0x48L // 0x3ebb0b0
    const val OFF_AVC_VALUE = 0x3eb9820L
    const val OFF_SIG_ENFORCE = 0x3a94c18L

    // ── Root channel file paths (hardcoded in the exploit; reachable by
    //    the app only AFTER the hvc3 permissive redirect is live) ──
    const val CHAN_DIR = "/data/local/tmp"
    const val KWANT = "$CHAN_DIR/kwant"
    const val KOUT = "$CHAN_DIR/kout"
    const val KDONE = "$CHAN_DIR/kdone"
    const val ROOT_CMD = "$CHAN_DIR/root_cmd"
    const val ROOT_OUT = "$CHAN_DIR/root_out"
    const val ROOT_DONE = "$CHAN_DIR/root_done"
    const val ROOT_OWNER_INFO = "$CHAN_DIR/root_owner/info"

    /** Default import dir for external artifacts on the device. */
    const val DEFAULT_IMPORT_DIR = "/sdcard/IonRoot"

    // ── External artifacts the user drops into the import dir ──
    const val ART_MODULE = "vendor_fs_notify.ko"
    const val ART_KSUD = "libksud.so"

    /** Default root manager package for the ksud late-load step. */
    const val DEFAULT_MANAGER_PACKAGE = "com.resukisu.resikusu"
}

/** Orchestration step ids reported through the status callback. */
object Steps {
    const val CHECK = "check"
    const val ASSETS = "assets"
    const val SLIDE = "slide"
    const val EXPLOIT = "exploit"
    const val CLAIM = "claim"
    const val SIG = "sig"
    const val KPTR = "kptr"
    const val VERIFY = "verify"
    const val INSMOD = "insmod"
    const val LATE = "late"
    const val SU = "su"

    val ORDER = listOf(CHECK, ASSETS, SLIDE, EXPLOIT, CLAIM, SIG, KPTR, VERIFY, INSMOD, LATE, SU)
}
