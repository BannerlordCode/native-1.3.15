/*
 * Conservative readability aliases for the Ghidra export.
 *
 * These aliases do not guess gameplay semantics. They document the
 * decompiler naming scheme and preserve the original address names.
 */

#ifndef TALEWORLDS_NATIVE_READABLE_ALIASES_H
#define TALEWORLDS_NATIVE_READABLE_ALIASES_H

typedef undefined1 tw_u8_unknown;
typedef undefined2 tw_u16_unknown;
typedef undefined4 tw_u32_unknown;
typedef undefined8 tw_u64_unknown;

/* Stable named exports observed in the decompiled header/source. */
/* unknown DllMain */
/* unknown tls_callback_0 */
/* unknown tls_callback_1 */
/* 0x180045770 WotsMainSDLL */
/* 0x180045780 WotsMainNativeSDLL */
/* 0x180047740 WotsMain */
/* 0x180047790 WotsMainNative */
/* 0x1800477e0 WotsMainNativeCoreCLR */
/* 0x180746a80 pass_managed_library_callback_method_pointers */
/* 0x180746aa0 pass_controller_methods */
/* 0x180746ab0 pass_managed_initialize_method_pointer */

/*
 * Naming guide:
 *   FUN_180xxxxxx  - function named by virtual address
 *   DAT_180xxxxxx  - data symbol named by virtual address
 *   LAB_180xxxxxx  - local jump target label
 *   param_N/local_N - decompiler parameters and stack locals
 */

#endif
