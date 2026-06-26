#include "TaleWorlds.Native.Split.h"

/*
 * Named managed bridge exports
 * Stable exports and callbacks used by the managed/native bridge.
 * Function count: 11
 */


/* -------------------------------------------------------------------------
 * WotsMainSDLL
 * Address: 0x180045770
 * Original source lines: 81569-81585
 * ------------------------------------------------------------------------- */
void WotsMainSDLL(undefined8 param_1)

{
  HMODULE apHStackX_18 [2];
  
                    // 0x45770  31  WotsMainSDLL
  DAT_180d85c41 = 1;
  DAT_180d85c40 = 0;
  apHStackX_18[0] = GetModuleHandleA((LPCSTR)0x0);
  FUN_180046ae0(param_1,apHStackX_18);
  FUN_1800470a0();
  FUN_1800472b0();
  return;
}




/* -------------------------------------------------------------------------
 * WotsMainNativeSDLL
 * Address: 0x180045780
 * Original source lines: 81586-81602
 * ------------------------------------------------------------------------- */
void WotsMainNativeSDLL(undefined8 param_1)

{
  HMODULE apHStackX_18 [2];
  
                    // 0x45780  30  WotsMainNativeSDLL
  DAT_180d85c41 = 0;
  DAT_180d85c40 = 0;
  apHStackX_18[0] = GetModuleHandleA((LPCSTR)0x0);
  FUN_180046ae0(param_1,apHStackX_18);
  FUN_1800470a0();
  FUN_1800472b0();
  return;
}




/* -------------------------------------------------------------------------
 * WotsMain
 * Address: 0x180047740
 * Original source lines: 82473-82489
 * ------------------------------------------------------------------------- */
void WotsMain(undefined8 param_1)

{
  HMODULE local_res18 [2];
  
                    // 0x47740  27  WotsMain
  DAT_180d85c41 = 1;
  DAT_180d85c40 = 0;
  local_res18[0] = GetModuleHandleA((LPCSTR)0x0);
  FUN_180046ae0(param_1,local_res18);
  FUN_1800470a0();
  FUN_1800472b0();
  return;
}




/* -------------------------------------------------------------------------
 * WotsMainNative
 * Address: 0x180047790
 * Original source lines: 82490-82506
 * ------------------------------------------------------------------------- */
void WotsMainNative(undefined8 param_1)

{
  HMODULE local_res18 [2];
  
                    // 0x47790  28  WotsMainNative
  DAT_180d85c41 = 0;
  DAT_180d85c40 = 0;
  local_res18[0] = GetModuleHandleA((LPCSTR)0x0);
  FUN_180046ae0(param_1,local_res18);
  FUN_1800470a0();
  FUN_1800472b0();
  return;
}




/* -------------------------------------------------------------------------
 * WotsMainNativeCoreCLR
 * Address: 0x1800477e0
 * Original source lines: 82507-82523
 * ------------------------------------------------------------------------- */
void WotsMainNativeCoreCLR(undefined8 param_1)

{
  HMODULE local_res18 [2];
  
                    // 0x477e0  29  WotsMainNativeCoreCLR
  DAT_180d85c41 = 0;
  DAT_180d85c40 = 1;
  local_res18[0] = GetModuleHandleA((LPCSTR)0x0);
  FUN_180046ae0(param_1,local_res18);
  FUN_1800470a0();
  FUN_1800472b0();
  return;
}




/* -------------------------------------------------------------------------
 * pass_managed_library_callback_method_pointers
 * Address: 0x180746a80
 * Original source lines: 1316402-1316413
 * ------------------------------------------------------------------------- */
void pass_managed_library_callback_method_pointers(undefined8 param_1)

{
                    // 0x746a80  36  pass_managed_library_callback_method_pointers
                    // WARNING: Could not recover jumptable at 0x000180746a8d. Too many branches
                    // WARNING: Treating indirect jump as call
  (**(code **)(*DAT_180d959a8 + 0x40))(DAT_180d959a8,param_1);
  return;
}




/* -------------------------------------------------------------------------
 * pass_controller_methods
 * Address: 0x180746aa0
 * Original source lines: 1316414-1316423
 * ------------------------------------------------------------------------- */
void pass_controller_methods(undefined8 param_1)

{
                    // 0x746aa0  34  pass_controller_methods
  DAT_180d95998 = param_1;
  return;
}




/* -------------------------------------------------------------------------
 * pass_managed_initialize_method_pointer
 * Address: 0x180746ab0
 * Original source lines: 1316424-1316433
 * ------------------------------------------------------------------------- */
void pass_managed_initialize_method_pointer(undefined8 param_1)

{
                    // 0x746ab0  35  pass_managed_initialize_method_pointer
  DAT_180d959a0 = param_1;
  return;
}




/* -------------------------------------------------------------------------
 * tls_callback_0
 * Address: unknown
 * Original source lines: 1786016-1786033
 * ------------------------------------------------------------------------- */
void tls_callback_0(undefined8 param_1,int param_2)

{
  undefined **ppuVar1;
  
  if (param_2 == 2) {
    for (ppuVar1 = &PTR_FUN_180a244d8; ppuVar1 != (undefined **)&DAT_180a244e0;
        ppuVar1 = ppuVar1 + 1) {
      if ((code *)*ppuVar1 != (code *)0x0) {
        (*(code *)*ppuVar1)();
      }
    }
  }
  return;
}




/* -------------------------------------------------------------------------
 * tls_callback_1
 * Address: unknown
 * Original source lines: 1786044-1786084
 * ------------------------------------------------------------------------- */
void tls_callback_1(undefined8 param_1,int param_2)

{
  longlong lVar1;
  int *_Memory;
  int iVar2;
  int *piVar3;
  
  if ((param_2 == 3) || (param_2 == 0)) {
    lVar1 = *(longlong *)((longlong)ThreadLocalStoragePointer + (ulonglong)_tls_index * 8);
    _Memory = *(int **)(lVar1 + 0x50);
    while (_Memory != (int *)0x0) {
      iVar2 = *_Memory + -1;
      if (-1 < iVar2) {
        piVar3 = _Memory + ((longlong)iVar2 + 2) * 2;
        do {
          if (*(code **)piVar3 != (code *)0x0) {
            (**(code **)piVar3)();
          }
          piVar3 = piVar3 + -2;
          iVar2 = iVar2 + -1;
        } while (-1 < iVar2);
      }
      piVar3 = *(int **)(_Memory + 2);
      if (piVar3 != (int *)0x0) {
        free(_Memory);
      }
      *(int **)(lVar1 + 0x50) = piVar3;
      _Memory = piVar3;
    }
  }
  return;
}



// Library Function - Single Match
//  __tlregdtor
// 
// Libraries: Visual Studio 2017 Release, Visual Studio 2019 Release


/* -------------------------------------------------------------------------
 * DllMain
 * Address: unknown
 * Original source lines: 1787079-1787089
 * ------------------------------------------------------------------------- */
undefined8 DllMain(HMODULE param_1,int param_2)

{
  if (param_2 == 1) {
    DisableThreadLibraryCalls(param_1);
  }
  return 1;
}



