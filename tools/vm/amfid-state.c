// VM-only, read-only check of amfid's validator entry using the loader's parser.
#define main dynject_loader_main
#include "../../dynject_loader.c"
#undef main

int main(void) {
  uint8_t entry[HOOK_SIZE];
  mach_vm_size_t got = 0;
  task_t task = MACH_PORT_NULL;
  pid_t pid = find_amfid_pid();
  if (pid < 0 || task_for_pid(mach_task_self(), pid, &task) != KERN_SUCCESS) return 2;
  mach_vm_address_t imp = find_validate_imp();
  if (imp == 0) return 2;
  const uint8_t* local = (const uint8_t*)(uintptr_t)imp;
  if (mach_vm_read_overwrite(task, imp, HOOK_SIZE, (mach_vm_address_t)entry, &got) != KERN_SUCCESS || got != HOOK_SIZE) return 2;
  switch (entry_state(entry, local)) {
    case ENTRY_ORIGINAL: puts("ORIGINAL"); return 0;
    case ENTRY_HOOKED: puts("HOOKED"); return 1;
    default: puts("UNKNOWN"); return 2;
  }
}
