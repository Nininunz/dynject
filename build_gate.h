#ifndef DYNJECT_BUILD_GATE_H
#define DYNJECT_BUILD_GATE_H

#include <stddef.h>
#include <sys/types.h>

/* The loader patches the code-signing daemon. It does that only on the macOS
   build this engine was tested on, unless the owner of the machine has said,
   for the exact build now running, to go ahead (docs/architecture.md, 9). */

#define BUILD_ALLOW_FILE "/opt/dynject/etc/allow-build"
#define BUILD_NAME_MAX 32

typedef enum {
  BUILD_TESTED = 0,     /* the running build is the tested one */
  BUILD_UNRECORDED = 1, /* no tested build was compiled in: not checked */
  BUILD_ALLOWED = 2,    /* another build, named by the allow file */
  BUILD_REFUSED = 3     /* another build: start nothing */
} BuildVerdict;

/* A build name as macOS reports it: 1 to 31 letters and digits. */
int build_name_ok(const char* name);

/* tested may be NULL or empty (BUILD_UNRECORDED).  allow_path is read only
   when the builds differ, through tweak_open_trusted with allow_owner (0 in
   the loader); it must hold the running build's name and nothing else but
   surrounding white space.  why is always filled with one printable line. */
BuildVerdict build_gate(const char* tested, const char* current,
                        const char* allow_path, uid_t allow_owner, char* why,
                        size_t why_size);

/* kern.osversion.  Returns 0 and fills out, or -1. */
int build_current(char* out, size_t out_size);

#endif
