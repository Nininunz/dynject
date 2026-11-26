#ifndef DYNJECT_TWEAK_TRUST_H
#define DYNJECT_TWEAK_TRUST_H

#include <sys/stat.h>
#include <sys/types.h>

/* Opens a regular file through root/owner-controlled, non-symlink components.
   The caller owns the returned fd.  expected_owner is 0 in the daemon. */
int tweak_open_trusted(const char* path, uid_t expected_owner,
                       const char** reason);
/* expected_hex must be 64 lowercase or uppercase hexadecimal characters. */
int tweak_verify_sha256(const char* path, const char* expected_hex,
                        uid_t expected_owner, const char** reason);
int tweak_parse_sha256(const char* hex, unsigned char digest[32]);
/* SHA-256 of an open file whose fstat was `before`; fails if the file changed
   while it was read, or is larger than 256 MiB. */
int tweak_hash_fd(int fd, const struct stat* before, unsigned char digest[32],
                  const char** reason);

/* An approval covers one file. This looks at what that file makes dyld load
   next: every library its load commands name (in each architecture) has to
   be a system library, under /System/Library/ or /usr/lib/, which are on the
   sealed system volume. Returns 1 if so. Returns 0 and the first other name in
   `offender` ("@rpath/libHelper.dylib", "/usr/local/lib/libx.dylib"), or 0
   with offender empty and a reason when the file isn't a Mach-O library this
   can read. Code a tweak loads by itself at run time (dlopen) isn't seen. */
int tweak_links_only_system(int fd, char* offender, size_t offender_size,
                            const char** reason);
int tweak_is_system_library_path(const char* name);

#endif
