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

#endif
