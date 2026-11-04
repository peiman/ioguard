#ifndef IOGUARD_H
#define IOGUARD_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/**
 * Scan text for prompt-injection and secret-leak indicators.
 *
 * # Arguments
 * - `text`: pointer to UTF-8 bytes (not necessarily NUL-terminated).
 * - `len`: number of bytes to read from `text`.
 * - `opts_json`: NUL-terminated JSON string for scan options, or NULL for defaults.
 *
 * # Returns
 * A heap-allocated NUL-terminated JSON string (Contract-A schema). Ownership
 * transfers to the caller, who **MUST** free it via [`ioguard_free`].
 *
 * Fail-closed conventions — every error carries `"verdict":"block"`:
 * - Invalid UTF-8 → scanned after lossy decoding, plus an
 *   `encoding.invalid_utf8` Block finding
 * - NULL `text` with `len == 0` is the empty input (scanned, normally allow)
 * - NULL `text` with `len > 0`, unknown category name in `opts_json`, caught panic, or
 *   serialization failure → `{"verdict":"block","findings":[],"stats":{…},"error":"…"}`
 * - NULL is returned only if the response itself cannot be allocated;
 *   callers must treat NULL as block.
 *
 * # Safety
 * - `text` must be NULL or point to at least `len` readable bytes.
 * - `opts_json` must be NULL or a valid pointer to a NUL-terminated C string.
 * - The returned pointer must be freed exactly once via [`ioguard_free`].
 */
char *ioguard_scan(const uint8_t *text,
                   size_t len,
                   const char *opts_json);

/**
 * Free a JSON string previously returned by [`ioguard_scan`].
 *
 * # Safety
 * - `json` must be NULL or a pointer previously returned by [`ioguard_scan`].
 * - Each non-NULL pointer must be freed exactly once.
 */
void ioguard_free(char *json);

#endif  /* IOGUARD_H */
