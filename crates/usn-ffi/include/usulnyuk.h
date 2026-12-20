/*
 * Usulnyuk C API: agent firewall and file scanner.
 *
 * Strings are NUL-terminated UTF-8. Every function except usn_version returns a newly
 * allocated JSON string; release it with usn_free_string. Errors are returned as
 * {"error": "..."}; the library never aborts the host process on bad input.
 *
 * Link: libusulnyuk.{so,dylib} / usulnyuk.dll (cdylib) or libusulnyuk.a (staticlib),
 * built with `cargo build --profile ffi -p usn-ffi`.
 */
#ifndef USULNYUK_H
#define USULNYUK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Library version, e.g. "0.3.0". Static string: do not free. */
const char *usn_version(void);

/* Judge one agent tool call.
 * tool: "shell", "file", "read_file", ...; action: command line or path.
 * prior_downloads_json: NULL or a JSON array of file names that earlier calls in the same
 *   session downloaded (pass back "downloaded" from earlier results).
 * Returns {"allowed", "require_human_approval", "cloak_with_hwn_decoy", "reasons", "downloaded"}. */
char *usn_eval_agent_action(const char *tool, const char *action, const char *prior_downloads_json);

/* Scan one file. Returns {"path", "detections": [...]}. */
char *usn_scan_file(const char *path);

/* Scan bytes in memory; name drives extension checks (e.g. "model.pt").
 * Returns {"detections": [...]}. */
char *usn_scan_bytes(const char *name, const uint8_t *data, size_t len);

/* Release a string returned by this library (not usn_version). NULL is ignored. */
void usn_free_string(char *s);

#ifdef __cplusplus
}
#endif

#endif /* USULNYUK_H */
