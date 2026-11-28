# Changes

## 1.2.0

- New `get_keyring_id(key_id, create=False)` (`KEYCTL_GET_KEYRING_ID`):
  returns the real serial of a `KEY_SPEC_*` special keyring, or an
  existing key's own serial. `create` accepts any `int`, `bool` included,
  and is passed to the kernel as `0` or `1`. With `create=True` the kernel
  may create the caller's thread or process keyring, or replace a session
  keyring that is the user-session keyring with a new anonymous one.

## 1.1.0

First release.

- Complete `keyctl` API: key and keyring operations, `request_key`,
  session keyrings, `move_key`, `invalidate`, all `KEY_*` constants.
- Direct system calls through `ctypes`; no `libkeyutils` needed.
- Strict argument checks: `str` rejected, embedded NUL bytes and
  out-of-range IDs, timeouts, masks and flags raise instead of being
  truncated or wrapped.
- Reads retry when the data grows between calls, and never return a
  buffer the kernel did not fill.
