# linkkeys-device

The client side of LinkKeys device enrollment: sign in without a browser.

A CLI links this crate to enroll a device key for an account and to sign in
with that key. The `linkkeys` binary uses it for `linkkeys device ...`.

## Scope

- Software ML-DSA-65 keys only (`protection = software`). An Ed25519 key
  from before the post-quantum release still loads, so that it can re-key.
- A library only. There is no device agent and no hardware key store.
- No network code. The caller gives a `Transport` that sends one CSIL-RPC
  call to the home domain.

## Store

One directory per OS user:

- `$LINKKEYS_DEVICE_DIR`, if set.
- Else Linux: `$XDG_CONFIG_HOME/linkkeys/devices` or
  `~/.config/linkkeys/devices`. macOS:
  `~/Library/Application Support/linkkeys/devices`. Windows:
  `%APPDATA%\linkkeys\devices`.

Each enrollment is one subdirectory `<domain>_<account id>`. On Unix the
directories have mode 0700 and the files 0600. The store refuses looser
permissions. On Windows the store does not check permissions.

The key file is encrypted with a passphrase (Argon2id and AES-256-GCM, the
same function as the domain keys), unless the caller asks for no encryption.

## Checks

`enroll` checks the record from the home domain before it saves it: the
record must be for the new key and for the requested domain. The domain
signature is checked only when the caller gives the keys of the home domain.
The `linkkeys` CLI always gives them (pinned to the DNS fingerprints).

## Use

```rust
let store = DeviceStore::open_default()?;
let enrollment = linkkeys_device::enroll(&store, &transport, EnrollOptions {
    domain: "example.com",
    token: &token,
    key_protection: KeyProtection::Passphrase(passphrase.as_bytes()),
    label: Some("laptop"),
    home_domain_keys: Some(&keys),
})?;
let device = enrollment.unlock(Some(passphrase.as_bytes()))?;
let proof = device.prove("app.example", &challenge)?;
```

## Re-key a classical key

An enrollment from before the post-quantum release has an Ed25519 key.
`UnlockedDevice::needs_rekey` is true for it. Call `UnlockedDevice::rekey`
to replace it with a new ML-DSA-65 key:

1. The old key makes a one-time enrollment token for its own account.
2. A new ML-DSA-65 key enrolls with that token.
3. The store replaces the files of the old enrollment.
4. The old key ends the old enrollment at the home domain.

Give the same `KeyProtection` as the old key file. When step 4 fails, the
new enrollment stays, and the old enrollment stays live at the home domain
until it is revoked or until the classical sunset (2027-01-21). The
`linkkeys device token` and `linkkeys device authorize` commands do this
automatically.
