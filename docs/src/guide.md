# User Guide

## Installation

```shell
cargo install mdbook-pagecrypt
```

## Usage

Add the following to your `book.toml`:

```toml
[output.pagecrypt]
password = "secret"
rounds = 600_000 # optional, rounds in password hashing
```

And then run `mdbook build` to encrypt the site.

## Configuration

- `password`: The password to encrypt the site with. **Required.**
- `rounds`: The number of rounds to use for password hashing. Default is 600_000. Bigger numbers are safer but slower.
- `remember-me`: Let readers opt in to remembering the key across browser sessions. When `false`, keys are kept in `sessionStorage` only and the checkbox is hidden. Default is `true`.
- `remember-days`: Number of days a remembered key stays valid. Must be at least 1 when `remember-me` is enabled. Default is `7`.
- `forget-control`: Show a **Forget saved password** button on decrypted pages when the reader has opted in to being remembered. Default is `true`.

## For readers

When a book asks for its password, you can tick **Remember me on this device** to avoid re-entering it after navigating away or restarting the browser for the number of days shown next to the checkbox (7 by default). Remembering is off by default. If the book author disabled `remember-me`, the checkbox is not shown.

- Unchecked: the derived key is kept in `sessionStorage` for the lifetime of the tab.
- Checked: the key is kept in `localStorage` for the configured number of days. The expiry is simply how long you asked to stay unlocked; the key remains valid until the entry is removed.
- Keys are stored per book, so separate books served from the same origin do not overwrite each other.

If you chose to be remembered, decrypted pages show a **Forget saved password** button that removes the stored key and returns to the password prompt. You can also clear the site's data in your browser settings; note that this removes remembered keys for every book on that origin.

## Security

The encryption is powered by AES symmetric encryption and salted password hashing. It is hard to crack using brute force.

- Encryption is performed with the [AES-GCM](https://crates.io/crates/aes-gcm) crate.
- Password hashing is performed with the [pbkdf2](https://crates.io/crates/pbkdf2) crate.
