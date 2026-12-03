# Security Policy

## Reporting a vulnerability

Do **not** open a public GitHub issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting on this repository:

1. Go to the **Security** tab of this repository.
2. Click **Report a vulnerability** (or open
   `https://github.com/weftplane/weftplane-cli/security/advisories/new`).

Please include a description of the issue, the affected version or commit,
and any reproduction steps or proof of concept. You will be credited as the
reporter unless you ask otherwise.

## Scope

- Code in this repository and its released `wftctl` binaries and archives.
- Concerns in the platform's design documentation (rather than released
  code) should be raised in the affected repository's issue tracker.

We respond to reports and coordinate a fix and disclosure timeline with the
reporter. Please keep details private until a fix is released.

## High-value surfaces

- Credential handling: the OS keyring store, the opt-in plaintext store
  (`~/.weftplane/credentials`), token redaction, and the device/PKCE login
  flows (`wftctl login`).
- Verification: the embedded Sigstore trust roots, `--key` offline path, and
  exit-code mapping (`wftctl inspect --verify`).
- The `--insecure` flag pair must never be bypassable by config or env.
