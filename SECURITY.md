# Security

People rely on what `sci-cove verify` says: that a file was signed by someone holding a key listed on an ORCID record, and that it existed by a certain time. A bug that lets a forged or altered `.cove` file verify as valid, or that exposes a private key, is a security problem.

## Reporting a vulnerability

Please report it privately, not in a public issue:

- on GitHub: this repository's **Security** tab, then **Report a vulnerability**; or
- by email to max@sciencecove.org.

Say what you found, how to reproduce it, and which version you used (`sci-cove --version`). I aim to reply within a week. Once a fix is released, I'll publish a GitHub security advisory and credit you in it, unless you'd rather not be named.

## Supported versions

Only the latest release on PyPI gets security fixes.

## What counts

- `verify` calling a forged, altered or wrongly timestamped `.cove` file valid, or treating a key as listed when the ORCID record doesn't list it as active.
- A private key, or what's in `~/.sciencecove`, readable by other users or programs.
- Text from a `.cove` file, a file name or an ORCID record changing what the terminal shows.

Problems in OpenSSH, the OpenTimestamps calendars or ORCID themselves should go to those projects. A valid `.cove` file shows who signed exactly these bytes and when, not who wrote the content or whether it's correct: that's by design.
