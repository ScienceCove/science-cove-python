# Science Cove

[![CI](https://github.com/ScienceCove/science-cove-python/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ScienceCove/science-cove-python/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/github/license/ScienceCove/science-cove-python)](https://github.com/ScienceCove/science-cove-python/blob/main/LICENSE)

Sign a research artifact and timestamp it. Science Cove writes a small .cove file next to it, which others can use to check who signed it and when it existed.

> [!NOTE]
> **Early release.** Science Cove works end to end, but this is version 0.1, and its file formats may change before version 1.0.

Today, the record of who wrote what and when lives in each platform's database (e.g. a journal, arXiv, Zenodo, or OpenReview). Science Cove gives you your own record that anyone can check. Keep it private until you're ready, then share it anywhere, next to any copy of the artifact.

## What it helps with

- **Getting scooped.** Similar work appears before yours, from another group or an AI system, and you can't show you had your version first. Sign your paper, dataset or idea before you share it, whether with colleagues, at a talk, or with an AI service. The timestamp shows your version existed by then, so it can't have been copied from anything that appeared later.
- **Losing credit while you're anonymous.** During double-anonymous review you can't publicly claim your work, but your reviewers have read it, and one could publish your idea first. Sign the version you submit and keep its `.cove` file private (see [Keeping a `.cove` file private](#keeping-a-cove-file-private)). After review, share it to show you had that version by the time you submitted it.
- **Results too small for a paper.** Negative results, an experiment setup, a dataset or intermediate findings rarely get published, so nothing records that you had them. Sign them as you go: each gets its own timestamp, whether you share it now or later.
- **Reviews that go uncredited.** Reviewing takes real work, but it's rarely credited, and the only record of it is whatever the hosting platform keeps. Sign your review with `--in-reply-to paper.pdf` to keep your own proof that it's yours, when you wrote it, and which exact version of the paper you reviewed. Neither an edit on the platform nor a later revision of the paper can change that.
- **Copies that may have changed.** Papers and data get copied to lab pages, mirrors and email, and platforms sometimes rebuild the files they serve. Anyone can check that their copy is byte for byte the one the authors signed, wherever they got it.
- **Your name on work that isn't yours.** Anyone can put your name on a paper or an upload, and some journals [publish AI-generated papers under real academics' names](https://www.insidehighered.com/news/faculty/books-publishing/2026/11/13/ai-slop-papers-published-under-prominent-academics-names). If you sign the works you're an author of and publish their `.cove` files, others can check which ones you've signed. Co-authors sign separately, so readers can see which listed authors confirmed the version they're reading. A work that names you but has no signature from your ORCID iD isn't confirmed by you.

## How it works

Each researcher has a signing key: a private key that stays on their computer (or on a security key such as a YubiKey), and a public key whose fingerprint they list in their ORCID biography.

When you sign a file, Science Cove:
1. computes the file's SHA-256 hash and writes a short statement: this ORCID iD's holder signed the file with this hash;
2. signs the statement with your private key;
3. timestamps the signature with [OpenTimestamps](https://opentimestamps.org/), whose public servers do this for free.

The `.cove` file holds the statement, the signature and the timestamp. To check it, `sci-cove verify` hashes your copy of the research artifact, checks that it matches the hash in the statement, checks the signature, looks up the signer's ORCID biography to confirm the key is listed, and checks the timestamp. That shows three things:
- **Who:** it was signed by a key listed on the signer's ORCID record.
- **What:** your copy is byte for byte the file that was signed.
- **When:** the file existed by a certain time, accurate to about two hours.

For example (note that the values below are made up):

```console
$ sci-cove verify --verbose paper.pdf
VALID          paper.pdf  signed by 0000-0002-1825-0097 "Josiah Carberry"
  .cove file   paper.pdf.0000-0002-1825-0097.cove
  file         The file matches the record (SHA-256 3f8a1c9e0b7d…).
  signature    Valid signature by ssh-ed25519 key q8Xb3vT0mZ1L…
  key          Listed as active in the ORCID bio of 0000-0002-1825-0097 "Josiah Carberry".
  timestamp    Timestamped at 2026-12-15 14:10 UTC (± 2 h), while the key was active.
               Block 927431 via alice.btc.calendar.opentimestamps.org; header from mempool.space and blockstream.info.
```

Without `--verbose`, only the first line is printed.

It doesn't show that the signer wrote the content, or that the content is correct. If a file was public before it was signed, anyone could have signed it.

## Getting started

### What you need

- An [ORCID iD](https://orcid.org/register) (free).
- Python 3.11 or later (check with `python3 --version`). uv, below, installs one for you if needed.
- OpenSSH's `ssh-keygen`. macOS includes it. On Linux, install your distribution's OpenSSH client package if it's missing. On Windows, add **OpenSSH Client** under Settings → Optional features if it's missing.

### Install

Install it from [PyPI](https://pypi.org/project/sci-cove/) with [uv](https://docs.astral.sh/uv/), [pipx](https://pipx.pypa.io/) or pip:

```bash
uv tool install sci-cove
# or
pipx install sci-cove
# or, with pip, in a virtual environment (sci-cove then works while it's active)
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install sci-cove
```

Check it worked with `sci-cove --version`. To update later: `uv tool upgrade sci-cove`, `pipx upgrade sci-cove` or `pip install -U sci-cove`.

For the latest development version, from GitHub (needs [Git](https://git-scm.com/)): `uv tool install git+https://github.com/ScienceCove/science-cove-python`

### Sign your first file

1. **Set up a key and link it to your ORCID iD (once).**
   ```bash
   sci-cove init
   ```
   It asks for your ORCID iD, then lets you make a new signing key or choose an SSH key you already have. Paste the lines it prints into your [ORCID biography](https://orcid.org/my-orcid) and set the biography's visibility to **Everyone**. Then run `sci-cove status` to check it worked. Your key is kept in `~/.sciencecove` (or `$COVE_DATA_DIR`, if set); back up that folder.

2. **Sign the exact file you'll share.**
   ```bash
   sci-cove sign paper.pdf
   ```
   This writes `paper.pdf.<ORCID>.cove` next to your paper. That `.cove` file holds your signature and its timestamp, and it names your ORCID iD.
   - Sign the final bytes. For a LaTeX paper, sign the PDF you downloaded (for example from Overleaf): recompiling makes a different file.
   - Each co-author signs the same file with their own key.
   - For a review, name the paper it reviews: `sci-cove sign review.pdf --in-reply-to paper.pdf`. Add the paper's DOI, `--in-reply-to-doi 10.64898/…`, so readers can find it even when the copy they download differs from the one you reviewed.
   - If you already have the DOI your file will be published under, such as one reserved on Zenodo, add `--content-doi 10.5281/zenodo.…`. Verifiers show these DOIs as what you said; they can't check them.

3. **Wait for the timestamp before publishing.** A new timestamp is pending and is usually final within 1 to 3 hours. Run `sci-cove status` later to finalize it, or sign with `--wait` to wait for it. You can email a pending `.cove` file meanwhile, but don't publish or permanently host it until it's final.

4. **Publish the file and its `.cove` files together**, for example in one [Zenodo](https://zenodo.org/) record, and cite that record.

5. **Others can check it** with the `.cove` files next to the file:
   ```bash
   sci-cove verify paper.pdf
   ```
   Add `--verbose` to see each check and its evidence. For now, whoever checks needs Science Cove installed too; a web verifier at [sciencecove.org](https://sciencecove.org) is in the works.

## Keeping a `.cove` file private

A `.cove` file doesn't have to be shared right away, and the timestamp servers can't tell what you signed (see [Privacy and network use](#privacy-and-network-use)). You can sign a paper before submitting it for double-anonymous review, keep its `.cove` file to yourself, and share it after review to show that you had that exact file by then.

**Don't upload a `.cove` file with an anonymous submission:** it names your ORCID iD. `sign` writes it next to the paper, so check what you upload.

## Replacing a key

If your key is lost or stolen, or you want to move to a security key (e.g. YubiKey) or to a more robust cryptographic scheme:
```bash
sci-cove replace-key
sci-cove replace-key --since 2026-12-10            # if it was stolen: since when, as far as you know
sci-cove replace-key --since 2026-12-10T09:00:00Z  # or a time
```
A date alone means the start of that day, in UTC. A time needs a time zone: `Z` for UTC, or an offset such as `-05:00`. If you're not sure when it was stolen, give an earlier date.

Then replace the key list in your ORCID biography with the one it prints (`sci-cove orcid`). The old key stays listed and is marked replaced. What it signed and timestamped well before then (more than about 2 hours) still counts, but nothing it signs afterwards does.

## Commands

```text
sci-cove init          Set up a signing key and link it to your ORCID iD
sci-cove orcid         Print the text to paste into your ORCID biography
sci-cove sign FILE     Sign and timestamp FILE, writing FILE.<ORCID>.cove
sci-cove list          List the files you've signed, newest first, and which are ready to publish
sci-cove verify PATH   Check who signed a file, and when
sci-cove status        Check your setup, and finalize timestamps that are ready
sci-cove replace-key   Switch to a new key, e.g. if the old one was lost or stolen
```

Run `sci-cove COMMAND --help` for each command's options.

For scripts: `verify` exits 0 if every signature is valid, 1 if any is invalid, 2 for wrong usage or an error, and 3 if there's no verdict yet (for example, a pending timestamp). `list` and `verify` take `--json`.

## Privacy and network use

Everything Science Cove keeps is in `~/.sciencecove` (or `$COVE_DATA_DIR`): your keys, your settings, and a copy of each file you sign with its `.cove` file. Files over 500 MB aren't copied (set `$COVE_MAX_COPY_MB` to change the limit; 0 copies nothing).

It contacts:
- ORCID's public API, to read the key list in a biography
- OpenTimestamps' public calendar servers, to timestamp and finalize. They receive a hash mixed with random bytes, not your file or your ORCID iD (like any web server, they do see your IP address)
- mempool.space and blockstream.info, to look up when a finalized timestamp was made.

Science Cove doesn't send your files or your private key.

## Future work

- A web verifier at [sciencecove.org](https://sciencecove.org), so anyone can check a `.cove` file without installing anything.
- Signing many files at once: sign a folder, such as a dataset, code or logs, with one `.cove` file over a list of the files' hashes. Anyone can then check a single file against the list.
- Immediate timestamps: add an [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) timestamp from one or two timestamp authorities, giving an exact time straight away, alongside the OpenTimestamps one that's final a few hours later.
- Anonymous commitments: publish a paper or review anonymously with a single hash of the file, your ORCID iD and a secret only you know. It's timestamped but doesn't reveal you. Later, you reveal the secret, and anyone can check that the hash names you. This could make double-anonymous review possible in [publish, review, curate](https://elifesciences.org/inside-elife/14e77604/elife-s-new-model-introducing-reviewed-preprints) publishing, where papers are posted publicly before they're reviewed.
- Ring signatures: let authors reply to reviews anonymously, in a way that shows the reply came from one of the paper's authors, like OpenReview's anonymous replies but checkable without relying on one website's database.
- `sci-cove publish`: upload a file and its `.cove` files to Zenodo in one step.

## Contributing

Bug reports, ideas, and pull requests are welcome. To work on the code:

```bash
git clone https://github.com/ScienceCove/science-cove-python
cd science-cove-python
uv sync
uv run pytest
```

Before sending a change, run `uv run ruff check`, `uv run ruff format --check` and `uv run pyright`, as CI does. Some tests read live ORCID records, so they need network access.

## Getting help

Ask questions or report bugs in [GitHub Issues](https://github.com/ScienceCove/science-cove-python/issues), or email max@sciencecove.org.

## Security

Please report security problems privately, not in a public issue: see [SECURITY.md](https://github.com/ScienceCove/science-cove-python/blob/main/SECURITY.md).

## License

Apache License 2.0: see [LICENSE](https://github.com/ScienceCove/science-cove-python/blob/main/LICENSE).
