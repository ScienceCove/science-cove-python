# science-cove-python

Python library and CLI for Science Cove: verifiable authorship and timestamping for science artifacts.

This work is still pre-alpha. It's a command-line tool, `sci-cove`, built on a Python package, `scicove`, that will become a small library for other tools to use. Both are installed from PyPI as `sci-cove`.

## Install

Science Cove needs Python 3.11 or later and OpenSSH (`ssh-keygen`), which macOS, Linux and Windows 10 or later include. Post-quantum keys need OpenSSH 10.6 or later.

Until the first release is on PyPI, install it from GitHub with [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/):

```
uv tool install git+https://github.com/ScienceCove/science-cove-python
```

## Workflow

1. **Set up a key and link it to your ORCID iD (only done once).**
   ```
   sci-cove init
   ```
   Paste the lines it prints into your ORCID biography (ensure your bio visibility is set to `everyone`). `sci-cove status` checks that this was done properly.

2. **Sign the exact file you'll share.**
   ```
   sci-cove sign paper.pdf
   ```
   This writes the Science Cove record `paper.pdf.<ORCID>.cove` next to your paper: your signature and its timestamp. Sign the final bytes: for a LaTeX paper, the PDF you downloaded (e.g. from Overleaf), as recompiling makes a different file. Each co-author signs the same file with their own iD. For a review, name the work it reviews: `sci-cove sign review.pdf --in-reply-to paper.pdf`.

3. **Share it right away, but publish only once the timestamp is final.** `sign` gives the file a pending timestamp at once, and it can be finalized a few hours later. While it's pending, you can send the `.cove` file to people, but wait until the timestamp is finalized before publishing the paper/.cove files or hosting them anywhere permanently.

   To finalize a timestamp:
   ```
   sci-cove status        # finalizes pending timestamps, if they're ready
   sci-cove list          # shows which works are ready to publish
   ```
   Or have `sign` wait until it's final: `sci-cove sign --wait paper.pdf`.

4. **Publish the file and its `.cove` files together**, e.g. in one Zenodo record, and cite that record.

5. **Anyone can check it** with the `.cove` files next to the file:
   ```
   sci-cove verify paper.pdf
   ```
   Future work will add a web-based verifier, so anyone can check your signature and timestamp without installing the CLI.


## What a `.cove` file proves

A `.cove` file shows that someone holding a key listed on an ORCID record signed exactly this file, and that the file existed by a certain time, accurate to about two hours. It doesn't show that the signer wrote the content, or that the content is correct.


## CLI Commands

```
sci-cove init         Sets up private/public keys and ORCID public key statement
sci-cove orcid        Prints the text to paste into your ORCID bio (your key fingerprints)
sci-cove sign F       The primary workflow: sign and timestamp a work, writing F.<ORCID>.cove
sci-cove list         Lists signed works by file, newest first, and which are ready to publish
sci-cove verify F     Verify a work's .cove files: signature, ORCID key and timestamp
sci-cove status       Shows your key, fingerprint and ORCID; checks the fingerprint is in your bio;
                      finalizes pending timestamps and says which works are ready to publish.

Later:
sci-cove publish F    Upload a work (a paper or a review) and its confirmed .cove files to Zenodo
```

## Contributing and Contact

Contributions are welcome from anyone. Contact max@sciencecove.org for any questions/comments/concerns.



## License

Apache License 2.0: see [LICENSE](LICENSE).
