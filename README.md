# science-cove-python

Python library and CLI for Science Cove: verifiable authorship and timestamping for science artifacts.

This work is still pre-alpha. It's a command-line tool, `sci-cove`, built on a Python package, `scicove`, that will become a small library for other tools to use. Both are installed from PyPI as `sci-cove`.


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


## Other
- Storage in `~/.sciencecove/` (`COVE_DATA_DIR`).
- A `.cove` file with a pending timestamp can be shared right away, but wait for its timestamp to finalize (usually within a few hours) before publishing the file or hosting it anywhere permanently. `sci-cove status` finalizes pending timestamps when possible, and `sign --wait` waits for it to be finalized during signing.
- `status` works offline: checks it can't reach show "couldn't check". Exit codes: 0 fine, 1 problem, 2 pending.

Once the commands above (apart from `publish`) work for a single author, v0.1 will be released. From there, multi-author and double-anonymous workflows will be added.

Additional future work is a static webpage for artifact verification: put in a paper and a .cove file, and it will check that the content, signature, timestamp, and ORCID information all align. An index is likely useful in the future as well.


## License

Apache License 2.0: see [LICENSE](LICENSE).
