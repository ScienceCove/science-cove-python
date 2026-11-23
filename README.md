# science-cove-python

Python library and CLI for Science Cove: verifiable authorship and timestamping for science artifacts.

This work is still pre-alpha. The goal is to make a small library (e.g. import `science_cove`) with an accompanying CLI (e.g. `sci-cove`) for ease of use.


## CLI Commands

```
sci-cove init         Sets up private/public keys and ORCID public key statement
sci-cove orcid        Prints the text to paste into your ORCID bio (your key fingerprints)
sci-cove publish F    The primary workflow: sign + timestamp an artifact
sci-cove timestamp F  Timestamp only
sci-cove sign F       Sign only
sci-cove verify F     Verify a work's timestamp and signature
sci-cove status       Shows your key, fingerprint and ORCID; checks the fingerprint is in your bio;
                      upgrades pending timestamps and says which works are safe to share.
                      --watch keeps upgrading in the background until all are confirmed.
```


## Other
- Storage in `~/.sciencecove/` (`COVE_DATA_DIR`).
- Timestamps take a few hours to confirm. `status` upgrades them; `status --watch` does it in the background (no launchd).
- `status` works offline: checks it can't reach show "couldn't check". Exit codes: 0 fine, 1 problem, 2 pending.

Once all the above features work for a single author, v0.1 will be released. From there, multi-author and double-anonymous workflows will be added.

Additional future work is a static webpage for artifact verification: put in a paper, signature, and timestamp, and it will check that the content, signature, timestamp, and ORCID information all aligns. An index is likely useful in the future as well.