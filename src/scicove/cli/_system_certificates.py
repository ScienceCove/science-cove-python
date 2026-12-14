"""On import, check every HTTPS connection (calendars, ORCID, block explorers) against the
operating system's certificates, as pip does, as well as certifi's where a library adds
them (httpx). Python from python.org on macOS has no certificates of its own until its
"Install Certificates" step, so the calendars were never reached there; and a company that
inspects TLS adds its root certificate to the system store, not to certifi.

Imported first by the command, before anything that connects: from Python 3.15, urllib
fixes its certificates when a connection handler is made, and opentimestamps makes its
calendar client's when imported. For the command only: truststore says a library mustn't
change ``ssl`` for the program using it, and scicove's library modules never import this.
"""

import contextlib

import truststore

with contextlib.suppress(Exception):  # e.g. an unsupported system: Python's own still work
    truststore.inject_into_ssl()
