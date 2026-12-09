import subprocess
import sys
from pathlib import Path

import pytest

from science_cove.errors import ScienceCoveError
from science_cove.keys import (
    InvalidKeyError,
    find_keys,
    fingerprint,
    generate_key,
    key_fingerprint,
    key_statement,
    read_public_key,
    ssh_keygen,
)


def test_generate_and_fingerprints_match_ssh_keygen(tmp_path: Path) -> None:
    key = tmp_path / "id_ed25519"
    generate_key(key, empty_passphrase=True)
    pub = key.with_name("id_ed25519.pub")
    listed = subprocess.run(
        [ssh_keygen(), "-l", "-f", str(pub)], capture_output=True, text=True, check=True
    )
    expected = listed.stdout.split()[1]
    assert fingerprint(read_public_key(pub)) == expected
    assert key_fingerprint(key) == key_fingerprint(pub) == expected


def test_key_fingerprint_needs_no_passphrase_or_pub(tmp_path: Path) -> None:
    key = tmp_path / "any-name"
    subprocess.run(
        [ssh_keygen(), "-q", "-t", "ed25519", "-N", "secret", "-f", str(key)], check=True
    )
    expected = fingerprint(read_public_key(key.with_name("any-name.pub")))
    key.with_name("any-name.pub").unlink()
    assert key_fingerprint(key) == expected


# A real YubiKey's public key (the same one as in test_signing.py).
YUBIKEY_PUBLIC = (
    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIM/pdhgtGH29Fn4K89"
    "omzRFbdRAlLSYw8BPtv3iifxbeAAAABHNzaDo="
)


def test_key_fingerprint_accepts_security_keys(tmp_path: Path) -> None:
    pub = tmp_path / "yubikey.pub"  # no device needed
    pub.write_text(YUBIKEY_PUBLIC + " test\n")
    assert key_fingerprint(pub) == fingerprint(YUBIKEY_PUBLIC)


# A test-only post-quantum key (ML-DSA-44 with Ed25519), made with OpenSSH 10.6.
PQ_PUB = Path(__file__).parent / "vectors" / "mldsa44-ed25519.pub"


def test_fingerprint_of_post_quantum_key() -> None:
    public_key = read_public_key(PQ_PUB)
    assert public_key.startswith("ssh-mldsa44-ed25519 ")
    assert fingerprint(public_key) == "SHA256:eyF1aYMHY/mLHMjM2dKoCgseihM5gwMvo8Sq/oL7G2w"


@pytest.mark.usefixtures("post_quantum")
def test_generate_post_quantum_key(tmp_path: Path) -> None:
    key = tmp_path / "pq"
    generate_key(key, "mldsa44-ed25519", empty_passphrase=True)
    public_key = read_public_key(tmp_path / "pq.pub")
    assert public_key.startswith("ssh-mldsa44-ed25519 ")
    assert key_fingerprint(key) == fingerprint(public_key)  # ssh-keygen and Python agree
    assert key_fingerprint(PQ_PUB) == fingerprint(read_public_key(PQ_PUB))


@pytest.mark.skipif(sys.platform == "win32", reason="uses a shell script")
def test_generate_post_quantum_key_says_what_it_needs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = tmp_path / "old-ssh-keygen"
    script.write_text("#!/bin/sh\nexit 1\n")
    script.chmod(0o755)
    monkeypatch.setenv("COVE_SSH_KEYGEN", str(script))
    with pytest.raises(ScienceCoveError, match=r"OpenSSH 10\.6"):
        generate_key(tmp_path / "pq", "mldsa44-ed25519", empty_passphrase=True)


def test_key_fingerprint_rejects_other_types_and_missing(tmp_path: Path) -> None:
    rsa = tmp_path / "rsa"
    subprocess.run(
        [ssh_keygen(), "-q", "-t", "rsa", "-b", "1024", "-N", "", "-f", str(rsa)], check=True
    )
    with pytest.raises(InvalidKeyError, match="RSA"):
        key_fingerprint(rsa)
    with pytest.raises(InvalidKeyError):
        key_fingerprint(tmp_path / "missing")
    both = tmp_path / "both.pub"  # one key per file, so the type and fingerprint agree
    both.write_text(f"{YUBIKEY_PUBLIC}\n{rsa.with_name('rsa.pub').read_text()}")
    with pytest.raises(InvalidKeyError, match="exactly one key"):
        key_fingerprint(both)


@pytest.mark.parametrize("name", ["id_ed25519", "id_ed25519.pub"])
def test_generate_never_overwrites(tmp_path: Path, name: str) -> None:
    (tmp_path / name).write_text("precious")
    with pytest.raises(ScienceCoveError, match="already exists"):
        generate_key(tmp_path / "id_ed25519", empty_passphrase=True)
    assert (tmp_path / name).read_text() == "precious"


def test_find_keys(tmp_path: Path) -> None:
    generate_key(tmp_path / "id_ed25519", empty_passphrase=True)
    generate_key(tmp_path / "public_only", empty_passphrase=True)
    (tmp_path / "public_only").unlink()  # no private key: can't sign
    subprocess.run(
        [ssh_keygen(), "-q", "-t", "rsa", "-b", "1024", "-N", "", "-f", str(tmp_path / "rsa")],
        check=True,
    )
    (tmp_path / "junk.pub").write_text("not a key")
    (tmp_path / "junk").write_text("")
    public_key = read_public_key(tmp_path / "id_ed25519.pub")
    assert find_keys(tmp_path) == [(tmp_path / "id_ed25519", public_key)]
    assert find_keys(tmp_path / "missing") == []


def test_key_statement() -> None:
    statement = key_statement("0000-0002-1825-0097", "SHA256:abc", "2026-11-23T18:00:00Z")
    assert statement == (
        b"sciencecove-key: 1\n"
        b"orcid: 0000-0002-1825-0097\n"
        b"key: SHA256:abc\n"
        b"adopted: 2026-11-23T18:00:00Z\n"
    )


@pytest.mark.parametrize(
    "line",
    [
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ test",  # type not allowed
        "ssh-ed25519 not-base64!",
        # ssh-rsa contents labelled as ssh-ed25519
        "ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABAQ",
        "",
    ],
)
def test_fingerprint_rejects(line: str) -> None:
    with pytest.raises(InvalidKeyError):
        fingerprint(line)
