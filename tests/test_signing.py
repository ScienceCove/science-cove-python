from pathlib import Path

import pytest

from science_cove.errors import ScienceCoveError
from science_cove.keys import InvalidKeyError, generate_key, read_public_key
from science_cove.signing import sign, signature_public_key, verify

NS = "key@sciencecove.org"


def make_key(path: Path) -> str:
    generate_key(path, empty_passphrase=True)
    return read_public_key(path.with_name(path.name + ".pub"))


def test_sign_and_verify(tmp_path: Path) -> None:
    public_key = make_key(tmp_path / "a")
    other_key = make_key(tmp_path / "b")
    signature = sign(b"hello\n", NS, tmp_path / "a")

    assert signature_public_key(signature) == public_key
    assert verify(b"hello\n", signature, NS, public_key)
    assert not verify(b"hello!\n", signature, NS, public_key)  # changed data
    assert not verify(b"hello\n", signature, "work@sciencecove.org", public_key)
    assert not verify(b"hello\n", signature, NS, other_key)  # someone else's key
    # Extra text can't add a second trusted key to the allowed-signers file.
    assert not verify(b"hello\n", signature, NS, f"{other_key}\nsigner {public_key}")


def test_sign_without_private_key_fails(tmp_path: Path) -> None:
    make_key(tmp_path / "a")
    (tmp_path / "a").unlink()
    with pytest.raises(ScienceCoveError, match="couldn't sign"):
        sign(b"hello\n", NS, tmp_path / "a")


def test_verify_rejects_other_key_types() -> None:
    with pytest.raises(InvalidKeyError):
        verify(b"hello\n", YUBIKEY_SIG, NS, "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ")


def test_signature_public_key_rejects_non_signatures() -> None:
    for bad in (
        b"",
        b"hello",
        b"-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----\n",
    ):
        with pytest.raises(ScienceCoveError, match="not an SSH signature"):
            signature_public_key(bad)


# Made by a YubiKey 5C Nano (firmware 5.4.3) with Homebrew OpenSSH 10.6:
# `ssh-keygen -t ed25519-sk`, then `ssh-keygen -Y sign -n paper@sciencecove.org`.
YUBIKEY_PUBLIC = (
    "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIM/pdhgtGH29Fn4K89"
    "omzRFbdRAlLSYw8BPtv3iifxbeAAAABHNzaDo="
)
YUBIKEY_SIG = b"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgz+l2GC
0Yfb0Wfgrz2ibNEVt1ECUtJjDwE+2/eKJ/Ft4AAAAEc3NoOgAAABVwYXBlckBzY2llbmNl
Y292ZS5vcmcAAAAAAAAABnNoYTUxMgAAAGcAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC
5jb20AAABAw54FEb5r9NX974vA/0NKI097PaFhGc6HXunWKB485V0bGPonq31w7LKdpJMX
/CjjW+WppboHIoQs5EIZzT1NAAEAAAAI
-----END SSH SIGNATURE-----
"""


def test_real_yubikey_signature() -> None:
    assert signature_public_key(YUBIKEY_SIG) == YUBIKEY_PUBLIC
    ns = "paper@sciencecove.org"
    assert verify(b"hello science cove\n", YUBIKEY_SIG, ns, YUBIKEY_PUBLIC)
    assert not verify(b"hello science cove!\n", YUBIKEY_SIG, ns, YUBIKEY_PUBLIC)
