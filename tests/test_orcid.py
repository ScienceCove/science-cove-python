from datetime import date

import pytest

from science_cove.keys import Key, fingerprint
from science_cove.orcid import (
    InvalidOrcidError,
    OrcidUnreachableError,
    Profile,
    _profile,  # pyright: ignore[reportPrivateUsage]
    fetch_listed_keys,
    fetch_profile,
    gen_bio_key_text,
    listed_keys,
    parse_orcid,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("0000-0002-1825-0097", "0000-0002-1825-0097"),
        ("https://orcid.org/0000-0002-1825-0097", "0000-0002-1825-0097"),
        (" 0000-0001-5109-3700\n", "0000-0001-5109-3700"),
        ("0000-0002-1694-233X", "0000-0002-1694-233X"),  # check digit X
        ("0000-0002-1694-233x", "0000-0002-1694-233X"),  # typed in lowercase
    ],
)
def test_valid(text: str, expected: str) -> None:
    assert parse_orcid(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "0000-0002-1825-0098",  # wrong check digit
        "0000000218250097",  # no hyphens
        "http://orcid.org/0000-0002-1825-0097",  # not https
        "",
    ],
)
def test_invalid(text: str) -> None:
    with pytest.raises(InvalidOrcidError):
        parse_orcid(text)


def test_gen_bio_key_text() -> None:
    a, b, c = (KEY_A, KEY_B, KEY_C)
    keys = [
        Key(a, "2026-11-23T18:00:00Z"),
        Key(b, "2026-05-06T17:00:00Z", "2026-11-23T18:00:00Z"),
        Key(c, "2025-01-01T00:00:00Z", "2025-03-01T00:00:00Z"),
    ]
    assert gen_bio_key_text(keys) == (
        "Science Cove keys (newest first):\n"
        f"{fingerprint(a)} adopted 2026-11-23T18:00:00Z, active\n"
        f"{fingerprint(b)} adopted 2026-05-06T17:00:00Z, replaced 2026-11-23T18:00:00Z\n"
        f"{fingerprint(c)} adopted 2025-01-01T00:00:00Z, replaced 2025-03-01T00:00:00Z\n"
    )


# Test-only public keys (no private halves exist anywhere).
KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB"
KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAC"
KEY_C = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD"


CARBERRY = "0000-0002-1825-0097"  # ORCID's official test record, a fictional professor


def test_fetch_profile() -> None:  # the real ORCID API
    profile = fetch_profile(CARBERRY)
    assert profile.name == "Josiah Carberry"
    assert "Brown University" in profile.employers


def test_fetch_profile_unusable_records() -> None:
    # Real records, found 2026-11-24. If one changes state (reactivated, unlocked), swap
    # in another.
    with pytest.raises(InvalidOrcidError, match="no ORCID record"):
        fetch_profile("0000-0001-0000-0009")  # valid check digit, but no record
    with pytest.raises(InvalidOrcidError, match="merged into 0000-0003-3188-6273; use that iD"):
        fetch_profile("0000-0001-6151-2200")  # a real merged record
    with pytest.raises(InvalidOrcidError, match="is deactivated"):
        fetch_profile("0000-0002-0155-3227")  # a real record its owner closed
    with pytest.raises(InvalidOrcidError, match="is locked by ORCID"):
        fetch_profile("0000-0002-3728-9683")  # a real record ORCID locked
    with pytest.raises(InvalidOrcidError, match="not an ORCID iD"):
        fetch_profile("../0000-0002-1825-0097")  # checked before it reaches the URL


def test_fetch_profile_offline(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # nothing listens there
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(OrcidUnreachableError, match="couldn't reach ORCID"):
        fetch_profile(CARBERRY)


def employment(organization: str, end_date: object = None) -> dict[str, object]:
    summary = {"organization": {"name": organization}, "end-date": end_date}
    return {"summaries": [{"employment-summary": summary}]}


def test_profile_edge_cases() -> None:
    """Cases ORCID's test record doesn't have, on JSON shaped like ORCID's."""
    person = {"name": {"given-names": {"value": "J"}, "credit-name": {"value": "J. Carberry"}}}
    this_year = {"year": {"value": str(date.today().year)}}
    groups = [
        employment("Brown University"),
        employment("Wesleyan University", end_date={"year": {"value": "1930"}}),  # past job
        employment("Brown University"),  # listed twice
        employment("Miskatonic University", end_date=this_year),  # ends later: current
    ]
    assert _profile(person, {"affiliation-group": groups}) == Profile(
        "J. Carberry",  # published name preferred
        ("Brown University", "Miskatonic University"),
    )
    assert _profile({"name": None}, {}) == Profile(None, ())  # name not public


def test_listed_keys() -> None:
    a, b = fingerprint(KEY_A), fingerprint(KEY_B)
    bio = (
        "I study ferns.\n"
        + gen_bio_key_text(
            [
                Key(KEY_A, "2026-11-23T18:00:00Z"),
                Key(KEY_B, "2026-05-06T17:00:00Z", "2026-11-23T18:00:00Z"),
            ]
        )
        + "SHA256:short adopted 2026-01-01T00:00:00Z, active\n"  # not a fingerprint
    )
    assert listed_keys(bio) == {a: None, b: "2026-11-23T18:00:00Z"}


def test_fetch_listed_keys() -> None:  # the real ORCID API
    assert fetch_listed_keys(CARBERRY) == {}  # a biography, but no Science Cove keys
    assert fetch_listed_keys("0000-0002-6814-660X") == {}  # a real record with no biography
