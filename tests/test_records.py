import hashlib
from pathlib import Path

import pytest

from scicove.records import (
    KNOWN_HINTS,
    InvalidRecordError,
    NewerRecordError,
    Record,
    file_sha256,
    make_record,
    parse_doi,
    parse_record,
)

ORCID = "0000-0002-1825-0097"
ORCID_X = "0000-0002-1694-233X"  # check digit X
PAPER = hashlib.sha256(b"paper").hexdigest()
REVIEW = hashlib.sha256(b"review").hexdigest()

RECORD = f"sciencecove-record: 1\norcid: {ORCID}\ncontent-sha256: {PAPER}\n".encode()
REPLY = RECORD.replace(PAPER.encode(), REVIEW.encode()) + f"in-reply-to-sha256: {PAPER}\n".encode()
# The same reply with in-reply-to-sha256 before content-sha256.
REPLY_SWAPPED = b"\n".join([*REPLY.splitlines()[:2], *REPLY.splitlines()[:1:-1]]) + b"\n"


def test_round_trip() -> None:
    assert make_record(Record(ORCID, PAPER)) == RECORD
    assert parse_record(RECORD) == Record(ORCID, PAPER)


def test_round_trip_reply() -> None:
    assert make_record(Record(ORCID, REVIEW, PAPER)) == REPLY
    assert parse_record(REPLY) == Record(ORCID, REVIEW, PAPER)


def test_check_digit_x() -> None:
    record = Record(ORCID_X, PAPER)
    assert parse_record(make_record(record)) == record


@pytest.mark.parametrize(
    "record",
    [
        Record("0000-0002-1694-233x", PAPER),  # lowercase x
        Record("0000-0002-1825-0098", PAPER),  # wrong check digit
        Record(f"https://orcid.org/{ORCID}", PAPER),
        Record(ORCID, PAPER.upper()),
        Record(ORCID, PAPER[:-1]),
        Record(ORCID, PAPER, ""),
        Record(ORCID, f"{PAPER}\nin-reply-to-sha256: {REVIEW}"),  # a line smuggled into a field
        Record(f"{ORCID}é", PAPER),  # not ASCII
        Record(f"{ORCID}\ud800", PAPER),  # unpaired surrogate: can't even be encoded
    ],
)
def test_make_rejects(record: Record) -> None:
    with pytest.raises(InvalidRecordError, match="invalid record"):
        make_record(record)


def test_rejects_crlf() -> None:
    with pytest.raises(InvalidRecordError, match="CRLF"):
        parse_record(RECORD.replace(b"\n", b"\r\n"))


@pytest.mark.parametrize(
    "data",
    [
        b"",
        RECORD[:-1],  # no final newline
        RECORD.replace(b": ", b":  ", 1),
        RECORD.replace(b"orcid", b"ORCID"),
        RECORD.replace(b"\n", b" \n", 1),  # trailing space
        b"\n".join(reversed(RECORD.splitlines())) + b"\n",  # fields out of order
        REPLY_SWAPPED,
        b"\xef\xbb\xbf" + RECORD,  # UTF-8 byte order mark
    ],
)
def test_parse_rejects(data: bytes) -> None:
    with pytest.raises(InvalidRecordError, match="not a Science Cove work record"):
        parse_record(data)


def test_parse_rejects_bad_orcid() -> None:
    with pytest.raises(InvalidRecordError, match="isn't a valid ORCID"):
        parse_record(RECORD.replace(b"0097", b"0098"))


DOI = "10.64898/2026.12.12.773582"
HINTS = (("content-doi", "10.5281/zenodo.123"), ("in-reply-to-doi", DOI))


def test_round_trip_hints() -> None:
    record = Record(ORCID, REVIEW, PAPER, HINTS)
    data = make_record(record)
    assert data == REPLY + f"content-doi: 10.5281/zenodo.123\nin-reply-to-doi: {DOI}\n".encode()
    assert parse_record(data) == record
    assert record.hint("in-reply-to-doi") == DOI
    assert record.hint("content-doi") == "10.5281/zenodo.123"
    assert Record(ORCID, PAPER).hint("content-doi") is None


@pytest.mark.parametrize(
    ("extra", "hints"),
    [
        (b"title: x\n", (("title", "x"),)),  # unknown: kept, for verify to list
        (b"a-note: two  words\n", (("a-note", "two  words"),)),  # spaces inside a value
        (b"content-doi: Not a DOI\n", (("content-doi", "Not a DOI"),)),  # verify flags it
        (b"x2: ~!\nz: :\n", (("x2", "~!"), ("z", ":"))),
        (b"z: 1\na: 2\n", (("z", "1"), ("a", "2"))),  # any order, kept as written
    ],
)
def test_parse_keeps_hints(extra: bytes, hints: tuple[tuple[str, str], ...]) -> None:
    assert parse_record(RECORD + extra) == Record(ORCID, PAPER, None, hints)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (RECORD + b"\n", "isn't a well-formed hint"),  # blank line
        (RECORD + b"Title: x\n", "isn't a well-formed hint"),
        (RECORD + b"title: x \n", "isn't a well-formed hint"),  # trailing space
        (RECORD + b"title:  x\n", "isn't a well-formed hint"),  # leading space in the value
        (RECORD + b"title: \n", "isn't a well-formed hint"),  # empty value
        (RECORD + b"title:x\n", "isn't a well-formed hint"),
        (RECORD + b"title: a\tb\n", "isn't a well-formed hint"),
        (RECORD + "title: é\n".encode(), "isn't a well-formed hint"),
        (RECORD + b"-title: x\n", "isn't a well-formed hint"),
        (RECORD + b"ti--tle: x\n", "isn't a well-formed hint"),
        (RECORD + b"a: x\na: y\n", "hint a is repeated"),
        (RECORD + b"a: x\nb: x\na: x\n", "hint a is repeated"),  # not next to each other
        (RECORD + b"title: x", "not a Science Cove work record"),  # no final newline
        (REPLY + f"in-reply-to-sha256: {PAPER}\n".encode(), "repeated or out of place"),
        (RECORD + b"in-reply-to-sha256: \n", "isn't a well-formed hint"),  # empty core field
        (RECORD + b"in-reply-to-sha256: x\n", "repeated or out of place"),  # bad core field
        (RECORD + f"a: x\nin-reply-to-sha256: {PAPER}\n".encode(), "repeated or out of place"),
        (RECORD + f"orcid: {ORCID}\n".encode(), "repeated or out of place"),
    ],
)
def test_parse_rejects_bad_hints(data: bytes, message: str) -> None:
    with pytest.raises(InvalidRecordError, match=message):
        parse_record(data)


def test_parse_names_a_newer_version() -> None:
    with pytest.raises(NewerRecordError, match=r"version 2 record; this verifier reads version 1"):
        parse_record(RECORD.replace(b"record: 1", b"record: 2"))


def test_a_leading_zero_is_malformed_not_newer() -> None:
    with pytest.raises(InvalidRecordError) as raised:
        parse_record(RECORD.replace(b"record: 1", b"record: 01"))
    assert not isinstance(raised.value, NewerRecordError)


def test_make_keeps_the_hints_order() -> None:
    record = Record(ORCID, PAPER, None, (("in-reply-to-doi", DOI), ("content-doi", DOI)))
    data = make_record(record)
    assert data.endswith(f"in-reply-to-doi: {DOI}\ncontent-doi: {DOI}\n".encode())
    assert parse_record(data) == record


@pytest.mark.parametrize(
    "hints",
    [
        (("content-doi", DOI), ("content-doi", DOI)),
        (("content-doi", f"{DOI}\ntitle: x"),),  # a line smuggled into a value
        (("content-doi", ""),),
        (("title", "é"),),
        (("orcid", ORCID),),  # a core field's name
        (("Title", "x"),),
    ],
)
def test_make_rejects_bad_hints(hints: tuple[tuple[str, str], ...]) -> None:
    with pytest.raises(InvalidRecordError, match="invalid record"):
        make_record(Record(ORCID, PAPER, None, hints))


def test_known_hints_values() -> None:
    for name in ("content-doi", "in-reply-to-doi"):
        rule = KNOWN_HINTS[name]
        assert rule.kind == "DOI"
        assert rule.accepts(DOI)
        assert not rule.accepts("10.5281/Zenodo.123")  # records write DOIs in lowercase
        assert not rule.accepts(f"https://doi.org/{DOI}")  # and bare
    assert "title" not in KNOWN_HINTS  # unknown hints are never judged


HANDBOOK_DOI = "10.26321/%c3%a1.guti%c3%a9rrez.zarza.02.2018.03"  # its á.gutiérrez example


@pytest.mark.parametrize(
    "value",
    [HANDBOOK_DOI, "10.1/a%25b", "10.1/a%20b", "10.1/%f0%9f%94%ac", "10.1000.10/abc<>;"],
)
def test_doi_accepts_encoded(value: str) -> None:
    assert KNOWN_HINTS["content-doi"].accepts(value)


@pytest.mark.parametrize(
    "value",
    [
        "10.1/%C3%A1",  # hex in lowercase, so each DOI has one form
        "10.1/%41",  # "A" isn't encoded
        "10.1/a%2fb",  # nor is "/"
        "10.1/a%",
        "10.1/a%zz",
        "10.1/%0a",
        "10.1/%c3",  # half a character
        "10.1/%a1",  # a continuation byte on its own
        "10.1/%c0%af",  # an overlong "/"
        "10.1/%ed%a0%80",  # a UTF-16 surrogate
        "10.1/a b",
    ],
)
def test_doi_rejects_bad_encoding(value: str) -> None:
    assert not KNOWN_HINTS["content-doi"].accepts(value)


@pytest.mark.parametrize(
    ("text", "doi"),
    [
        (DOI, DOI),
        ("10.5281/Zenodo.123", "10.5281/zenodo.123"),
        (" https://doi.org/10.5281/zenodo.123 ", "10.5281/zenodo.123"),
        ("HTTPS://DOI.ORG/10.5281/zenodo.123", "10.5281/zenodo.123"),
        ("https://dx.doi.org/10.5281/zenodo.123", "10.5281/zenodo.123"),
        ("doi:10.48550/arXiv.2101.09378", "10.48550/arxiv.2101.09378"),
        ("DOI: 10.5281/zenodo.123", "10.5281/zenodo.123"),  # as printed on papers
        ("http://dx.doi.org/10.5281/zenodo.123", "10.5281/zenodo.123"),
        ("https://www.doi.org/10.5281/zenodo.123", "10.5281/zenodo.123"),
        ("doi.org/10.5281/zenodo.123", "10.5281/zenodo.123"),
        ("https://doi.org/10.1000/456%23789", "10.1000/456#789"),  # a link encodes "#"
        ("https://doi.org/10.1093/NAR%2Fgkab1112", "10.1093/nar/gkab1112"),
        ("https://doi.org/10.1/a+b", "10.1/a+b"),  # "+" is a DOI's own, not a space
        ("10.1/50%", "10.1/50%25"),  # not a link, and no escape: the % is the DOI's own
        ("doi:10.1/a%zz", "10.1/a%25zz"),
        ("https://doi.org/10.1/a%2523b", "10.1/a%2523b"),
        ("https://doi.org/10.1/a%20b", "10.1/a%20b"),  # a link can give a DOI's own space
        ("https://doi.org/10.26321/%C3%A1.guti%C3%A9rrez.zarza.02.2018.03", HANDBOOK_DOI),
        ("https://doi.org/10.1/%C3%81", "10.1/%c3%81"),  # Á: not lowercased, a different DOI
        ("10.1000.10/abc<>;", "10.1000.10/abc<>;"),  # subdivided registrant; odd characters
    ],
)
def test_parse_doi(text: str, doi: str) -> None:
    assert parse_doi(text) == doi


@pytest.mark.parametrize(
    "text",
    [
        *("", "zenodo.123", "10.5281", "10.5281/", "10.abc/x", "11.1/x"),
        "https://zenodo.org/records/123",
        "https://doi.org/",
        "doi:",
        "https://doi.org/doi:10.1/x",  # one prefix only
    ],
)
def test_parse_doi_rejects(text: str) -> None:
    with pytest.raises(InvalidRecordError, match="isn't a DOI"):
        parse_doi(text)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("10.1/a b", "it has a space"),
        ("doi: 10.1/a b", "it has a space"),
        ("https://doi.org/10.1/a b", "it has a space"),  # a link's own space is %20
        ("10.1000/456%23789", "is unclear: %23 could be part of the DOI"),
        ("doi:10.26321/%C3%A1.x", "is unclear: %C3"),
        ("https://doi.org/10.1/a%0Ab", r"don't print \(U\+000A\)"),  # a line break
        ("https://doi.org/10.1/a%E2%80%AEb", r"don't print \(U\+202E\)"),  # reverses text
        ("10.1/a\u00a0b", "it has a space"),  # a no-break space, as PDFs often have
        ("10.1/é", r"outside ASCII \(U\+00E9\)"),
        ("10.1/a\u2010b", r"outside ASCII \(U\+2010\)"),  # a hyphen that isn't "-"
        ("10.1/a\u200bb", r"outside ASCII \(U\+200B\)"),  # a zero-width space
        ("https://doi.org/10.1/é", r"outside ASCII \(U\+00E9\)"),  # a link, but not encoded
    ],
)
def test_parse_doi_says_why(text: str, message: str) -> None:
    with pytest.raises(InvalidRecordError, match=message):
        parse_doi(text)


def test_parse_doi_rejects_a_link_to_invalid_utf8() -> None:
    with pytest.raises(InvalidRecordError, match="invalid UTF-8"):
        parse_doi("https://doi.org/10.1/%FF")


def test_file_sha256(tmp_path: Path) -> None:
    path = tmp_path / "paper.pdf"
    path.write_bytes(b"paper")
    assert file_sha256(path) == PAPER
