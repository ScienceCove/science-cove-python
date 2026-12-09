import hashlib
from pathlib import Path

import pytest

from science_cove.records import InvalidRecordError, Record, file_sha256, make_record, parse_record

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
        RECORD + b"\n",  # blank line
        RECORD.replace(b"record: 1", b"record: 2"),
        RECORD.replace(b": ", b":  ", 1),
        RECORD.replace(b"orcid", b"ORCID"),
        RECORD.replace(b"\n", b" \n", 1),  # trailing space
        b"\n".join(reversed(RECORD.splitlines())) + b"\n",  # fields out of order
        REPLY_SWAPPED,
        RECORD + b"title: x\n",  # unknown field
        REPLY + f"in-reply-to-sha256: {PAPER}\n".encode(),  # repeated field
        RECORD + b"in-reply-to-sha256: \n",  # empty field
        b"\xef\xbb\xbf" + RECORD,  # UTF-8 byte order mark
    ],
)
def test_parse_rejects(data: bytes) -> None:
    with pytest.raises(InvalidRecordError, match="not a Science Cove work record"):
        parse_record(data)


def test_parse_rejects_bad_orcid() -> None:
    with pytest.raises(InvalidRecordError, match="isn't a valid ORCID"):
        parse_record(RECORD.replace(b"0097", b"0098"))


def test_file_sha256(tmp_path: Path) -> None:
    path = tmp_path / "paper.pdf"
    path.write_bytes(b"paper")
    assert file_sha256(path) == PAPER
