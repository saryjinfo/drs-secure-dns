"""DNS wire helpers for isolated runtime verification.

No network connections or filesystem writes.
"""

import ipaddress
import secrets
import struct

from dataclasses import dataclass


TYPE_A = 1
TYPE_AAAA = 28
TYPE_OPT = 41
TYPE_DNSKEY = 48


@dataclass(frozen=True)
class DNSQuery:
    transaction_id: int
    name: bytes
    qtype: int
    recursive: bool
    dnssec: bool
    checking_disabled: bool
    packet: bytes


@dataclass(frozen=True)
class DNSRecord:
    name: bytes
    rtype: int
    rclass: int
    ttl: int
    data: bytes


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encode_name(name):
    require(type(name) is str, "Invalid DNS name")

    if name == ".":
        return b"", b"\x00"

    if name.endswith("."):
        name = name[:-1]

    labels = name.lower().encode("ascii").split(b".")

    require(
        all(1 <= len(label) <= 63 for label in labels),
        "Invalid DNS label",
    )

    wire = b"".join(
        bytes([len(label)]) + label
        for label in labels
    ) + b"\x00"

    require(len(wire) <= 255, "DNS name too long")

    return b".".join(labels), wire


def build_query(
    name,
    qtype,
    *,
    recursive=False,
    dnssec=False,
    checking_disabled=False,
    transaction_id=None,
):
    require(
        type(qtype) is int
        and qtype in (TYPE_A, TYPE_AAAA, TYPE_DNSKEY),
        "Unsupported query type",
    )

    for value in (recursive, dnssec, checking_disabled):
        require(type(value) is bool, "Invalid query flag")

    require(
        not checking_disabled or (recursive and dnssec),
        "CD requires recursive DNSSEC query",
    )

    if transaction_id is None:
        transaction_id = secrets.randbelow(65536)

    require(
        type(transaction_id) is int
        and 0 <= transaction_id <= 65535,
        "Invalid transaction ID",
    )

    normalized, wire_name = encode_name(name)

    flags = 0

    if recursive:
        flags |= 0x0100

    if checking_disabled:
        flags |= 0x0010

    packet = (
        struct.pack(
            "!6H",
            transaction_id,
            flags,
            1, 0, 0,
            int(dnssec),
        )
        + wire_name
        + struct.pack("!HH", qtype, 1)
    )

    if dnssec:
        packet += (
            b"\x00"
            + struct.pack(
                "!HHIH", TYPE_OPT, 1232, 0x8000, 0
            )
        )

    return DNSQuery(
        transaction_id=transaction_id,
        name=normalized,
        qtype=qtype,
        recursive=recursive,
        dnssec=dnssec,
        checking_disabled=checking_disabled,
        packet=packet,
    )


def read_name(data, pos):
    labels = []
    visited = set()
    end = None
    wire_length = 1

    while True:
        require(
            0 <= pos < len(data),
            "DNS name out of bounds",
        )

        require(
            pos not in visited,
            "DNS compression loop",
        )

        visited.add(pos)
        size = data[pos]

        if size == 0:
            return (
                b".".join(labels).lower(),
                end if end is not None else pos + 1,
            )

        if size & 0xC0 == 0xC0:
            require(
                pos + 1 < len(data),
                "Truncated DNS pointer",
            )

            pointer = (
                ((size & 0x3F) << 8)
                | data[pos + 1]
            )

            require(
                12 <= pointer < pos,
                "Invalid DNS compression pointer",
            )

            if end is None:
                end = pos + 2

            pos = pointer
            continue

        require(size <= 63, "Invalid DNS label size")

        require(
            pos + size + 1 <= len(data),
            "Truncated DNS label",
        )

        wire_length += size + 1

        require(
            wire_length <= 255,
            "Expanded DNS name too long",
        )

        label = data[pos + 1:pos + 1 + size]

        require(
            b"." not in label,
            "Unsupported DNS label encoding",
        )

        labels.append(label)

        pos += size + 1


def read_record(data, pos):
    name, pos = read_name(data, pos)

    require(
        pos + 10 <= len(data),
        "Truncated resource record header",
    )

    rtype, rclass, ttl, length = struct.unpack_from(
        "!HHIH", data, pos
    )

    pos += 10

    require(
        pos + length <= len(data),
        "Truncated resource record data",
    )

    record = DNSRecord(
        name=name,
        rtype=rtype,
        rclass=rclass,
        ttl=ttl,
        data=data[pos:pos + length],
    )

    return record, pos + length


def parse_response(query, data):
    require(
        type(query) is DNSQuery,
        "Invalid query object",
    )

    require(
        type(data) is bytes
        and 12 <= len(data) <= 65535,
        "Invalid DNS response size",
    )

    ident, flags, qd, an, ns, ar = struct.unpack_from(
        "!6H", data
    )

    require(
        ident == query.transaction_id,
        "DNS transaction mismatch",
    )

    require(bool(flags & 0x8000), "Not a DNS response")
    require(not flags & 0x7800, "Unexpected DNS opcode")
    require(not flags & 0x0200, "Truncated DNS response")
    require(qd == 1, "Invalid question count")

    name, pos = read_name(data, 12)

    require(
        pos + 4 <= len(data),
        "Truncated DNS question",
    )

    qtype, qclass = struct.unpack_from("!HH", data, pos)
    pos += 4

    require(name == query.name, "Question name mismatch")

    require(
        (qtype, qclass) == (query.qtype, 1),
        "Question type or class mismatch",
    )

    require(
        bool(flags & 0x0100) == query.recursive,
        "RD flag mismatch",
    )

    require(
        bool(flags & 0x0010) == query.checking_disabled,
        "CD flag mismatch",
    )

    if query.recursive:
        require(
            bool(flags & 0x0080),
            "Recursion unavailable",
        )

    sections = []

    for count in (an, ns, ar):
        records = []

        for _ in range(count):
            record, pos = read_record(data, pos)
            records.append(record)

        sections.append(tuple(records))

    require(pos == len(data), "Trailing DNS response data")

    answers, authority, additional = sections

    require(
        not any(
            record.rtype == TYPE_OPT
            for record in answers + authority
        ),
        "Invalid OPT record location",
    )

    opt = [
        record for record in additional
        if record.rtype == TYPE_OPT
    ]

    require(len(opt) <= 1, "Multiple OPT records")

    rcode = flags & 15

    if opt:
        require(opt[0].name == b"", "Invalid OPT owner")
        require(
            ((opt[0].ttl >> 16) & 255) == 0,
            "Unsupported EDNS version",
        )

        rcode |= ((opt[0].ttl >> 24) & 255) << 4

    return {
        "rcode": rcode,
        "authenticated": bool(flags & 0x0020),
        "authoritative": bool(flags & 0x0400),
        "answers": answers,
        "authority": authority,
        "additional": additional,
    }


def matching_answers(query, result):
    return [
        record for record in result["answers"]
        if record.name == query.name
        and record.rtype == query.qtype
        and record.rclass == 1
    ]


def verify_local_answer(query, data, address):
    require(
        not query.recursive
        and not query.dnssec
        and not query.checking_disabled,
        "Invalid local test query",
    )

    expected = ipaddress.ip_address(address)

    require(
        query.qtype == (
            TYPE_A if expected.version == 4 else TYPE_AAAA
        ),
        "Address family mismatch",
    )

    result = parse_response(query, data)

    require(result["rcode"] == 0, "Expected NOERROR")
    require(result["authoritative"], "Expected AA flag")
    require(
        not result["authenticated"],
        "Unexpected AD flag",
    )

    records = matching_answers(query, result)

    require(
        len(result["answers"]) == 1
        and len(records) == 1,
        "Unexpected answer records",
    )

    require(
        records[0].data == expected.packed,
        "Unexpected DNS address",
    )

    return True


def verify_dnssec_answer(query, data, expected):
    require(
        query.recursive and query.dnssec,
        "DNSSEC query required",
    )

    require(
        expected in ("SECURE", "BOGUS", "CD"),
        "Invalid DNSSEC expectation",
    )

    require(
        query.checking_disabled == (expected == "CD"),
        "Invalid CD expectation",
    )

    result = parse_response(query, data)

    if expected == "BOGUS":
        require(
            result["rcode"] == 2,
            "Expected SERVFAIL",
        )

        require(
            not result["authenticated"],
            "Bogus response has AD flag",
        )

        require(
            not result["answers"],
            "Bogus response contains answers",
        )

        return True

    require(result["rcode"] == 0, "Expected NOERROR")

    records = matching_answers(query, result)

    require(bool(records), "Expected answer missing")

    if expected == "SECURE":
        require(
            query.qtype == TYPE_DNSKEY,
            "DNSKEY query required",
        )

        require(
            result["authenticated"],
            "AD flag missing",
        )

        require(
            all(
                len(record.data) > 4
                and record.data[2] == 3
                for record in records
            ),
            "Invalid DNSKEY data",
        )

    else:
        require(
            not result["authenticated"],
            "Unexpected AD flag in CD control",
        )

        require(
            query.qtype == TYPE_A,
            "CD control requires A query",
        )

        require(
            all(
                len(record.data) == 4
                for record in records
            ),
            "Invalid IPv4 answer",
        )

    return True
