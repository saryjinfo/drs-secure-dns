import ipaddress
import struct
import unittest

from core.runtime_dns import (
    TYPE_A,
    TYPE_AAAA,
    TYPE_DNSKEY,
    build_query,
    parse_response,
    read_name,
    verify_local_answer,
    verify_dnssec_answer,
)


def response(
    query,
    *,
    flags=0x8400,
    records=(),
    extra=b"",
):
    question = query.packet[12:]

    if query.dnssec:
        question = question[:-11]

    return (
        struct.pack(
            "!6H",
            query.transaction_id,
            flags,
            1, len(records), 0, 0,
        )
        + question
        + b"".join(records)
        + extra
    )


def record(rtype, data, owner=b"\xc0\x0c"):
    return (
        owner
        + struct.pack(
            "!HHIH", rtype, 1, 60, len(data)
        )
        + data
    )


class RuntimeDNSTests(unittest.TestCase):

    def local(self, qtype=TYPE_A):
        return build_query(
            "sandbox.test.",
            qtype,
            transaction_id=0x4452,
        )

    def recursive(self, qtype=TYPE_DNSKEY, cd=False):
        return build_query(
            "se.",
            qtype,
            recursive=True,
            dnssec=True,
            checking_disabled=cd,
            transaction_id=0x4452,
        )

    def ipv4(self):
        return record(
            TYPE_A,
            ipaddress.ip_address("192.0.2.10").packed,
        )

    def test_query_wire(self):
        query = self.local()

        self.assertEqual(
            query.packet,
            b"\x44\x52\x00\x00\x00\x01"
            b"\x00\x00\x00\x00\x00\x00"
            b"\x07sandbox\x04test\x00"
            b"\x00\x01\x00\x01",
        )

    def test_root_query(self):
        query = build_query(".", TYPE_DNSKEY)
        self.assertEqual(query.name, b"")
        self.assertEqual(query.packet[12], 0)

    def test_dnssec_edns(self):
        query = self.recursive()

        self.assertEqual(
            query.packet[-11:],
            b"\x00" + struct.pack(
                "!HHIH", 41, 1232, 0x8000, 0
            ),
        )

    def test_invalid_names(self):
        for name in ("", "a..b", "x" * 64, ".."):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    build_query(name, TYPE_A)

    def test_invalid_type(self):
        for value in (True, 0, 65536, 255):
            with self.assertRaises(ValueError):
                build_query("sandbox.test", value)

    def test_invalid_flags(self):
        with self.assertRaises(ValueError):
            build_query(
                "sandbox.test", TYPE_A, recursive=1
            )

    def test_invalid_cd(self):
        with self.assertRaises(ValueError):
            build_query(
                "sandbox.test",
                TYPE_A,
                checking_disabled=True,
            )

    def test_local_ipv4(self):
        query = self.local()

        self.assertTrue(
            verify_local_answer(
                query,
                response(
                    query, records=(self.ipv4(),)
                ),
                "192.0.2.10",
            )
        )

    def test_local_ipv6(self):
        query = self.local(TYPE_AAAA)

        rr = record(
            TYPE_AAAA,
            ipaddress.ip_address("2001:db8::10").packed,
        )

        self.assertTrue(
            verify_local_answer(
                query,
                response(query, records=(rr,)),
                "2001:db8::10",
            )
        )

    def test_wrong_address(self):
        query = self.local()

        with self.assertRaises(ValueError):
            verify_local_answer(
                query,
                response(
                    query, records=(self.ipv4(),)
                ),
                "192.0.2.11",
            )

    def test_wrong_transaction(self):
        query = self.local()
        data = response(query)

        with self.assertRaises(ValueError):
            parse_response(
                query, b"\x00\x00" + data[2:]
            )

    def test_wrong_question(self):
        query = self.local()

        data = response(query).replace(
            b"sandbox", b"invalid", 1
        )

        with self.assertRaises(ValueError):
            parse_response(query, data)

    def test_truncated_flag(self):
        query = self.local()

        with self.assertRaises(ValueError):
            parse_response(
                query,
                response(query, flags=0x8600),
            )

    def test_truncated_record(self):
        query = self.local()

        data = response(
            query, records=(self.ipv4(),)
        )

        with self.assertRaises(ValueError):
            parse_response(query, data[:-1])

    def test_trailing_data(self):
        query = self.local()

        with self.assertRaises(ValueError):
            parse_response(
                query,
                response(query, extra=b"x"),
            )

    def test_compression_loop(self):
        with self.assertRaises(ValueError):
            read_name(b"\x00" * 12 + b"\xc0\x0c", 12)

    def test_forward_pointer(self):
        with self.assertRaises(ValueError):
            read_name(
                b"\x00" * 12 + b"\xc0\x0e\x00",
                12,
            )

    def test_wrong_answer_owner(self):
        query = self.local()

        rr = record(
            TYPE_A,
            b"\xc0\x00\x02\x0a",
            owner=b"\x05wrong\x04test\x00",
        )

        with self.assertRaises(ValueError):
            verify_local_answer(
                query,
                response(query, records=(rr,)),
                "192.0.2.10",
            )

    def test_secure_dnskey(self):
        query = self.recursive()

        rr = record(
            TYPE_DNSKEY,
            b"\x01\x01\x03\x08" + b"x" * 32,
        )

        self.assertTrue(
            verify_dnssec_answer(
                query,
                response(
                    query,
                    flags=0x81A0,
                    records=(rr,),
                ),
                "SECURE",
            )
        )

    def test_missing_ad(self):
        query = self.recursive()

        rr = record(
            TYPE_DNSKEY,
            b"\x01\x01\x03\x08" + b"x" * 32,
        )

        with self.assertRaises(ValueError):
            verify_dnssec_answer(
                query,
                response(
                    query,
                    flags=0x8180,
                    records=(rr,),
                ),
                "SECURE",
            )

    def test_bogus_servfail(self):
        query = self.recursive(TYPE_A)

        self.assertTrue(
            verify_dnssec_answer(
                query,
                response(query, flags=0x8182),
                "BOGUS",
            )
        )

    def test_bogus_noerror_rejected(self):
        query = self.recursive(TYPE_A)

        with self.assertRaises(ValueError):
            verify_dnssec_answer(
                query,
                response(query, flags=0x8180),
                "BOGUS",
            )

    def test_cd_control(self):
        query = self.recursive(TYPE_A, cd=True)

        self.assertTrue(
            verify_dnssec_answer(
                query,
                response(
                    query,
                    flags=0x8190,
                    records=(self.ipv4(),),
                ),
                "CD",
            )
        )

    def test_cd_ad_rejected(self):
        query = self.recursive(TYPE_A, cd=True)

        with self.assertRaises(ValueError):
            verify_dnssec_answer(
                query,
                response(
                    query,
                    flags=0x81B0,
                    records=(self.ipv4(),),
                ),
                "CD",
            )


if __name__ == "__main__":
    unittest.main()
