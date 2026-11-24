"""Positives and negatives for every detector except phone and secrets."""

import unittest

import support
from support import found, values

from blackbar import KINDS, resolve_kinds, scan
from blackbar.checks import IBAN_LENGTHS, card_brand, iban_ok, luhn_check_digit, luhn_ok


class EmailTests(unittest.TestCase):
    def test_positives(self):
        cases = {
            "write to jane.doe@example.com today": "jane.doe@example.com",
            "<bob+tag@mail.example.org>": "bob+tag@mail.example.org",
            "Contact: O'NEIL_99@Example.CO.UK.": "NEIL_99@Example.CO.UK",
            "mailto:first-last@sub.example.net,": "first-last@sub.example.net",
            "راسلني على sara@example.com، شكرا": "sara@example.com",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "email"), [expected])

    def test_negatives(self):
        for text in [
            "icon@2x.png and logo@3x.jpg",
            "ping @alice about it",
            "user@localhost",
            "a @ b . com",
            "price 5@ each",
            "pip install pkg@1.2.3",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "email"), [])

    def test_confidence(self):
        (f,) = scan("x jane@example.com y")
        self.assertEqual(f.kind, "email")
        self.assertGreaterEqual(f.confidence, 0.9)
        self.assertEqual(f.span, (2, 18))


class UrlTests(unittest.TestCase):
    def test_positives(self):
        cases = {
            "see https://example.com/a/b?c=1#d.": "https://example.com/a/b?c=1#d",
            "(http://example.org/x_(y))": "http://example.org/x_(y)",
            "[docs](https://docs.example.com/guide)": "https://docs.example.com/guide",
            "ftp://files.example.net/pub/a.txt, then": "ftp://files.example.net/pub/a.txt",
            "go to www.example.com/path now": "www.example.com/path",
            '{"url": "https://api.example.com/v1/items"}': "https://api.example.com/v1/items",
            "الرابط https://example.com/صفحة، انتهى": "https://example.com/صفحة",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "url"), [expected])

    def test_credentials_in_url_are_covered_by_the_url(self):
        text = "db: postgres://app:pw-example-1@db.example.com:5432/main"
        fs = scan(text)
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].kind, "url")
        self.assertGreaterEqual(fs[0].confidence, 0.95)
        self.assertEqual(text[fs[0].start:fs[0].end], "postgres://app:pw-example-1@db.example.com:5432/main")

    def test_credentials_alone_when_url_kind_is_off(self):
        text = "db: postgres://app:pw-example-1@db.example.com:5432/main"
        self.assertEqual(found(text, kinds=["secret"]), [("secret", "pw-example-1")])

    def test_negatives(self):
        for text in ["a://", "ratio 16:9 // comment", "http:// is a scheme", "see section 3://"]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "url"), [])


class DomainTests(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(found("the host db1.example.com is down"), [])

    def test_on_request(self):
        self.assertEqual(
            values("the host db1.example.com is down", "domain", kinds=["domain"]),
            ["db1.example.com"],
        )
        self.assertEqual(values("visit example.org.", "domain", kinds=["domain"]), ["example.org"])

    def test_negatives(self):
        for text in ["open file.txt and main.py", "os.path.join(a, b)", "e.g. this", "version 1.2.3", "obj.method()"]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "domain", kinds=["domain"]), [])

    def test_email_wins_over_its_domain(self):
        self.assertEqual(found("jane@example.com", kinds=["default", "domain"]), [("email", "jane@example.com")])


class IpTests(unittest.TestCase):
    def test_ipv4_positives(self):
        cases = {
            "host 192.0.2.17 down": "192.0.2.17",
            "from 198.51.100.4:8080": "198.51.100.4",
            "net 203.0.113.0/24": "203.0.113.0",
            "gateway=10.0.0.1.": "10.0.0.1",
            "[192.168.1.20]": "192.168.1.20",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "ip"), [expected])

    def test_ipv4_negatives(self):
        for text in [
            "version 1.2.3.4 released",
            "v2.10.0.1",
            "Chrome/120.0.0.0 Safari/537.36",
            "build: 4.18.0.240",
            "1.2.3.4-beta",
            "listen on 127.0.0.1 or 0.0.0.0",
            "mask 255.255.255.0",
            "999.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "01.02.03.04",
            "section 3.14.15.926",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "ip"), [])

    def test_ipv4_bare_small_numbers_are_low_confidence(self):
        # Honest limit: without context this could be an address or a version.
        (f,) = scan("see 1.2.3.4 for details")
        self.assertEqual(f.kind, "ip")
        self.assertLess(f.confidence, 0.7)
        self.assertEqual(scan("see 1.2.3.4 for details", min_confidence=0.7), [])

    def test_ipv6_positives(self):
        cases = {
            "addr 2001:db8::1 ok": "2001:db8::1",
            "[2001:db8:0:1::a]:443": "2001:db8:0:1::a",
            "full 2001:0db8:0000:0000:0000:0000:0000:0001.": "2001:0db8:0000:0000:0000:0000:0000:0001",
            "peer 2001:DB8:AB::42: timeout": "2001:DB8:AB::42",
            "mapped ::ffff:192.0.2.1 here": "::ffff:192.0.2.1",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "ip"), [expected])

    def test_ipv6_negatives(self):
        for text in ["at 12:30:45", "std::vector<int>", "ratio 1:2:3", "::1 is loopback", "a::", "10:00:00:00"]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "ip"), [])


class MacTests(unittest.TestCase):
    def test_positives(self):
        for mac in ["00:00:5E:00:53:AF", "00-00-5e-00-53-01", "0000.5e00.53af"]:
            with self.subTest(mac=mac):
                self.assertEqual(values(f"nic {mac} up", "mac"), [mac])

    def test_negatives(self):
        for text in [
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "00:00:5E:00:53",
            "00:00:5E:00:53:AF:01",
            "time 12:30:45",
            "zz:00:5E:00:53:AF",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "mac"), [])


class CardTests(unittest.TestCase):
    def test_public_test_numbers(self):
        for number in support.TEST_CARDS:
            with self.subTest(number=number):
                self.assertTrue(luhn_ok(number))
                self.assertEqual(values(f"card {number}.", "card"), [number])

    def test_grouped_and_generated(self):
        generated = support.fake_card("400000")
        self.assertTrue(luhn_ok(generated))
        for text, expected in {
            "pay with 4111 1111 1111 1111 please": "4111 1111 1111 1111",
            "pay with 4111-1111-1111-1111": "4111-1111-1111-1111",
            "amex 3782 822463 10005": "3782 822463 10005",
            f"n={generated}": generated,
            "البطاقة ٤١١١ ١١١١ ١١١١ ١١١١": "٤١١١ ١١١١ ١١١١ ١١١١",
        }.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "card"), [expected])

    def test_negatives(self):
        for text in [
            "4111 1111 1111 1112",  # Luhn fails
            "1234 5678 9012 3456",
            "0000 0000 0000 0000",
            "9999999999999995",  # passes Luhn, unknown prefix
            "timestamp 1700000000000",
            "4111 1111-1111 1111",  # mixed separators
            "id 41111111111111112222",
            "4 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "card"), [])

    def test_helpers(self):
        self.assertEqual(luhn_check_digit("411111111111111"), "1")
        self.assertEqual(card_brand("4111111111111111"), "visa")
        self.assertEqual(card_brand("378282246310005"), "amex")
        self.assertIsNone(card_brand("9999999999999995"))


class IbanTests(unittest.TestCase):
    def test_computed_ibans(self):
        for iban in (support.GB_IBAN, support.DE_IBAN, support.SA_IBAN):
            with self.subTest(iban=iban):
                self.assertTrue(iban_ok(iban))
                self.assertEqual(len(iban), IBAN_LENGTHS[iban[:2]])
                self.assertEqual(values(f"IBAN: {iban}.", "iban"), [iban])

    def test_spaced(self):
        spaced = support.fake_iban("GB", "TEST00001234567890", spaced=True)
        self.assertEqual(values(f"pay to {spaced} and confirm", "iban"), [spaced])
        self.assertEqual(values(f"الآيبان {spaced}", "iban"), [spaced])

    def test_unknown_country_checksum_only(self):
        iban = support.fake_iban("ZZ", "0000TEST00001234")
        fs = [f for f in scan(f"acct {iban} ok") if f.kind == "iban"]
        self.assertEqual(len(fs), 1)
        self.assertLess(fs[0].confidence, 0.7)

    def test_negatives(self):
        good = support.GB_IBAN
        bad_check = good[:2] + ("00" if good[2:4] != "00" else "01") + good[4:]
        for text in [
            bad_check,
            good[:-1],  # wrong length for the country
            good + "9",
            "GB12 is a postcode area",
            "AB12 3456",
            good.lower(),
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "iban"), [])


class UserPathTests(unittest.TestCase):
    def test_positives(self):
        cases = {
            r"C:\Users\jdoe\AppData\Local": "jdoe",
            r"at C:\Users\Jane Doe\Desktop\a.txt": "Jane Doe",
            r'"C:\\Users\\jdoe\\x.json"': "jdoe",
            "c:/Users/jdoe/project": "jdoe",
            "/home/alice/.ssh/config": "alice",
            "cd /Users/bob.": "bob",
            "/mnt/c/Users/carol/src": "carol",
            r"D:\Users\dave": "dave",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "user"), [expected])

    def test_only_the_name_is_masked(self):
        from blackbar import mask

        self.assertEqual(mask(r"C:\Users\jdoe\AppData").text, r"C:\Users\[USER_1]\AppData")
        self.assertEqual(mask("/home/alice/.ssh").text, "/home/[USER_1]/.ssh")

    def test_negatives(self):
        for text in [
            r"C:\Users\Public\Documents",
            r"C:\Users\Default",
            "/home/user/file",
            "/home/runner/work",
            r"C:\Windows\System32",
            "https://example.com/home/about",
            "site.example.com/Users/list",
            "/homepage/alice",
            r"C:\Users\%USERNAME%\x",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "user", kinds=["user"]), [])


class UuidAndDefaultsTests(unittest.TestCase):
    UUID = "123e4567-e89b-12d3-a456-426614174000"

    def test_not_masked_by_default(self):
        text = f"request {self.UUID} born 1990-05-17, total 12345 items, 42 retries"
        self.assertEqual(found(text), [])

    def test_uuid_on_request(self):
        self.assertEqual(values(f"id {self.UUID}", "uuid", kinds=["uuid"]), [self.UUID])
        self.assertEqual(values("id 123e4567-e89b-12d3-a456", "uuid", kinds=["uuid"]), [])


class KindSelectionTests(unittest.TestCase):
    def test_default_set(self):
        self.assertEqual(
            resolve_kinds(None),
            frozenset({"email", "url", "ip", "mac", "phone", "card", "iban", "secret", "user", "term"}),
        )

    def test_words_and_aliases(self):
        self.assertEqual(resolve_kinds("email, ipv4"), frozenset({"email", "ip"}))
        self.assertEqual(resolve_kinds(["all"]), frozenset(KINDS))
        self.assertIn("uuid", resolve_kinds(["default", "uuid"]))

    def test_unknown_kind(self):
        with self.assertRaises(ValueError):
            resolve_kinds(["emial"])

    def test_kinds_filter(self):
        text = "jane@example.com at 192.0.2.1"
        self.assertEqual(found(text, kinds=["ip"]), [("ip", "192.0.2.1")])

    def test_findings_never_overlap_and_are_sorted(self):
        text = "https://jane@example.com/x 192.0.2.1 jane@example.com +1 202 555 0147"
        fs = scan(text, kinds="all")
        for a, b in zip(fs, fs[1:]):
            self.assertLessEqual(a.end, b.start)
        for f in fs:
            self.assertTrue(0.0 <= f.confidence <= 1.0)


if __name__ == "__main__":
    unittest.main()
