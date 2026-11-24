"""Phone numbers: the detector where precision is hardest.

All numbers come from ranges reserved for fiction or documentation:
US 555-01xx, UK 020 7946 0xxx and 07700 900xxx (Ofcom drama numbers),
Australia 0491 570 xxx, Germany 030 23125 xxx, France 01 99 00 xx xx.
The same reserved numbers are written with Arabic-Indic and Persian digits
for the non-Western cases.
"""

import unittest

import support  # noqa: F401
from support import values

from blackbar import mask, scan


class PhonePositives(unittest.TestCase):
    def check(self, text, expected):
        self.assertEqual(values(text, "phone"), [expected], text)

    def test_international_plus(self):
        for number in [
            "+1 202 555 0147",
            "+1-202-555-0147",
            "+1 (202) 555-0147",
            "+12025550147",
            "+44 20 7946 0958",
            "+44 7700 900123",
            "+44 (0)20 7946 0958",
            "+61 491 570 156",
            "+49 30 23125 678",
            "+33 1 99 00 12 34",
            "+1.202.555.0147",
        ]:
            with self.subTest(number=number):
                self.check(f"Reach me at {number}, thanks.", number)
                self.check(f"({number})", number)

    def test_national_north_america(self):
        for number in ["(202) 555-0199", "202-555-0199", "202.555.0199", "1-202-555-0199", "202 555 0199"]:
            with self.subTest(number=number):
                self.check(f"My number is {number}.", number)

    def test_national_leading_zero(self):
        for number in ["020 7946 0321", "07700 900123", "0491 570 156", "030 23125 678", "01 99 00 12 34", "(020) 7946 0321"]:
            with self.subTest(number=number):
                self.check(f"Ring {number} after five", number)

    def test_keyword_makes_plain_digits_a_phone(self):
        self.check("Tel: 5550147", "5550147")
        self.check("phone 07700900123 (mobile)", "07700900123")
        self.check("call us on 02079460321", "02079460321")
        self.check("WhatsApp: 0491570156", "0491570156")
        self.check("Call 555-0123 ext 4", "555-0123")
        self.assertEqual(values("API call 5550123 failed; the call 1234567890 timed out", "phone"), [])

    def test_double_zero_prefix(self):
        self.check("dial 0044 20 7946 0958 from abroad", "0044 20 7946 0958")

    def test_arabic_indic_digits(self):
        self.check("اتصل بي على +١ ٢٠٢ ٥٥٥ ٠١٤٧ غدا", "+١ ٢٠٢ ٥٥٥ ٠١٤٧")
        self.check("رقم الجوال ٠٧٧٠٠ ٩٠٠١٢٣", "٠٧٧٠٠ ٩٠٠١٢٣")
        self.check("هاتف: ٠٧٧٠٠٩٠٠١٢٣", "٠٧٧٠٠٩٠٠١٢٣")
        self.check("الرقم ٠٢٠ ٧٩٤٦ ٠٣٢١ متاح", "٠٢٠ ٧٩٤٦ ٠٣٢١")

    def test_persian_digits(self):
        self.check("تلفن: +۴۴ ۲۰ ۷۹۴۶ ۰۹۵۸", "+۴۴ ۲۰ ۷۹۴۶ ۰۹۵۸")
        self.check("شماره ۰۷۷۰۰ ۹۰۰۱۲۳ است", "۰۷۷۰۰ ۹۰۰۱۲۳")

    def test_number_followed_by_a_date_is_not_absorbed(self):
        self.check("+1 202 555 0147 2024-01-15", "+1 202 555 0147")
        self.check("Phone: 202-555-0147 2024-01-15", "202-555-0147")

    def test_confidence_order(self):
        strong = scan("+44 20 7946 0958")[0].confidence
        weak = scan("020 7946 0321")[0].confidence
        self.assertGreater(strong, weak)


class PhoneNegatives(unittest.TestCase):
    def test_not_phones(self):
        for text in [
            "on 2024-01-15 at 10:30:45",
            "15/01/2024 and 01.02.2024 and 2024/01/15",
            "2024-01-15T10:30:45+0100",
            "20240115T103045Z",
            "epoch 1700000000 and 1700000000000 ms",
            "total $1,234.56 or 1 234 567,89 EUR",
            "price 1 234 567 890 SAR",
            "Order #1234567890",
            "order no. 0123 456 7890",
            "Invoice 2024-000123",
            "ticket 0412 345 6789",
            "ISBN 978-3-16-148410-0",
            "tracking 1Z999AA10123456784",
            "pi is 3.14159265358979",
            "1,000,000 rows in 0.123456789 s",
            "GMT+2 or UTC+0530",
            "5-10 business days",
            "screen 1920x1080, ratio 16:9",
            "lat 40.7128, lon -74.0060",
            "part no 202-555-0147",
            "ref: 020 7946 0321",
            "id=07700900123",
            "x = y +12345",
            "+1 day, +2 weeks",
            "SKU 0044 20 7946 0958",
            "رقم الطلب ٠١٢٣ ٤٥٦ ٧٨٩٠",
            "رقم الفاتورة: ٠٢٠ ٧٩٤٦ ٠٣٢١",
            "بتاريخ ٢٠٢٤-٠١-١٥ الساعة ١٠:٣٠",
            "المبلغ ١٢٣٤٥٦٧٨٩٠ ريال",
            "0123456789",
            "a 12345678 b",
            "1234 5678 9012 3456",
            "192.0.2.17",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "phone"), [])

    def test_documented_limits(self):
        # Honest limits, kept as tests so that a change is noticed.
        # 1. Unformatted national digits without a phone word are not flagged.
        self.assertEqual(values("reach me: 07700900123", "phone"), [])
        # 2. A grouped leading-zero number with no context is flagged, at
        #    modest confidence, even when it is something else.
        fs = scan("lot 0412 345 6789")
        self.assertEqual([f.kind for f in fs], ["phone"])
        self.assertLessEqual(fs[0].confidence, 0.7)


class PhoneStability(unittest.TestCase):
    def test_same_number_same_placeholder(self):
        text = "a +1 202-555-0147 b +1 202 555 0147 c +12025550147 d +١ ٢٠٢ ٥٥٥ ٠١٤٧ e 001 202 555 0147"
        m = mask("call " + text)
        self.assertEqual(m.text.count("[PHONE_1]"), 5)
        self.assertNotIn("[PHONE_2]", m.text)

    def test_different_numbers_differ(self):
        m = mask("+1 202 555 0147 and +1 202 555 0148")
        self.assertEqual(m.text, "[PHONE_1] and [PHONE_2]")


if __name__ == "__main__":
    unittest.main()
