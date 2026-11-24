"""Property-style round trip: unmask(mask(t).text, vault) == t.

A seeded generator mixes English and Arabic prose with fake values.  The one
documented exception to the exact round trip (the same value written in two
spellings) is avoided here by never putting two spellings of one value in a
text; it has its own test in test_core.py.
"""

import random
import unittest

import support

from blackbar import Vault, mask, unmask
from blackbar.normalize import normalize

PROSE_EN = [
    "Hi team,", "please see below.", "The customer wrote again on 2024-01-15 at 10:30.",
    "Order #1234567890 was shipped; total $1,234.56.", "Thanks!", "Can you check the logs?",
    "It failed 3 times (see ticket 4821).", "Version 2.4.1 is deployed.", "Line one\nline two\r\nline three",
    "Tabs\tand  double spaces.", "Quote: \"done\" and 'done'.", "Brackets [like this] and [1] and (that).",
    "Emoji-free, but with accents: café, naïve, Zürich.", "50% off — today only…", "",
]
PROSE_AR = [
    "مرحبا،", "يرجى مراجعة التفاصيل أدناه.", "تم استلام الطلب رقم ١٢٣٤٥ بتاريخ ٢٠٢٤-٠١-١٥.",
    "شكرا جزيلا لكم.", "هل يمكن التحقق من السجلات؟", "المبلغ الإجمالي ٥٠٠ ريال.",
    "العميل ينتظر الرد منذ ٣ أيام.", "ملاحظة: الخادم يعمل بالإصدار 2.4.1.",
]
JOINERS = [" ", " ", "\n", "\n\n", ": ", " - ", "، ", ", ", " (", ") ", "\t", " | "]


def value_pool():
    """(kind, value, strong) triples.  strong: must never survive masking."""
    pool = [
        ("email", "jane.doe@example.com", True),
        ("email", "support+billing@example.org", True),
        ("email", "ahmad@mail.example.net", True),
        ("url", "https://portal.example.com/cases/4821?tab=notes", True),
        ("url", "postgres://app:pw-example-1@db.example.com:5432/main", True),
        ("ip", "192.0.2.17", True),
        ("ip", "198.51.100.200", True),
        ("ip", "2001:db8:0:1::a", True),
        ("mac", "00:00:5E:00:53:AF", True),
        ("phone", "+1 202 555 0147", True),
        ("phone", "(202) 555-0199", True),
        ("phone", "+44 20 7946 0958", True),
        ("phone", "+٦١ ٤٩١ ٥٧٠ ١٥٦", True),
        ("phone", "07700 900123", False),
        ("card", "4111 1111 1111 1111", True),
        ("card", "5555555555554444", True),
        ("iban", support.GB_IBAN, True),
        ("iban", support.fake_iban("DE", "000000000012345678", spaced=True), True),
        ("secret", support.SK_TOKEN, True),
        ("secret", support.GH_TOKEN, True),
        ("secret", support.fake_jwt(), True),
        ("secret", "password=" + "Example-Pass-7", False),
        ("user", "C:\\Users\\jdoe\\Documents\\report.docx", False),
        ("user", "/home/alice/projects/x", False),
        ("term", "Acme Logistics", True),
        ("term", "شركة النور", True),
        ("term", "Иван Петров", True),
    ]
    return pool


TERMS = ["Acme Logistics", "شركة النور", "Иван Петров"]


def generate(rng: random.Random):
    """One random text and the values that were put into it."""
    pool = value_pool()
    picked, seen = [], set()
    for kind, value, strong in rng.sample(pool, rng.randint(0, 7)):
        key = (kind, normalize(kind, value))
        if key not in seen:
            seen.add(key)
            picked.append((kind, value, strong))
    parts = []
    for item in picked * rng.randint(1, 2):
        parts.append(rng.choice(PROSE_EN + PROSE_AR))
        parts.append(rng.choice(JOINERS))
        parts.append(item[1])
        parts.append(rng.choice(JOINERS))
    parts.append(rng.choice(PROSE_EN + PROSE_AR))
    return "".join(parts), picked


class RoundTripProperty(unittest.TestCase):
    N = 600

    def test_round_trip_and_no_strong_value_survives(self):
        rng = random.Random(20260101)
        masked_values = 0
        for i in range(self.N):
            text, picked = generate(rng)
            m = mask(text, terms=TERMS)
            self.assertTrue(m.exact, f"case {i}")
            self.assertEqual(unmask(m.text, m.vault), text, f"case {i}: {text!r}")
            for kind, value, strong in picked:
                if strong:
                    self.assertNotIn(value, m.text, f"case {i}: {kind} survived in {m.text!r}")
            masked_values += len(m.findings)
        self.assertGreater(masked_values, self.N)  # the generator really exercises masking

    def test_round_trip_with_one_shared_vault(self):
        rng = random.Random(7)
        vault = Vault()
        pairs = []
        for _ in range(150):
            text, _ = generate(rng)
            pairs.append((text, mask(text, terms=TERMS, vault=vault).text))
        for text, masked in pairs:  # restored at the end, with the fully grown vault
            self.assertEqual(unmask(masked, vault), text)

    def test_round_trip_keyed(self):
        rng = random.Random(99)
        vault = Vault(key="test-key-" + "0" * 16)
        for _ in range(150):
            text, _ = generate(rng)
            m = mask(text, terms=TERMS, vault=vault)
            self.assertEqual(unmask(m.text, vault), text)

    def test_round_trip_all_kinds_on_noise(self):
        # Random printable noise: whatever gets detected must still restore exactly.
        rng = random.Random(4242)
        alphabet = "abcdefXYZ0123456789 .:-_/@+()[]=\n\\٠١٢٣٤٥ابتث"
        for i in range(400):
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 200)))
            m = mask(text, kinds="all")
            if m.exact:
                self.assertEqual(unmask(m.text, m.vault), text, f"case {i}: {text!r}")

    def test_masking_twice_changes_nothing(self):
        rng = random.Random(5)
        for _ in range(100):
            text, _ = generate(rng)
            vault = Vault()
            once = mask(text, terms=TERMS, vault=vault).text
            twice = mask(once, terms=TERMS, vault=vault)
            self.assertEqual(twice.text, once)
            self.assertEqual(twice.findings, [])


if __name__ == "__main__":
    unittest.main()
