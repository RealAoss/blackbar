"""mask / unmask: placeholders, stability, tolerance to mangling."""

import unittest

import support

from blackbar import Finding, Masked, Vault, mask, redact, unmask, unmask_report


class MaskBasics(unittest.TestCase):
    def test_result_shape(self):
        text = "Write to jane@example.com from 192.0.2.7."
        m = mask(text)
        self.assertIsInstance(m, Masked)
        self.assertEqual(m.text, "Write to [EMAIL_1] from [IP_1].")
        self.assertIsInstance(m.vault, Vault)
        self.assertEqual(len(m.vault), 2)
        self.assertEqual([f.kind for f in m.findings], ["email", "ip"])
        first = m.findings[0]
        self.assertIsInstance(first, Finding)
        self.assertEqual(text[first.start:first.end], "jane@example.com")
        self.assertEqual(first.span, (9, 25))
        self.assertEqual(first.placeholder, "[EMAIL_1]")
        self.assertTrue(0 < first.confidence <= 1)
        self.assertEqual(m.counts, {"email": 1, "ip": 1})
        self.assertTrue(m.exact)

    def test_nothing_to_mask(self):
        m = mask("Nothing sensitive here, just 42 words and a date 2024-01-15.")
        self.assertEqual(m.text, "Nothing sensitive here, just 42 words and a date 2024-01-15.")
        self.assertEqual(m.findings, [])
        self.assertEqual(len(m.vault), 0)

    def test_empty_and_type(self):
        self.assertEqual(mask("").text, "")
        with self.assertRaises(TypeError):
            mask(b"bytes")
        with self.assertRaises(TypeError):
            unmask(None, Vault())

    def test_repr_does_not_show_values(self):
        m = mask("jane@example.com")
        self.assertNotIn("jane", repr(m.vault))
        self.assertNotIn("jane", repr(m))

    def test_min_confidence(self):
        text = "see 1.2.3.4 and 192.0.2.7"
        self.assertEqual(mask(text).text, "see [IP_1] and [IP_2]")
        self.assertEqual(mask(text, min_confidence=0.8).text, "see 1.2.3.4 and [IP_1]")


class Stability(unittest.TestCase):
    def test_same_value_same_placeholder_within_a_text(self):
        m = mask("a@example.com wrote to b@example.com; a@example.com replied")
        self.assertEqual(m.text, "[EMAIL_1] wrote to [EMAIL_2]; [EMAIL_1] replied")

    def test_across_calls_with_one_vault(self):
        vault = Vault()
        first = mask("from a@example.com", vault=vault)
        second = mask("to b@example.com, cc a@example.com", vault=vault)
        self.assertEqual(first.text, "from [EMAIL_1]")
        self.assertEqual(second.text, "to [EMAIL_2], cc [EMAIL_1]")
        self.assertIs(second.vault, vault)

    def test_trivial_spellings_share_a_placeholder(self):
        iban = support.GB_IBAN
        spaced = support.fake_iban("GB", "TEST00001234567890", spaced=True)
        cases = [
            ("Jane@Example.COM", "jane@example.com"),
            ("+1 202-555-0147", "+1 (202) 555 0147"),
            ("+1 202 555 0147", "+١ ٢٠٢ ٥٥٥ ٠١٤٧"),
            (iban, spaced),
            ("4111 1111 1111 1111", "4111111111111111"),
            ("00:00:5E:00:53:AF", "00-00-5e-00-53-af"),
            ("2001:db8::1", "2001:0DB8:0:0:0:0:0:1"),
            ("HTTPS://Example.com/Path", "https://example.com/Path"),
        ]
        for a, b in cases:
            with self.subTest(a=a, b=b):
                m = mask(f"first {a} then {b} end")
                self.assertEqual(len(m.vault), 1, m.text)
                self.assertFalse(m.exact)
                self.assertEqual(m.respelled, 1)
                # Documented: both come back in the spelling seen first.
                self.assertEqual(unmask(m.text, m.vault), f"first {a} then {a} end")

    def test_meaningful_differences_do_not_share(self):
        cases = [
            ("a@example.com", "a@example.org"),
            ("https://example.com/Path", "https://example.com/path"),
            ("192.0.2.1", "192.0.2.10"),
            ("+1 202 555 0147", "+1 202 555 0148"),
            ("password=Example1", "password=example1"),
        ]
        for a, b in cases:
            with self.subTest(a=a, b=b):
                m = mask(f"{a} {b}")
                self.assertEqual(len(m.vault), 2, m.text)
                self.assertEqual(unmask(m.text, m.vault), f"{a} {b}")

    def test_compatibility_variants_do_not_share(self):
        # 0.1.1 regression: NFKC in the identity key merged x-superscript-2
        # with x2 and the fi ligature with fi.
        sup2, lig = chr(0xB2), chr(0xFB01)
        for a, b in [
            (f"https://example.com/x{sup2}", "https://example.com/x2"),
            (f"https://example.com/{lig}le", "https://example.com/file"),
        ]:
            with self.subTest(a=ascii(a)):
                m = mask(f"{a} and {b}")
                self.assertEqual(m.text, "[URL_1] and [URL_2]")
                self.assertTrue(m.exact)
                self.assertEqual(unmask(m.text, m.vault), f"{a} and {b}")
        m = mask(f"Acme{sup2} and Acme2, {lig}le and file", terms=[f"Acme{sup2}", "Acme2", f"{lig}le", "file"])
        self.assertEqual(m.text, "[TERM_1] and [TERM_2], [TERM_3] and [TERM_4]")
        self.assertTrue(m.exact)

    def test_no_kind_merges_compatibility_variants(self):
        from blackbar.detectors import KINDS
        sup2, lig, wide1 = chr(0xB2), chr(0xFB01), chr(0xFF11)
        pairs = [(f"x{sup2}", "x2"), (f"{lig}le", "file"), (f"20{wide1}", "201"),
                 (f"a{lig}@example.com", "afi@example.com")]
        for kind in KINDS:
            for a, b in pairs:
                with self.subTest(kind=kind, a=ascii(a)):
                    v = Vault()
                    self.assertNotEqual(v.placeholder_for(kind, a), v.placeholder_for(kind, b))

    def test_different_values_never_share(self):
        emails = [f"user{i}@example.com" for i in range(200)]
        m = mask(" ".join(emails))
        placeholders = [f.placeholder for f in m.findings]
        self.assertEqual(len(set(placeholders)), 200)
        self.assertEqual(unmask(m.text, m.vault), " ".join(emails))


class Unmasking(unittest.TestCase):
    def setUp(self):
        self.original = "Mail jane@example.com or call +1 202 555 0147 about /home/alice."
        self.m = mask(self.original)
        self.assertEqual(self.m.text, "Mail [EMAIL_1] or call [PHONE_1] about /home/[USER_1].")

    def test_round_trip(self):
        self.assertEqual(unmask(self.m.text, self.m.vault), self.original)

    def test_mangled_placeholders(self):
        v = self.m.vault
        cases = {
            "[email_1]": "jane@example.com",
            "[Email_1]": "jane@example.com",
            "[ EMAIL_1 ]": "jane@example.com",
            "[EMAIL 1]": "jane@example.com",
            "[EMAIL-1]": "jane@example.com",
            "[EMAIL _ 1]": "jane@example.com",
            "[EMAIL1]": "jane@example.com",
            "[EMAIL\\_1]": "jane@example.com",
            "\\[EMAIL\\_1\\]": "jane@example.com",
            "［EMAIL_1］": "jane@example.com",
            "［ＥＭＡＩＬ＿１］": "jane@example.com",
            "【EMAIL_1】": "jane@example.com",
            "[EMAIL_١]": "jane@example.com",
            "[EMAIL_01]": "jane@example.com",
            "**[EMAIL_1]**": "**jane@example.com**",
            "`[EMAIL_1]`": "`jane@example.com`",
            "*[EMAIL_1]*": "*jane@example.com*",
            "[**EMAIL_1**]": "jane@example.com",
            "[`EMAIL_1`]": "jane@example.com",
            "[EMAIL_1]'s inbox": "jane@example.com's inbox",
            "[EMAIL_1]\u2019s inbox": "jane@example.com\u2019s inbox",
            "both [PHONE_1]s": "both +1 202 555 0147s",
            "<[EMAIL_1]>": "<jane@example.com>",
            "[[EMAIL_1]]": "[jane@example.com]",
            "([EMAIL_1])": "(jane@example.com)",
            "[EMAIL_1][PHONE_1]": "jane@example.com+1 202 555 0147",
            "[user_1]": "alice",
            "راسل [EMAIL_1]، من فضلك": "راسل jane@example.com، من فضلك",
        }
        for mangled, expected in cases.items():
            with self.subTest(mangled=mangled):
                self.assertEqual(unmask(mangled, v), expected)

    def test_windows_path_backslash_is_kept(self):
        original = r"open C:\Users\jdoe\notes.txt"
        m = mask(original)
        self.assertEqual(m.text, r"open C:\Users\[USER_1]\notes.txt")
        self.assertEqual(unmask(m.text, m.vault), original)

    def test_unknown_placeholders_are_left_and_reported(self):
        answer = "Use [EMAIL_1], not [EMAIL_7] or [PHONE_9]; see [1] and [TODO_2] and [link](x)."
        report = unmask_report(answer, self.m.vault)
        self.assertEqual(
            report.text,
            "Use jane@example.com, not [EMAIL_7] or [PHONE_9]; see [1] and [TODO_2] and [link](x).",
        )
        self.assertEqual(report.unknown, ["[EMAIL_7]", "[PHONE_9]"])
        self.assertEqual(report.restored, 1)
        self.assertEqual(unmask(answer, self.m.vault), report.text)

    def test_values_are_not_expanded_twice(self):
        vault = Vault()
        vault.placeholder_for("term", "[EMAIL_1]")  # a value that looks like a placeholder
        vault.placeholder_for("email", "jane@example.com")
        self.assertEqual(unmask("[TERM_1]", vault), "[EMAIL_1]")

    def test_not_handled_without_brackets(self):
        # Documented limit: a placeholder whose brackets were removed is not restored.
        self.assertEqual(unmask("EMAIL_1 and (EMAIL_1)", self.m.vault), "EMAIL_1 and (EMAIL_1)")


class LiteralPlaceholdersInInput(unittest.TestCase):
    def test_input_that_already_contains_placeholder_text(self):
        original = "The template says [EMAIL_1] and [phone 1]; real: jane@example.com, +1 202 555 0147"
        m = mask(original)
        self.assertEqual(
            m.text, "The template says [EMAIL_1] and [phone 1]; real: [EMAIL_2], [PHONE_2]"
        )
        self.assertEqual(unmask(m.text, m.vault), original)

    def test_zero_padded_and_tolerant_placeholders_in_input(self):
        # 0.1.1 regression: "[EMAIL_01]" was reserved literally, but unmask
        # resolves it to "[EMAIL_1]", which was still handed out.
        ar = chr(0x660) + chr(0x661)                       # Arabic-Indic 0 1
        wide = chr(0xFF3B) + "EMAIL" + chr(0xFF3F) + chr(0xFF10) + chr(0xFF11) + chr(0xFF3D)
        literals = ["[EMAIL_01]", "[EMAIL_001]", "[email 01]", "[EMAIL-01]", "[EMAIL01]",
                    f"[EMAIL_{ar}]", wide, "\\[EMAIL\\_01\\]", "[**EMAIL_01**]"]
        for literal in literals:
            with self.subTest(literal=ascii(literal)):
                original = f"{literal} and a@example.com"
                m = mask(original)
                self.assertEqual(m.text, f"{literal} and [EMAIL_2]")
                self.assertEqual(unmask(m.text, m.vault), original)

    def test_reservation_persists_in_the_vault(self):
        vault = Vault()
        mask("see [EMAIL_1]", vault=vault)
        again = Vault.from_dict(vault.to_dict())
        self.assertEqual(mask("jane@example.com", vault=again).text, "[EMAIL_2]")

    def test_follow_up_message_with_known_placeholders(self):
        vault = Vault()
        mask("jane@example.com", vault=vault)
        follow_up = mask("Earlier you mentioned [EMAIL_1]; also add bob@example.com", vault=vault)
        self.assertEqual(follow_up.text, "Earlier you mentioned [EMAIL_1]; also add [EMAIL_2]")
        self.assertEqual(
            unmask(follow_up.text, vault),
            "Earlier you mentioned jane@example.com; also add bob@example.com",
        )


class RedactTests(unittest.TestCase):
    def test_hints_do_not_contain_the_value(self):
        samples = {
            "email": "jane.doe@example.com",
            "phone": "+1 202 555 0147",
            "card": "4111 1111 1111 1111",
            "iban": support.GB_IBAN,
            "secret": "hunter2-example",
            "url": "https://user:pw-example@db.example.com/x",
            "ip": "192.0.2.17",
            "user": "alice",
            "term": "Acme Corp",
        }
        for kind, value in samples.items():
            with self.subTest(kind=kind):
                hint = redact(kind, value)
                self.assertNotIn(value, hint)
                self.assertIn("***", hint)
        self.assertEqual(redact("email", "jane.doe@example.com"), "j***@e***.com")
        self.assertNotIn("pw-example", redact("url", samples["url"]))
        self.assertNotIn("hunter", redact("secret", "hunter2-example"))


if __name__ == "__main__":
    unittest.main()
