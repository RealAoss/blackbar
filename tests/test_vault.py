"""Vault: save / load / merge / keyed mode."""

import json
import os
import stat
import tempfile
import unittest

import support  # noqa: F401

from blackbar import Vault, mask, unmask

KEY = "unit-test-key-" + "0123456789" * 2
OTHER_KEY = "another-test-key-" + "9876543210" * 2


class SaveLoad(unittest.TestCase):
    def test_round_trip_through_a_file(self):
        text = "jane@example.com, +1 202 555 0147, مرحبا sara@example.com"
        m = mask(text)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "vault.json")
            m.vault.save(path)
            loaded = Vault.load(path)
            self.assertEqual(len(loaded), len(m.vault))
            self.assertEqual(unmask(m.text, loaded), text)
            # A loaded vault keeps numbering where it stopped.
            again = mask("bob@example.com and jane@example.com", vault=loaded)
            self.assertEqual(again.text, "[EMAIL_3] and [EMAIL_1]")

    def test_file_is_utf8_json_with_a_warning(self):
        m = mask("راسل sara@example.com", terms=["راسل"])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "v.json")
            m.vault.save(path)
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
            data = json.loads(raw)
            self.assertEqual(data["blackbar_vault"], 1)
            self.assertIn("original values", data["warning"])
            self.assertIn("راسل", raw)  # not \u-escaped
            self.assertEqual(
                {e["placeholder"]: e["value"] for e in data["entries"]},
                {"[TERM_1]": "راسل", "[EMAIL_1]": "sara@example.com"},
            )

    @unittest.skipIf(os.name == "nt", "POSIX permission bits are not meaningful on Windows")
    def test_restrictive_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "v.json")
            mask("jane@example.com").vault.save(path)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)
            # Saving again over a file with loose permissions tightens them.
            os.chmod(path, 0o644)
            mask("jane@example.com").vault.save(path)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)

    def test_nothing_is_written_implicitly(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = os.getcwd()
            os.chdir(tmp)
            try:
                m = mask("jane@example.com +1 202 555 0147")
                unmask(m.text, m.vault)
                self.assertEqual(os.listdir(tmp), [])
            finally:
                os.chdir(old)

    def test_load_rejects_other_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in {
                "a.json": "{}",
                "b.json": "[1, 2]",
                "c.json": "not json",
                "d.json": '{"blackbar_vault": 99, "entries": []}',
                "e.json": '{"blackbar_vault": 1, "entries": [{"placeholder": "EMAIL_1", "value": "x"}]}',
                "f.json": '{"blackbar_vault": 1, "entries": [{"placeholder": "[EMAIL_1]", "value": ""}]}',
            }.items():
                path = os.path.join(tmp, name)
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(content)
                with self.subTest(name=name), self.assertRaises(ValueError):
                    Vault.load(path)

    def test_basic_api(self):
        v = Vault()
        self.assertEqual(v.placeholder_for("email", "a@example.com"), "[EMAIL_1]")
        self.assertEqual(v.placeholder_for("email", "A@EXAMPLE.COM"), "[EMAIL_1]")
        self.assertEqual(v.placeholder_for("ip", "192.0.2.1"), "[IP_1]")
        self.assertEqual(v.get("[EMAIL_1]"), "a@example.com")
        self.assertIsNone(v.get("[EMAIL_2]"))
        self.assertIn("[IP_1]", v)
        self.assertEqual(list(v), ["[EMAIL_1]", "[IP_1]"])
        self.assertEqual(v.items(), [("[EMAIL_1]", "email", "a@example.com"), ("[IP_1]", "ip", "192.0.2.1")])
        with self.assertRaises(ValueError):
            v.placeholder_for("email", "")
        with self.assertRaises(ValueError):
            v.placeholder_for("not a kind!", "x")


class Merge(unittest.TestCase):
    def test_disjoint_and_identical(self):
        a = mask("a@example.com").vault
        b = mask("a@example.com 192.0.2.1").vault
        self.assertEqual(a.merge(b), {})
        self.assertEqual(len(a), 2)
        self.assertEqual(a.get("[IP_1]"), "192.0.2.1")

    def test_conflicting_placeholders_are_renumbered(self):
        first = mask("from a@example.com")
        second = mask("from b@example.com to a@example.com")
        self.assertEqual(second.text, "from [EMAIL_1] to [EMAIL_2]")
        remap = first.vault.merge(second.vault)
        # In the merged vault a@ keeps [EMAIL_1]; b@ needed a new placeholder.
        self.assertEqual(remap, {"[EMAIL_1]": "[EMAIL_2]", "[EMAIL_2]": "[EMAIL_1]"})
        self.assertEqual(first.vault.get("[EMAIL_1]"), "a@example.com")
        self.assertEqual(first.vault.get("[EMAIL_2]"), "b@example.com")
        self.assertEqual(len(first.vault), 2)

    def test_merge_never_loses_or_confuses_values(self):
        a, b = Vault(), Vault()
        for i in range(30):
            a.placeholder_for("email", f"a{i}@example.com")
        for i in range(30):
            b.placeholder_for("email", f"b{i}@example.com")
        b.placeholder_for("email", "a7@example.com")
        remap = a.merge(b)
        values = [value for _, _, value in a.items()]
        self.assertEqual(len(values), 60)
        self.assertEqual(len(set(values)), 60)
        self.assertEqual(remap["[EMAIL_31]"], "[EMAIL_8]")
        # After the merge, new values still get fresh placeholders.
        new = a.placeholder_for("email", "new@example.com")
        self.assertNotIn(new, [p for p, _, v in a.items() if v != "new@example.com"])


class KeyedMode(unittest.TestCase):
    def test_separate_runs_agree_without_sharing_the_vault(self):
        one = mask("jane@example.com called +1 202 555 0147", vault=Vault(key=KEY))
        two = mask("number +1 (202) 555-0147, mail JANE@example.com", vault=Vault(key=KEY))
        ph_mail = one.findings[0].placeholder
        ph_phone = one.findings[1].placeholder
        self.assertRegex(ph_mail, r"^\[EMAIL_[0-9a-f]{10}\]$")
        self.assertRegex(ph_phone, r"^\[PHONE_[0-9a-f]{10}\]$")
        self.assertEqual(two.text, f"number {ph_phone}, mail {ph_mail}")

    def test_other_key_other_placeholders(self):
        a = mask("jane@example.com", vault=Vault(key=KEY)).text
        b = mask("jane@example.com", vault=Vault(key=OTHER_KEY)).text
        self.assertNotEqual(a, b)

    def test_same_value_of_different_kinds_differs(self):
        v = Vault(key=KEY)
        self.assertNotEqual(v.placeholder_for("term", "x1")[6:], v.placeholder_for("secret", "x1")[8:])

    def test_keyed_placeholders_restore_even_when_mangled(self):
        m = mask("jane@example.com", vault=Vault(key=KEY))
        mangled = m.text.upper().replace("_", " ")
        self.assertEqual(unmask(mangled, m.vault), "jane@example.com")

    def test_key_is_never_saved_and_wrong_key_is_refused(self):
        m = mask("jane@example.com", vault=Vault(key=KEY))
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k.json")
            m.vault.save(path)
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
            self.assertNotIn(KEY, raw)
            self.assertTrue(json.loads(raw)["keyed"])
            with self.assertRaises(ValueError):
                Vault.load(path, key=OTHER_KEY)
            # Without the key: restoring works, adding does not.
            readonly = Vault.load(path)
            self.assertEqual(unmask(m.text, readonly), "jane@example.com")
            self.assertEqual(mask("jane@example.com", vault=readonly).text, m.text)
            with self.assertRaises(ValueError):
                mask("bob@example.com", vault=readonly)
            # With the key: the vault continues deterministically.
            full = Vault.load(path, key=KEY)
            fresh = mask("bob@example.com", vault=Vault(key=KEY)).text
            self.assertEqual(mask("bob@example.com", vault=full).text, fresh)

    def test_key_on_plain_vault_is_refused(self):
        with self.assertRaises(ValueError):
            Vault.from_dict(Vault().to_dict(), key=KEY)
        with self.assertRaises(ValueError):
            Vault(key="")

    def test_literal_keyed_placeholder_in_input_is_left_alone(self):
        # 0.1.1 regression: keyed allocation ignored reserved placeholders, so
        # the literal text and the value got the same placeholder.
        value = "jane@example.com"
        ph = mask(value, vault=Vault(key=KEY)).text
        ident = ph[len("[EMAIL_"):-1]
        for literal in (ph, f"[email {ident.upper()}]", f"[EMAIL-{ident}]"):
            with self.subTest(literal=literal):
                original = f"template {literal}; real {value}"
                m = mask(original, vault=Vault(key=KEY))
                new = m.findings[0].placeholder
                self.assertNotEqual(new, ph)
                self.assertTrue(new.startswith(ph[:-1]))      # a longer digest prefix
                self.assertEqual(m.text, f"template {literal}; real {new}")
                self.assertEqual(unmask(m.text, m.vault), original)
        # Without the literal, the placeholder is the usual deterministic one.
        self.assertEqual(mask(f"real {value}", vault=Vault(key=KEY)).text, f"real {ph}")

    def test_keyed_zero_padded_digit_placeholder_in_input(self):
        # An all-digit keyed id written with an extra leading zero resolves to
        # the id without it, so that form must be reserved too.
        for i in range(20000):
            value = f"user{i}@example.com"
            ph = Vault(key=KEY).placeholder_for("email", value)
            ident = ph[len("[EMAIL_"):-1]
            if ident.isdigit() and not ident.startswith("0"):
                break
        else:
            self.skipTest("no all-digit keyed id found")
        original = f"see [EMAIL_0{ident}] and {value}"
        m = mask(original, vault=Vault(key=KEY))
        self.assertNotEqual(m.findings[0].placeholder, ph)
        self.assertEqual(unmask(m.text, m.vault), original)

    def test_merge_of_keyed_vaults_needs_no_remap(self):
        a = mask("jane@example.com", vault=Vault(key=KEY)).vault
        b = mask("bob@example.com jane@example.com", vault=Vault(key=KEY)).vault
        self.assertEqual(a.merge(b), {})
        self.assertEqual(len(a), 2)


if __name__ == "__main__":
    unittest.main()
