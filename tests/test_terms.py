"""Caller-supplied terms.  All names are invented."""

import unittest

import support  # noqa: F401
from support import found, values

from blackbar import mask, unmask


class NoNameDetection(unittest.TestCase):
    def test_names_are_not_found_without_terms(self):
        text = "Maria Example met Omar Sample at Acme Logistics. قابلت سارة المثال أمس."
        self.assertEqual(found(text), [])
        self.assertEqual(mask(text).text, text)


class LatinTerms(unittest.TestCase):
    def test_case_insensitive_whole_words(self):
        text = "Acme shipped it. ACME's team and acme agree; Acmeville and macme do not count."
        m = mask(text, terms=["Acme"])
        self.assertEqual(
            m.text,
            "[TERM_1] shipped it. [TERM_1]'s team and [TERM_1] agree; Acmeville and macme do not count.",
        )
        # Case variants share one placeholder and come back in the first spelling.
        self.assertFalse(m.exact)
        self.assertEqual(
            unmask(m.text, m.vault),
            "Acme shipped it. Acme's team and Acme agree; Acmeville and macme do not count.",
        )

    def test_multi_word_and_flexible_spaces(self):
        text = "Ask Maria  Example or maria\nexample."
        self.assertEqual(values(text, "term", terms=["Maria Example"]), ["Maria  Example", "maria\nexample"])

    def test_longer_term_wins(self):
        m = mask("Acme Logistics and Acme", terms=["Acme", "Acme Logistics"])
        self.assertEqual(m.text, "[TERM_1] and [TERM_2]")
        self.assertEqual(m.vault.get("[TERM_1]"), "Acme Logistics")

    def test_boundaries(self):
        self.assertEqual(values("acme_corp, acme2, acme-corp, (acme), acme.", "term", terms=["acme"]),
                         ["acme", "acme", "acme"])
        self.assertEqual(values("use C++ and C#, not C", "term", terms=["C++"]), ["C++"])

    def test_term_inside_a_longer_finding_is_covered_by_it(self):
        self.assertEqual(found("mail bob@acme.example", terms=["acme"]), [("email", "bob@acme.example")])

    def test_terms_work_when_other_kinds_are_off(self):
        self.assertEqual(found("Acme, jane@example.com", kinds=[], terms=["Acme"]), [("term", "Acme")])

    def test_empty_and_duplicate_terms(self):
        self.assertEqual(values("Acme", "term", terms=["", "  ", "Acme", "ACME"]), ["Acme"])
        with self.assertRaises(TypeError):
            mask("x", terms=[1])

    def test_single_string_is_one_term(self):
        self.assertEqual(values("Acme Corp", "term", terms="Acme Corp"), ["Acme Corp"])


class UnicodeTerms(unittest.TestCase):
    def test_cyrillic_case_and_boundaries(self):
        text = "Письмо от ИВАН ПЕТРОВ и Иван Петров, не Иванов."
        self.assertEqual(values(text, "term", terms=["Иван Петров"]), ["ИВАН ПЕТРОВ", "Иван Петров"])
        self.assertEqual(values("Иванов", "term", terms=["Иван"]), [])

    def test_hebrew(self):
        text = "פגשתי את דנה לדוגמה אתמול"
        self.assertEqual(values(text, "term", terms=["דנה לדוגמה"]), ["דנה לדוגמה"])
        self.assertEqual(values("שדנהל", "term", terms=["דנה"]), [])

    def test_arabic_whole_word(self):
        self.assertEqual(values("زرت شركة النور اليوم", "term", terms=["النور"]), ["النور"])
        self.assertEqual(values("هذا منور جدا", "term", terms=["نور"]), [])
        self.assertEqual(values("النورس طائر", "term", terms=["النور"]), [])

    def test_arabic_clitics(self):
        # wa-, bi-, li-, al- and their combinations stay outside the placeholder.
        m = mask("سارة وسارة لسارة بسارة فسارة", terms=["سارة"])
        self.assertEqual(m.text, "[TERM_1] و[TERM_1] ل[TERM_1] ب[TERM_1] ف[TERM_1]")
        self.assertTrue(m.exact)
        self.assertEqual(unmask(m.text, m.vault), "سارة وسارة لسارة بسارة فسارة")

        m = mask("نور والنور بالنور كالنور", terms=["نور"])
        self.assertEqual(m.text, "[TERM_1] وال[TERM_1] بال[TERM_1] كال[TERM_1]")

        m = mask("في النور وبالنور", terms=["النور"])
        self.assertEqual(m.text, "في [TERM_1] وب[TERM_1]")

    def test_arabic_lam_assimilation(self):
        # li + al-nur is written "llnur".  The whole word is masked as its own
        # value so that the exact text comes back.
        text = "هدية للنور من النور"
        m = mask(text, terms=["النور"])
        self.assertEqual(m.text, "هدية [TERM_1] من [TERM_2]")
        self.assertEqual(unmask(m.text, m.vault), text)

    def test_arabic_clitics_can_be_turned_off(self):
        self.assertEqual(values("وسارة", "term", terms=["سارة"], arabic_clitics=False), [])
        self.assertEqual(values("سارة", "term", terms=["سارة"], arabic_clitics=False), ["سارة"])

    def test_arabic_diacritics_and_tatweel(self):
        text = "قال مُحَمَّد ثم محـمـد"
        m = mask(text, terms=["محمد"])
        self.assertEqual(m.text, "قال [TERM_1] ثم [TERM_1]")
        self.assertEqual(values(text, "term", terms=["مُحَمَّد"]), ["مُحَمَّد", "محـمـد"])

    def test_term_starting_with_a_clitic_letter(self):
        self.assertEqual(values("جاء وليد ووليد", "term", terms=["وليد"]), ["وليد", "وليد"])

    def test_documented_limit_attached_suffixes(self):
        # A pronoun suffix makes a different word; it is not matched.
        self.assertEqual(values("شركتنا", "term", terms=["شركة"]), [])

    def test_mixed_text_round_trip(self):
        text = "Dear Maria Example، نشكر شركة النور وموظفي النور. Contact maria@example.com."
        m = mask(text, terms=["Maria Example", "النور"])
        self.assertEqual(
            m.text, "Dear [TERM_1]، نشكر شركة [TERM_2] وموظفي [TERM_2]. Contact [EMAIL_1]."
        )
        self.assertEqual(unmask(m.text, m.vault), text)


if __name__ == "__main__":
    unittest.main()
