"""Caller-supplied terms.  All names are invented."""

import random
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


class TermsThatDifferOnlyByFolding(unittest.TestCase):
    """0.1.1 regression: two terms that differ only by case folding were
    de-duplicated with casefold() but matched with re.IGNORECASE, so the
    spelling of the skipped term was never masked."""

    # (plain, variant) pieces that casefold() or IGNORECASE treat alike, or
    # nearly alike.  Built with chr() so the source stays ASCII.
    PIECES = [
        ("ss", chr(0xDF)),            # sharp s
        ("SS", chr(0x1E9E)),          # capital sharp s
        ("fi", chr(0xFB01)),          # fi ligature
        ("ff", chr(0xFB00)),          # ff ligature
        ("st", chr(0xFB06)),          # st ligature
        ("s", chr(0x17F)),            # long s
        ("k", chr(0x212A)),           # Kelvin sign
        ("i", chr(0x131)),            # dotless i
        (chr(0x3C3), chr(0x3C2)),     # sigma / final sigma
        (chr(0x3C3), chr(0x3A3)),     # sigma / capital sigma
        ("e", "E"),
        ("a", "A"),
    ]
    LETTERS = "abdelmnortuy"

    def _pair(self, rng):
        while True:
            a, b = [], []
            for _ in range(rng.randint(2, 5)):
                if rng.random() < 0.5:
                    plain, variant = rng.choice(self.PIECES)
                    a.append(rng.choice((plain, variant)))
                    b.append(rng.choice((plain, variant)))
                else:
                    c = rng.choice(self.LETTERS)
                    a.append(c)
                    b.append(c.upper() if rng.random() < 0.3 else c)
            a, b = "".join(a), "".join(b)
            if a != b:
                return a, b

    def test_reported_case(self):
        sharp = "Stra" + chr(0xDF) + "e"
        for terms in ([sharp, "Strasse"], ["Strasse", sharp]):
            with self.subTest(terms=terms):
                m = mask("Strasse", terms=terms)
                self.assertEqual(m.text, "[TERM_1]")
                self.assertEqual(unmask(m.text, m.vault), "Strasse")
        m = mask(sharp + " and Strasse", terms=[sharp, "Strasse"])
        self.assertEqual(m.text, "[TERM_1] and [TERM_2]")
        self.assertEqual(unmask(m.text, m.vault), sharp + " and Strasse")

    def test_property_every_occurrence_of_every_term_is_masked(self):
        rng = random.Random(20261129)
        for case in range(300):
            a, b = self._pair(rng)
            tokens = [rng.choice((a, b, "1", "22", "x9")) for _ in range(rng.randint(3, 9))]
            tokens += [a, b]
            rng.shuffle(tokens)
            seps = [rng.choice((" ", ", ", "; ", " (")) for _ in tokens]
            text, spans = "", []
            for tok, sep in zip(tokens, seps):
                if tok in (a, b):
                    spans.append((len(text), len(text) + len(tok)))
                text += tok + sep
            terms = [a, b] if rng.random() < 0.5 else [b, a]
            with self.subTest(case=case, a=a, b=b):
                m = mask(text, kinds=[], terms=terms)
                for s, e in spans:
                    self.assertTrue(
                        any(f.kind == "term" and f.start <= s and e <= f.end for f in m.findings),
                        f"{text[s:e]!r} at {s} not masked in {m.text!r}",
                    )
                if m.exact:
                    self.assertEqual(unmask(m.text, m.vault), text)

    def test_decomposed_spelling_is_matched(self):
        composed = "Caf" + chr(0xE9)
        decomposed = "Cafe" + chr(0x301)
        for term in (composed, decomposed):
            with self.subTest(term=ascii(term)):
                m = mask(f"{composed} and {decomposed}", terms=[term])
                self.assertEqual(m.text, "[TERM_1] and [TERM_1]")
                # NFC merges the two spellings: documented, and not exact.
                self.assertFalse(m.exact)


if __name__ == "__main__":
    unittest.main()
