"""Secrets.  Token-like strings are assembled at run time (see support.py)."""

import unittest

import support
from support import found, values

from blackbar import mask, scan


class StructuredSecrets(unittest.TestCase):
    def test_private_key_block(self):
        key = support.fake_private_key()
        text = f"here is the key:\n{key}\nplease rotate"
        self.assertEqual(values(text, "secret"), [key])
        rsa = key.replace("BEGIN " + "PRIVATE", "BEGIN RSA " + "PRIVATE").replace("END " + "PRIVATE", "END RSA " + "PRIVATE")
        self.assertEqual(values(rsa, "secret"), [rsa])

    def test_private_key_without_end_marker(self):
        key = support.fake_private_key()
        cut = key[: key.index("-----END")].rstrip()
        self.assertEqual(values(cut + "\n\nnext paragraph", "secret"), [cut])

    def test_public_key_block_is_not_a_secret(self):
        text = "-----BEGIN PUBLIC KEY-----\n" + "TESTKEY0" * 8 + "\n-----END PUBLIC KEY-----"
        self.assertEqual(values(text, "secret"), [])

    def test_jwt(self):
        jwt = support.fake_jwt()
        (f,) = scan(f"cookie session={jwt}; path=/")
        self.assertEqual(f.kind, "secret")
        self.assertGreaterEqual(f.confidence, 0.95)
        self.assertEqual(values(f"jwt: {jwt}.", "secret"), [jwt])

    def test_not_a_jwt(self):
        self.assertEqual(values("eyJ is how base64 JSON starts; a.b.c is dotted", "secret"), [])

    def test_authorization_header(self):
        token = "TEST" * 6 + "1"
        self.assertEqual(values(f"Authorization: Bearer {token}", "secret"), [token])
        self.assertEqual(values(f'-H "authorization: bearer {token}"', "secret"), [token])
        self.assertEqual(values(f"Authorization: Basic {'dGVzdA' * 3}==", "secret"), ["dGVzdA" * 3 + "=="])
        self.assertEqual(values(f"use Bearer {token} here", "secret"), [token])
        self.assertEqual(values("Bearer " + "TEST" * 6 + "xyz", "secret"), ["TEST" * 6 + "xyz"])

    def test_authorization_negatives(self):
        for text in [
            "Authorization: Bearer <token>",
            "Authorization: Bearer $TOKEN",
            "authorization: required",
            "bearer token authentication",
            "the bearer of this letter is welcome_everywhere",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "secret"), [])

    def test_known_prefixes(self):
        for token in (support.SK_TOKEN, support.GH_TOKEN, support.AWS_KEY_ID, support.SLACK_TOKEN, support.STRIPE_TOKEN):
            with self.subTest(prefix=token[:4]):
                self.assertEqual(values(f"use {token} for that", "secret"), [token])

    def test_prefix_negatives(self):
        for text in [
            "task-management-and-risk-assessment",
            "sk-learn-style-names-are-not-tokens",
            "ghp_short",
            "AKIAlowercasefollows",
            "desk_test_" + "a" * 20,
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "secret"), [])


class KeyValueSecrets(unittest.TestCase):
    def test_positives(self):
        cases = {
            "password=hunter2-example": "hunter2-example",
            "password: Example-Pass-123": "Example-Pass-123",
            'db_password = "p@ss word 1"': "p@ss word 1",
            "{'api_key': 'abc123def456'}": "abc123def456",
            '"client_secret": "s3cr3t-value-example"': "s3cr3t-value-example",
            "export API_TOKEN=xyz123abc": "xyz123abc",
            "AWS_SECRET_ACCESS_KEY=abc/def+ghi123": "abc/def+ghi123",
            "Server=db;User=app;Pwd=Example#1;": "Example#1",
            "x-api-key: 0123456789abcdef": "0123456789abcdef",
            "accessToken: 'tok_example_0001'": "tok_example_0001",
            "passphrase => correct-horse-example-1": "correct-horse-example-1",
            "PASSWORD=ab,cd;ef": "ab,cd;ef",
            "the token: 482913 expires soon": "482913",
            "password: hunter": "hunter",
            "secret_key_base: abc123def456abc123def456": "abc123def456abc123def456",
            "spring.datasource.password=Example-Pass-9": "Example-Pass-9",
            "Cookie: sessionid=abc123def456ghi789": "abc123def456ghi789",
            "csrftoken=" + "TEST" * 6: "TEST" * 6,
            "login --user admin --password Example123 --verbose": "Example123",
            "deploy --api-key 'abc 123 def'": "abc 123 def",
            "CVV 123": "123",
            "your PIN is 4821.": "4821",
            "OTP: 482913": "482913",
            "verification code 482913": "482913",
            "كلمة المرور: Example-123": "Example-123",
            "الرقم السري = 482913": "482913",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(values(text, "secret"), [expected])

    def test_only_the_value_is_masked(self):
        self.assertEqual(mask('password="hunter2-example"').text, 'password="[SECRET_1]"')

    def test_negatives(self):
        for text in [
            "max_tokens=4096",
            "token_count: 17",
            "tokenizer=bert-base",
            "tokens: 512",
            "is_secret=true",
            "use_token: abc123",
            "password: must be at least 8 characters",
            "Password: required",
            "password=None",
            "password = get_password()",
            'password = os.environ["DB_PASSWORD"]',
            "password=self.password",
            "token=token",
            "password: ********",
            "password=${DB_PASSWORD}",
            "password=$DB_PASSWORD",
            "api_key: <your key here>",
            'password: "{{ vault_password }}"',
            '"password": "Enter your password"',
            "'token': 'The token has expired'",
            "password: str",
            "secretary: Jane",
            "Forgot password? Click the link",
            "the secret to success is practice",
            "password_hint=fruit",
            "token_type: bearer",
            "password_policy: strict-2024",
            "secret_name: db-creds-1",
            "password_file=/run/secrets/db1",
            "primary_key: 12345",
            "monkey: banana1",
            "keyboard: qwerty123",
            "--password-file /etc/pw1",
            "--token-ttl 3600",
            "git log --pretty oneline",
            "pin 13 is the LED",
            "PIN 2024-01-15",
            "the spin 1234 test",
            "password=[SECRET_1]",
            'password="[SECRET_1]"',
            "كلمة المرور غير صحيحة",
            "author=jane",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "secret"), [])

    def test_documented_limits(self):
        # A bare value stops at , ; & unless the pair starts the line.
        self.assertEqual(values("conn: password=abc1,def", "secret"), ["abc1"])
        # A password given in prose without ':' or '=' is not found.
        self.assertEqual(values("the password is hunter2-example", "secret"), [])


class EntropyTests(unittest.TestCase):
    BLOB = "aB3" + "xK9mQ2" + "vR7tLp" + "0ZsW4n" + "YhJ6cE8u"

    def test_off_by_default(self):
        self.assertEqual(found(f"value {self.BLOB} here"), [])

    def test_on_request(self):
        self.assertEqual(found(f"value {self.BLOB} here", kinds=["entropy"]), [("entropy", self.BLOB)])
        self.assertEqual(mask(self.BLOB, kinds=["entropy"]).text, "[SECRET_1]")

    def test_negatives_even_when_on(self):
        for text in [
            "sha256 " + "0123456789abcdef" * 4,
            "commit " + "a1b2c3d4" * 5,
            "123e4567-e89b-12d3-a456-426614174000",
            "data:image/png;base64," + "iVBORw0KGgo" + "AAAANSUhEUg" * 4,
            "this_is_a_long_function_name_for_tests_v2",
            "src/blackbar/detectors/phone/national/rules",
            "a" * 40,
            "Supercalifragilisticexpialidocious",
        ]:
            with self.subTest(text=text):
                self.assertEqual(values(text, "entropy", kinds=["entropy"]), [])


if __name__ == "__main__":
    unittest.main()
