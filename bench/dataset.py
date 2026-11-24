"""Development set for blackbar.

Format (the same as the optional ``bench/blind.py``)::

    ITEMS = [{"text": str, "spans": [{"kind": str, "value": str}], ...}]

``kind`` is a name from ``blackbar kinds``.  ``value`` is the exact text that
should be masked; every occurrence of it in ``text`` counts.  Optional keys:
``terms`` (list passed to ``mask``) and ``note``.

READ THIS BEFORE QUOTING NUMBERS.  This set was written by the same author
as the detectors and was looked at while they were developed.  Numbers on it
are optimistic.  It does contain cases the tool is known to get wrong; they
are marked with a note.

Every value is invented: example.* domains, documentation IP ranges, phone
numbers from ranges reserved for fiction, public test card numbers, IBANs
computed for made-up accounts.  Token-like strings are assembled at import
time so that no realistic credential is written literally in this file.
"""

from __future__ import annotations

import base64
import json
import os
import sys

_SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

from blackbar.checks import iban_check_digits  # noqa: E402


def _iban(country: str, bban: str, spaced: bool = True) -> str:
    compact = country + iban_check_digits(country, bban) + bban
    if not spaced:
        return compact
    return " ".join(compact[i:i + 4] for i in range(0, len(compact), 4))


def _b64(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


GB_IBAN = _iban("GB", "TEST00009876543210")
SA_IBAN = _iban("SA", "00000000009876543210")
DE_IBAN = _iban("DE", "000000000098765432", spaced=False)
JWT = _b64({"alg": "none", "typ": "JWT"}) + "." + _b64({"sub": "dev-set"}) + "." + "TEST" * 7
SK = "sk" + "-" + "TEST" * 8
GHP = "ghp" + "_" + "TEST" * 9
AKIA = "AKIA" + "TEST" * 4
AWS_SECRET = "Abc1" * 10
XOXB = "xoxb" + "-" + "0000-TEST-" + "TEST" * 3
STRIPE = "sk" + "_" + "test_" + "TEST" * 6
BEARER = "TEST" * 5 + "0001"
_DASH = "-" * 5
PRIVATE_KEY = (
    f"{_DASH}BEGIN " + f"PRIVATE KEY{_DASH}\n" + "\n".join(["TESTKEY0" * 8] * 2) + f"\n{_DASH}END " + f"PRIVATE KEY{_DASH}"
)
HEX64 = "0123456789abcdef" * 4


def _item(text, *spans, terms=None, note=None):
    item = {"text": text, "spans": [{"kind": k, "value": v} for k, v in spans]}
    if terms:
        item["terms"] = list(terms)
    if note:
        item["note"] = note
    return item


ITEMS = [
    # ---- support tickets (English) --------------------------------------
    _item(
        "Hi, my account email is maria.example@example.com and I can't log in since Monday. "
        "Please call me back on +1 202 555 0164.",
        ("email", "maria.example@example.com"), ("phone", "+1 202 555 0164"),
    ),
    _item(
        "Customer Omar Sample (omar.sample@example.org) reports a double charge on card "
        "4242 4242 4242 4242, order #8841207731, on 2024-03-02.",
        ("term", "Omar Sample"), ("email", "omar.sample@example.org"), ("card", "4242 4242 4242 4242"),
        terms=["Omar Sample"],
    ),
    _item(
        f"Refund to IBAN {GB_IBAN} please. Reference INV-2024-000187, amount 1,250.00 EUR.",
        ("iban", GB_IBAN),
    ),
    _item(
        "VPN drops every hour. My IP is 198.51.100.23, gateway 10.20.0.1, MAC 00:00:5E:00:53:1C. "
        "Client version 4.10.0.2.",
        ("ip", "198.51.100.23"), ("ip", "10.20.0.1"), ("mac", "00:00:5E:00:53:1C"),
    ),
    _item(
        "Ticket 55120: user cannot open C:\\Users\\mexample\\Documents\\Q3 report.xlsx - access denied.",
        ("user", "mexample"),
    ),
    _item(
        "Please update my phone from (202) 555-0111 to 202-555-0190. Thanks, Dana Sample",
        ("phone", "(202) 555-0111"), ("phone", "202-555-0190"), ("term", "Dana Sample"),
        note="the name is not in terms: blackbar cannot find it",
    ),
    _item(
        "The reset link https://accounts.example.com/reset?token=abc123XYZ&user=77 expired. "
        "Can you resend to d.example@example.net?",
        ("url", "https://accounts.example.com/reset?token=abc123XYZ&user=77"), ("email", "d.example@example.net"),
    ),
    _item(
        "Hello Priya Example, we have reset the password for priya@example.com. "
        "Temporary password: Tmp-Example-553. Our line: 1-800-555-0199.",
        ("term", "Priya Example"), ("email", "priya@example.com"), ("secret", "Tmp-Example-553"),
        ("phone", "1-800-555-0199"),
        terms=["Priya Example"],
    ),
    _item(
        "Card ending 4444, full number 5555 5555 5555 4444, exp 09/27, CVV 123.",
        ("card", "5555 5555 5555 4444"), ("secret", "123"),
        note="the CVV was missed at first; the 'CVV 123' rule was added after seeing this item",
    ),
    _item(
        "Office: +1 202 555 0182 ext. 204. Two more: +1 202 555 0133 / +1 202 555 0134",
        ("phone", "+1 202 555 0182"), ("phone", "+1 202 555 0133"), ("phone", "+1 202 555 0134"),
    ),
    _item(
        "Saved to C:\\Users\\Dana Example\\Downloads\\scan 001.pdf, then copied to /Users/lsample/Library/Logs/app.log",
        ("user", "Dana Example"), ("user", "lsample"),
    ),
    # ---- chat messages ---------------------------------------------------
    _item("hey can u ring me on 07700 900456 when free", ("phone", "07700 900456")),
    _item("my number is 0491 570 110, text me", ("phone", "0491 570 110")),
    _item("new wifi password: Blue-Example-42!", ("secret", "Blue-Example-42!")),
    _item("the door code is 4821", ("secret", "4821"), note="prose secret without ':' or '=': missed"),
    _item("password is Tr0ub4dor-example, don't share", ("secret", "Tr0ub4dor-example"),
          note="prose secret without ':' or '=': missed"),
    _item("reach me 02079460777 after 6", ("phone", "02079460777"),
          note="unformatted national number without a phone word: missed"),
    _item(f"here's my token {JWT} can you decode it", ("secret", JWT)),
    _item(f"<@U012ABCDEF> can you check 203.0.113.5? token {XOXB} leaked in #general",
          ("ip", "203.0.113.5"), ("secret", XOXB)),
    _item("Call 020 7946 0777 between 9 and 5, or mail hello@example.com.",
          ("phone", "020 7946 0777"), ("email", "hello@example.com")),
    # ---- logs ------------------------------------------------------------
    _item("2024-05-11T08:15:02Z INFO login ok user=mexample ip=203.0.113.77 session=8f2c1d", ("ip", "203.0.113.77")),
    _item(
        "Nov 12 03:14:07 host sshd[2211]: Failed password for root from 2001:db8:85a3::8a2e:370:7334 port 52211 ssh2",
        ("ip", "2001:db8:85a3::8a2e:370:7334"),
    ),
    _item(
        '10.1.2.3 - - [12/Nov/2024:03:14:07 +0000] "GET /api/v2/users?id=42 HTTP/1.1" 200 512 "-" '
        '"Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0 Safari/537.36"',
        ("ip", "10.1.2.3"),
    ),
    _item(
        "ERROR db connect failed: postgres://report:Rep0rt-example@db.internal.example.com:5432/sales (timeout 30s)",
        ("url", "postgres://report:Rep0rt-example@db.internal.example.com:5432/sales"),
    ),
    _item(
        'Traceback (most recent call last):\n  File "/home/sexample/app/main.py", line 42, in <module>\n'
        "    run()\nValueError: bad value 0.000123",
        ("user", "sexample"),
    ),
    _item(
        'DEBUG request headers: {"Authorization": "Bearer ' + JWT + '", '
        '"X-Request-Id": "123e4567-e89b-12d3-a456-426614174000"}',
        ("secret", JWT),
    ),
    _item("arp: 192.0.2.44 is-at 00-00-5E-00-53-9A on eth0", ("ip", "192.0.2.44"), ("mac", "00-00-5E-00-53-9A")),
    _item("listening on [2001:db8::8:800:200c:417a]:8443 and 0.0.0.0:8080", ("ip", "2001:db8::8:800:200c:417a")),
    _item("user@host:~$ ssh deploy@198.51.100.61 -p 2222", ("ip", "198.51.100.61")),
    _item("ETH0 mac=0000.5e00.5377 vlan 120 mtu 1500", ("mac", "0000.5e00.5377")),
    # ---- config snippets -------------------------------------------------
    _item(
        f"DB_HOST=db.example.internal\nDB_USER=app\nDB_PASSWORD=Example!Pass;2024\nAPI_TOKEN={SK}\nDEBUG=true\nMAX_TOKENS=4096\n",
        ("secret", "Example!Pass;2024"), ("secret", SK),
    ),
    _item(
        'smtp:\n  host: smtp.example.com\n  username: mailer@example.com\n  password: "Mail-Example-77"\n  port: 587\n',
        ("email", "mailer@example.com"), ("secret", "Mail-Example-77"),
    ),
    _item(
        '{"aws_access_key_id": "' + AKIA + '", "aws_secret_access_key": "' + AWS_SECRET + '", "region": "eu-west-1"}',
        ("secret", AKIA), ("secret", AWS_SECRET),
    ),
    _item(
        "Server=tcp:sql.example.com,1433;Database=crm;User ID=crm_app;Password=Crm-Example-9;Encrypt=true;",
        ("secret", "Crm-Example-9"),
    ),
    _item(
        f"git clone https://ghuser:{GHP}@git.example.com/team/repo.git",
        ("url", f"https://ghuser:{GHP}@git.example.com/team/repo.git"),
    ),
    _item(f"tls:\n  key: |\n{PRIVATE_KEY}\n  cert: server.crt\n", ("secret", PRIVATE_KEY)),
    _item(
        f"curl -H 'Authorization: Bearer {BEARER}' https://api.example.com/v1/me",
        ("secret", BEARER), ("url", "https://api.example.com/v1/me"),
    ),
    _item(
        "kubectl create secret generic db --from-literal=password=K8s-Example-1 --from-literal=username=admin",
        ("secret", "K8s-Example-1"),
    ),
    _item(f'stripe.api_key = "{STRIPE}"', ("secret", STRIPE)),
    _item(
        "server_name portal.example.com; proxy_pass http://10.0.3.12:8080;",
        ("url", "http://10.0.3.12:8080"),
    ),
    # ---- emails ----------------------------------------------------------
    _item(
        "From: Lena Sample <lena.sample@example.com>\nTo: support@example.org\nSubject: Invoice 2024-0457\n\n"
        "Please use my new mobile: +44 7700 900812.\n-- \nLena Sample",
        ("term", "Lena Sample"), ("email", "lena.sample@example.com"), ("email", "support@example.org"),
        ("phone", "+44 7700 900812"),
        terms=["Lena Sample"],
    ),
    _item(
        "Mit freundlichen Gruessen\nTel. 030 23125 441 | Fax 030 23125 442 | www.example.de/kontakt",
        ("phone", "030 23125 441"), ("phone", "030 23125 442"), ("url", "www.example.de/kontakt"),
    ),
    _item(
        "Tel.: +49 30 23125 107, E-Mail: k.beispiel@example.de",
        ("phone", "+49 30 23125 107"), ("email", "k.beispiel@example.de"),
    ),
    _item("T\u00e9l : 01 99 00 45 67 (bureau)", ("phone", "01 99 00 45 67")),
    _item(
        f"Bitte ueberweisen Sie auf {DE_IBAN} bis zum 15.02.2025.",
        ("iban", DE_IBAN),
    ),
    _item("Docs: <https://docs.example.com/guide/setup#step-2>.", ("url", "https://docs.example.com/guide/setup#step-2")),
    _item("![logo](assets/logo@2x.png) and contact us at hello@example.com.", ("email", "hello@example.com")),
    # ---- Arabic ----------------------------------------------------------
    _item(
        "مرحبا، بريدي الإلكتروني هو khalid.example@example.com ورقم جوالي ٠٧٧٠٠ ٩٠٠٧٧١. لم يصلني رمز التحقق.",
        ("email", "khalid.example@example.com"), ("phone", "٠٧٧٠٠ ٩٠٠٧٧١"),
    ),
    _item(
        f"يرجى تحويل المبلغ إلى الآيبان {SA_IBAN} باسم مؤسسة المثال التجارية",
        ("iban", SA_IBAN), ("term", "مؤسسة المثال التجارية"),
        terms=["مؤسسة المثال التجارية"],
    ),
    _item("اتصل بي على +٤٤ ٢٠ ٧٩٤٦ ٠١٢٣ بعد الساعة ٥ مساء", ("phone", "+٤٤ ٢٠ ٧٩٤٦ ٠١٢٣")),
    _item("كلمة المرور الجديدة: Example-2024-ar وتنتهي بتاريخ ٢٠٢٥-٠١-٠١", ("secret", "Example-2024-ar")),
    _item(
        "اجتمعنا مع سلمى المثال وبسلمى المثال نبدأ المشروع، ثم أرسلنا العقد لسلمى المثال.",
        ("term", "سلمى المثال"),
        terms=["سلمى المثال"],
    ),
    _item("السيرفر 192.0.2.80 لا يستجيب، جربت من 198.51.100.9", ("ip", "192.0.2.80"), ("ip", "198.51.100.9")),
    _item("رابط الاجتماع: https://meet.example.com/j/88120045؟", ("url", "https://meet.example.com/j/88120045")),
    _item("العميل أحمد المثال يشتكي من تأخر الشحنة", ("term", "أحمد المثال"),
          note="the name is not in terms: blackbar cannot find it"),
    _item("للتواصل: info@example.sa أو هاتف 020 7946 0456", ("email", "info@example.sa"), ("phone", "020 7946 0456")),
    _item("شماره تماس: ۰۷۷۰۰ ۹۰۰۳۲۱ — ایمیل: reza@example.ir", ("phone", "۰۷۷۰۰ ۹۰۰۳۲۱"), ("email", "reza@example.ir")),
    _item("بطاقتي ٤١١١ ١١١١ ١١١١ ١١١١ وتنتهي في ١٢/٢٧", ("card", "٤١١١ ١١١١ ١١١١ ١١١١")),
    _item("جوال المندوب 0491 570 158 والرقم البديل ٠٤٩١ ٥٧٠ ١٥٩",
          ("phone", "0491 570 158"), ("phone", "٠٤٩١ ٥٧٠ ١٥٩")),
    # ---- hard negatives --------------------------------------------------
    _item("رقم الطلب ٢٠٢٤٠٠١٢٣٤ بتاريخ ١٥/٠١/٢٠٢٤ والمبلغ ١٬٢٥٠ ريال، رقم التذكرة ٠٠٤٥١٢٣."),
    _item("Release 2.14.0.3 fixes CVE-2024-12345. Build 20240115.1 took 00:12:45. Disk 512 GB, RAM 16 GB."),
    _item("Meeting moved to 2024-06-03 14:30-15:30 (room 4.12). Dial-in ID 884 120 045, passcode in the invite."),
    _item(f"SHA256: {HEX64}  commit 9fceb02d0ae598e95dc970b74767f19372d61af8"),
    _item("Totals: 1,204,300.50 USD; Q1 12.5%; ratio 16:9; coordinates 48.8584, 2.2945; ISBN 978-0-00-000000-2."),
    _item("See RFC 5737: the block 192.0.2.0/24 is reserved for documentation.", ("ip", "192.0.2.0")),
    _item("Lot 0412 345 6789 arrived damaged.", note="known false positive: grouped digits with a leading zero look like a phone"),
    _item("Use python 3.12.1.0 or node 20.11.0.1 for the build.", note="known false positive: '20.11.0.1' looks like an IPv4 address"),
    _item('<img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ" alt="dot">'),
    _item("Serial 1234-5678-9012-3456, model X-200, part no 202-555-0147."),
    _item("Send the header Authorization: Bearer <your-token> with every request; max_tokens=1024, token_type=bearer."),
    _item(
        'password = getpass.getpass()\ntoken = os.environ["API_TOKEN"]\n'
        "client = Client(api_key=settings.API_KEY, max_tokens=1024)\n"
    ),
    _item("Q1\t120394\t0.45\t2024-03-31\nQ2\t130221\t0.47\t2024-06-30\n"),
    _item("checksum 00:1A:2B (partial), time 23:59:59, epoch 1718000000, version 1:2.3-4"),
    _item(
        "See https://example.com/home/pricing and /home/deploy/releases/current",
        ("url", "https://example.com/home/pricing"), ("user", "deploy"),
    ),
    _item("Tracking no. 0044 7700 900999 was delivered; invoice 0207 946 0999 is still open."),
    _item("The form says: Password: must contain a digit. Token: required. Phone: optional."),
]
