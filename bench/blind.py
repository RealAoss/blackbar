# -*- coding: utf-8 -*-
"""Blind test set for blackbar, written without any knowledge of the tool.

Every value is fake: reserved example domains, documentation IP ranges,
fiction phone ranges or plainly patterned numbers, public processor test
cards or Luhn-computed patterned numbers, mod-97-computed patterned IBANs,
and secrets assembled at runtime from harmless pieces.
"""
import base64
import json

ITEMS = []


# ----------------------------------------------------------------- helpers
def _luhn_digit(body):
    total = 0
    for i, ch in enumerate(reversed(body)):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - total % 10) % 10)


def _card(body):
    """Valid Luhn number from a patterned body."""
    return body + _luhn_digit(body)


def _not_card(body):
    """Same shape as a card number but guaranteed to FAIL the Luhn check."""
    return body + str((int(_luhn_digit(body)) + 5) % 10)


def _iban(cc, bban):
    num = "".join(str(int(c, 36)) for c in bban + cc + "00")
    return cc + "%02d" % (98 - int(num) % 97) + bban


def _grp(s, n=4, sep=" "):
    return sep.join(s[i:i + n] for i in range(0, len(s), n))


def _ar(s):
    """Western digits -> Arabic-Indic digits."""
    return s.translate(str.maketrans("0123456789", "٠١٢٣٤٥٦٧٨٩"))


def _b64(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def add(category, text, *spans):
    ITEMS.append({
        "text": text,
        "spans": [{"kind": k, "value": v} for k, v in spans],
        "category": category,
    })


# ------------------------------------------------------------------ values
# cards: public processor test numbers
C_VISA = "4242 4242 4242 4242"
C_VISA2 = "4111 1111 1111 1111"
C_VISA3 = "4111111111111111"
C_MC = "5555 5555 5555 4444"
C_MC_H = "5555-5555-5555-4444"
C_MC2 = "5105105105105100"
C_AMEX = "3782 822463 10005"
C_AMEX2 = "378282246310005"
C_DISC = "6011 1111 1111 1117"
# cards: computed from patterned bodies
C_CALC1 = _grp(_card("400012341234123"))
C_CALC2 = _card("520000001234567")
C_CALC3 = _grp(_card("400000000000123"), sep="-")

# look-alikes that fail Luhn
NC1 = _not_card("400012341234123")
NC2 = _grp(_not_card("880055535350001"))
NC3 = _not_card("900000123456789")
NC4_AR = _ar(_not_card("202603140087"))

# IBANs
I_GB_DOC = "GB82 WEST 1234 5698 7654 32"
_I_GB = _iban("GB", "DEMO" + "123456" + "00001234")
_I_DE = _iban("DE", "12345678" + "0000123456")
_I_FR = _iban("FR", "12345" + "12345" + "00000123456" + "00")
_I_NL = _iban("NL", "DEMO" + "0123456789")
_I_ES = _iban("ES", "1234" + "1234" + "12" + "0123456789")
_I_SA = _iban("SA", "12" + "000000123456789000")
_I_AE = _iban("AE", "123" + "0000123456789012")
_I_EG = _iban("EG", "0001" + "0002" + "00000001234567890")
_I_JO = _iban("JO", "DEMO" + "1234" + "000000001234567890")
for _v, _n in ((_I_GB, 22), (_I_DE, 22), (_I_FR, 27), (_I_NL, 18), (_I_ES, 24),
               (_I_SA, 24), (_I_AE, 23), (_I_EG, 29), (_I_JO, 30)):
    assert len(_v) == _n, (_v, _n)
I_GB = _grp(_I_GB)
I_DE = _grp(_I_DE)
I_DE_C = _I_DE
I_FR = _grp(_I_FR)
I_NL = _I_NL
I_ES = _grp(_I_ES)
I_SA = _grp(_I_SA)
I_SA_C = _I_SA
I_AE = _I_AE
I_AE_S = _grp(_I_AE)
I_EG = _I_EG
I_JO = _grp(_I_JO)

# secrets: assembled at runtime from harmless pieces
PW1 = "Example" + "-pass-" + "not-real-1"
PW2 = "demo" + "Pass" + "word" + "000!"
PW3 = "not" + "_a_real_" + "pw_" + "12345"
PW4 = "Fake" + "#" + "Wifi" + "0000"
TOK1 = "TEST" * 6 + "0000"
TOK2 = "example-" + "token-" + "not-real"
TOK3 = "demo_" + "KEY" * 5 + "_fake"
TOK4 = "FAKE" + "0000" * 5 + "EXAMPLE"
TOK5 = "sample" + "." + "EXAMPLE" * 3 + "." + "0000"
JWT1 = ".".join([
    _b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":"))),
    _b64(json.dumps({"sub": "example", "name": "example"}, separators=(",", ":"))),
    _b64("example" * 4),
])
JWT2 = ".".join([
    _b64(json.dumps({"alg": "none", "typ": "JWT"}, separators=(",", ":"))),
    _b64(json.dumps({"iss": "example", "aud": "example"}, separators=(",", ":"))),
    _b64("EXAMPLE" * 5),
])
_DASH = "-" * 5
PK1 = (_DASH + "BEGIN " + "PRIVATE KEY" + _DASH + "\n" + "EXAMPLE" * 6 + "\n"
       + _DASH + "END " + "PRIVATE KEY" + _DASH)
PK2 = (_DASH + "BEGIN RSA " + "PRIVATE KEY" + _DASH + "\n" + "EXAMPLE" * 6 + "\n"
       + _DASH + "END RSA " + "PRIVATE KEY" + _DASH)

# ============================================================ ENGLISH, positive
# --- support tickets
e = "maria.lopez@example.com"
add("ticket_en", f"Hi, I can't log in. My account email is {e} and the reset link never arrives.",
    ("email", e))

e, p = "d.okafor@example.org", "+1 202 555 0143"
add("ticket_en", f"Ticket #48213: customer {e} reports being double charged. Call back on {p} after 3 pm.",
    ("email", e), ("phone", p))

p1, p2 = "(415) 555-0132", "415-555-0178"
add("ticket_en", f"Please update my contact number from {p1} to {p2}. Thanks!",
    ("phone", p1), ("phone", p2))

u = "https://shop.example.com/checkout/step2?cart=8817"
add("ticket_en", f"The page {u} shows a 500 error since this morning.", ("url", u))

add("ticket_en", f"I paid with card {C_VISA} yesterday and the charge appears twice on my statement.",
    ("card", C_VISA))

add("ticket_en", f"The refund should go to IBAN {I_GB}, the account holder is the same as on the order.",
    ("iban", I_GB))

m, ip = "00:00:5E:00:53:1A", "192.0.2.44"
add("ticket_en", f"My router ({m}) keeps dropping off the network, it was last seen at {ip}.",
    ("mac", m), ("ip", ip))

e1, e2, p = "jen_carter88@example.net", "jcarter@example.com", "+44 1632 960123"
add("ticket_en", f"Customer wrote from {e1}; secondary address {e2}. Preferred phone: {p}.",
    ("email", e1), ("email", e2), ("phone", p))

n = "jdoe"
add("ticket_en", f"Hello team, the installer fails on my machine. The log is at C:\\Users\\{n}\\AppData\\Local\\Temp\\setup.log",
    ("user", n))

u, e, ip = "https://portal.example.org/login", "sam.t@example.org", "203.0.113.19"
add("ticket_en", f"Subject: cannot access {u}\nFrom: {e}\n\nIt says my IP {ip} is blocked. I did nothing wrong!",
    ("url", u), ("email", e), ("ip", ip))

# --- chat
p = "212-555-0187"
add("chat_en", f"hey can you text me at {p}? my phone died earlier", ("phone", p))

e = "accounts+invoices@example.com"
add("chat_en", f"sent the invoice to {e}, let me know if it bounces", ("email", e))

add("chat_en", f"wifi for the guest room -> password: {PW4}", ("secret", PW4))

u = "https://example.com/tools/converter"
add("chat_en", f"try {u} it worked for me", ("url", u))

ip = "198.51.100.7"
add("chat_en", f"the staging box is {ip} btw, ssh in as deploy", ("ip", ip))

add("chat_en", f"can u pay me back? my IBAN is {I_DE_C}", ("iban", I_DE_C))

e = "nora.intern@example.org"
add("chat_en", f"@dana the new intern's email is {e}, add her to the channel pls", ("email", e))

p1, p2 = "01632 960456", "07700 900123"
add("chat_en", f"call the office on {p1} or my mobile {p2}", ("phone", p1), ("phone", p2))

# --- emails
e1, e2 = "priya.raman@example.com", "finance-team@example.com"
add("email_en", f"From: Priya <{e1}>\nTo: {e2}\nSubject: Q3 numbers\n\nSee attached, comments welcome by Friday.",
    ("email", e1), ("email", e2))

p, u = "1-800-555-0199", "https://clinic.example.org/appointments"
add("email_en", f"Dear Mr. Okafor,\nYour appointment is confirmed. If you need to reschedule, call {p} or visit {u}\nRegards, Front Desk",
    ("phone", p), ("url", u))

e = "receipts@example.net"
add("email_en", f"Please wire the deposit to {I_FR} (BIC not required) and email the receipt to {e}.",
    ("iban", I_FR), ("email", e))

p = "+1 (303) 555-0164"
add("email_en", f"You can reach me at {p} most afternoons, otherwise leave a message with reception.",
    ("phone", p))

p1, p2, e, u = "+49 30 5550 0123", "+49 151 5550 0199", "t.becker@example.com", "www.example.com/sales"
add("email_en", f"--\nTom Becker | Sales\nT: {p1} | M: {p2}\n{e} | {u}",
    ("phone", p1), ("phone", p2), ("email", e), ("url", u))

u = "https://news.example.net/unsubscribe?list=weekly&id=30021"
add("email_en", f"You are receiving this because you subscribed in 2024.\nUnsubscribe: {u}", ("url", u))

add("email_en", f"Your card ending 4444 was declined. Full number on file: {C_MC_H}. Please update it within 7 days.",
    ("card", C_MC_H))

e = "help@example.com"
add("email_en", f"<p>Need help? <a href=\"mailto:{e}\">Contact us</a> any time.</p>", ("email", e))

# --- log lines
ip = "203.0.113.150"
add("log_en", f"2026-03-14T09:21:07Z INFO auth: login ok user_id=8841 ip={ip} ua=Mozilla/5.0", ("ip", ip))

ip = "198.51.100.201"
add("log_en", f"Mar 14 09:21:09 gw sshd[2211]: Failed password for invalid user admin from {ip} port 52144 ssh2",
    ("ip", ip))

ip, m = "192.0.2.101", "00:00:5e:00:53:af"
add("log_en", f"[WARN] dhcp: lease {ip} -> {m} expires in 3600s", ("ip", ip), ("mac", m))

e = "no.such.user@example.net"
add("log_en", f"ERROR mailer: could not deliver to {e}: 550 mailbox unavailable", ("email", e))

u, ip = "https://api.example.com/v2/orders?page=3", "2001:db8::8a2e:370:7334"
add("log_en", f"GET {u} 200 132ms client={ip}", ("url", u), ("ip", ip))

add("log_en", f"DEBUG http: request headers: Accept: */*; Authorization: Bearer {TOK1}", ("secret", TOK1))

add("log_en", f"2026-01-02 11:00:03 [db] connecting with password={PW3} pool=10 timeout=30", ("secret", PW3))

ip = "203.0.113.77"
add("log_en", f"{ip} - - [12/Feb/2026:10:14:55 +0000] \"POST /login HTTP/1.1\" 302 0 \"-\" \"curl/8.4.0\"",
    ("ip", ip))

add("log_en", f"audit: token={JWT1} accepted for session 77", ("secret", JWT1))

m = "00-00-5E-00-53-0C"
add("log_en", f"kernel: eth0: link up 1000Mbps full duplex, hwaddr {m}", ("mac", m))

p = "+12025550171"
add("log_en", f"INFO sms: sent OTP to {p} via gateway-2 (attempt 1/3)", ("phone", p))

ip = "2001:0db8:0000:0000:0000:ff00:0042:8329"
add("log_en", f"WARN ratelimit: 429 for {ip} (61 req/min, limit 60)", ("ip", ip))

# --- stack traces
n = "alice"
add("trace_en", f"Traceback (most recent call last):\n  File \"/home/{n}/app/main.py\", line 42, in <module>\n    run()\nValueError: bad input",
    ("user", n))

n = "r.thompson"
add("trace_en", f"Exception in thread \"main\" java.io.FileNotFoundException: C:\\Users\\{n}\\Documents\\report.xlsx (Access is denied)\n\tat java.io.FileInputStream.open0(Native Method)",
    ("user", n))

ip = "192.0.2.10"
add("trace_en", f"Error: connect ECONNREFUSED {ip}:5432\n    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1595:16)",
    ("ip", ip))

n = "bkim"
add("trace_en", f"  File \"/Users/{n}/Library/Python/3.11/lib/python/site-packages/requests/adapters.py\", line 519, in send\nrequests.exceptions.ConnectionError: Max retries exceeded",
    ("user", n))

e = "ghost@example.org"
add("trace_en", "smtplib.SMTPRecipientsRefused: {'" + e + "': (550, b'User unknown')}", ("email", e))

# --- config snippets
ip = "198.51.100.30"
add("config_en", f"[database]\nhost = {ip}\nport = 5432\nuser = app\npassword = {PW1}",
    ("ip", ip), ("secret", PW1))

add("config_en", f"API_KEY={TOK3}\nDEBUG=false\nLOG_LEVEL=info", ("secret", TOK3))

e = "noreply@example.net"
add("config_en", f"smtp:\n  port: 587\n  from: {e}\n  password: {PW2}", ("email", e), ("secret", PW2))

u = "https://hooks.example.com/ingest"
add("config_en", '{"endpoint": "' + u + '", "token": "' + TOK2 + '", "retries": 3}',
    ("url", u), ("secret", TOK2))

add("config_en", f"export SECRET_KEY='{TOK4}'\nexport TZ=UTC", ("secret", TOK4))

u = "https://app.example.org/oauth/callback"
add("config_en", f"client_id: web-frontend\nclient_secret: {TOK5}\nredirect_uri: {u}",
    ("secret", TOK5), ("url", u))

add("config_en", f"Here is the key file I found on the old server:\n{PK1}\nShould I delete it?", ("secret", PK1))

ip1, ip2, ip3 = "192.0.2.1", "198.51.100.254", "2001:db8::1"
add("config_en", f"allowed_hosts = [\"{ip1}\", \"{ip2}\", \"{ip3}\"]",
    ("ip", ip1), ("ip", ip2), ("ip", ip3))

m, ip = "00:00:5E:00:53:77", "192.0.2.200"
add("config_en", f"wake_on_lan:\n  mac: {m}\n  target: {ip}\n  port: 9", ("mac", m), ("ip", ip))

# --- shell sessions
ip = "203.0.113.9"
add("shell_en", f"$ ssh -p 2222 {ip}\nssh: connect to host port 2222: Connection refused", ("ip", ip))

u = "https://api.example.net/v1/me"
add("shell_en", f"$ curl -s -H \"Authorization: Bearer {JWT2}\" {u}", ("secret", JWT2), ("url", u))

n, m = "svc_build", "00-00-5E-00-53-E2"
add("shell_en", f"C:\\Users\\{n}>ipconfig /all\n   Physical Address. . . . . . . . . : {m}\n   DHCP Enabled. . . . . . . . . . . : Yes",
    ("user", n), ("mac", m))

n = "mkhalil"
add("shell_en", f"$ ls -la /home/{n}/projects\ntotal 12\ndrwxr-xr-x 3 1000 1000 4096 Mar  3 10:12 .", ("user", n))

e = "dev.one@example.com"
add("shell_en", f"$ git config user.email {e}\n$ git config user.name \"Dev One\"", ("email", e))

add("shell_en", f"$ export DB_PASSWORD={PW3} && ./migrate.sh\nRunning 3 migrations... done", ("secret", PW3))

ip, m = "192.0.2.254", "00:00:5e:00:53:01"
add("shell_en", f"$ ip neigh\n{ip} dev eth0 lladdr {m} REACHABLE", ("ip", ip), ("mac", m))

n, u = "t.nguyen", "http://www.example.org/downloads/tool.zip"
add("shell_en", f"PS C:\\Users\\{n}\\Desktop> curl.exe -O {u}", ("user", n), ("url", u))

# --- invoices
e = "billing@example.org"
add("invoice_en", f"INVOICE 2026-0147\nBill to: Acme Ltd\nAmount due: EUR 1,250.00\nPay to: {I_ES}\nQuestions: {e}",
    ("iban", I_ES), ("email", e))

add("invoice_en", f"Payment method: Visa {C_VISA3}  Exp 12/29\nSubtotal: $82.56\nTotal: $89.99", ("card", C_VISA3))

p = "+31 20 555 0142"
add("invoice_en", f"Remit to IBAN {I_NL} within 30 days. Accounts department: {p}.",
    ("iban", I_NL), ("phone", p))

e, p = "ap@example.com", "(646) 555-0115"
add("invoice_en", f"Card on file: {C_AMEX}. Billing contact: {e}, {p}",
    ("card", C_AMEX), ("email", e), ("phone", p))

# --- CSV rows
e, p = "j.smith@example.com", "+1-303-555-0122"
add("csv_en", f"id,name,email,phone\n1017,J. Smith,{e},{p}", ("email", e), ("phone", p))

ip = "198.51.100.23"
add("csv_en", f"2026-02-11,{ip},GET,/index.html,200,5123", ("ip", ip))

m, ip = "00:00:5E:00:53:3F", "192.0.2.63"
add("csv_en", f"device,mac,ip\nprinter-3f,{m},{ip}", ("mac", m), ("ip", ip))

add("csv_en", f"order_id;card;amount\n500123;{C_CALC2};45.00", ("card", C_CALC2))

add("csv_en", f"name,iban,currency\nNordwind GmbH,{I_DE},EUR", ("iban", I_DE))

# --- meeting notes
e, p, u = "raj.p@example.net", "+44 1632 960987", "https://wiki.example.com/team/roadmap"
add("notes_en", f"Notes 12 May:\n- Raj to send the deck to {e}\n- Dial-in next week: {p}, PIN 4471#\n- Wiki moved to {u}",
    ("email", e), ("phone", p), ("url", u))

add("notes_en", f"Action: rotate the leaked key (api_key={TOK3}) before Friday.", ("secret", TOK3))

u, p = "www.example.net/vendors", "+61 491 570 156"
add("notes_en", f"Decision: vendor portal is {u} ; contact is Lena, {p}", ("url", u), ("phone", p))

u = "https://docs.example.org/guide/install"
add("url_trailing_punct_en", f"The setup steps are documented at {u}.", ("url", u))

add("notes_en", f"Finance confirmed the test charge on {C_DISC} went through; the one on {C_CALC1} was declined.",
    ("card", C_DISC), ("card", C_CALC1))

add("notes_en", f"Old deploy key to be revoked today:\n{PK2}", ("secret", PK2))

# ============================================================= ARABIC, positive
e = "ahmad.salem@example.com"
add("ticket_ar", f"مرحباً، لا أستطيع الدخول إلى حسابي. بريدي الإلكتروني هو {e} ولم يصلني رابط إعادة التعيين.",
    ("email", e))

p = "+966 50 123 4567"
add("ticket_ar", f"رقم جوالي {p} أرجو الاتصال بي بعد الساعة الخامسة مساءً.", ("phone", p))

p, e = _ar("0501234567"), "layla.h@example.org"
add("ticket_ar", f"يمكنكم التواصل معي على الرقم {p} أو عبر البريد {e}", ("phone", p), ("email", e))

u = "https://store.example.com/ar/cart"
add("ticket_ar", f"الصفحة {u} لا تعمل منذ الصباح وتظهر رسالة خطأ.", ("url", u))

add("ticket_ar", f"دفعت بالبطاقة رقم {C_VISA2} وتم خصم المبلغ مرتين.", ("card", C_VISA2))

add("ticket_ar", f"أرجو تحويل المبلغ المسترد إلى الآيبان {I_SA_C} في أقرب وقت.", ("iban", I_SA_C))

add("ticket_ar", f"رقم الآيبان: {I_AE}\nاسم المستفيد: شركة النخبة للتجارة", ("iban", I_AE))

p1, p2 = "0551234567", "0561234567"
add("ticket_ar", f"تذكرة رقم ٤٥١٢: العميل يطلب تغيير رقم الهاتف من {p1} إلى {p2}",
    ("phone", p1), ("phone", p2))

e = "omar_77@example.net"
add("ticket_ar", f"وصلتني رسالة من {e} تطلب بيانات بطاقتي، هل هي منكم فعلاً؟", ("email", e))

n = "noura"
add("ticket_ar", f"الملف موجود في المسار C:\\Users\\{n}\\Downloads\\عقد.pdf ولا أستطيع فتحه.", ("user", n))

# --- chat
e = "sara.n@example.com"
add("chat_ar", f"ابعث لي الملف على {e} لو سمحت", ("email", e))

p = "+971 50 123 4567"
add("chat_ar", f"كلمني على {p} ضروري", ("phone", p))

u = "https://example.org/ar/offers"
add("chat_ar", f"جرب هذا الرابط {u} واشتغل معي تمام", ("url", u))

ip = "203.0.113.40"
add("chat_ar", f"عنوان السيرفر الجديد {ip} والدخول بنفس الحساب القديم", ("ip", ip))

add("chat_ar", f"شبكة الضيوف في المكتب، password: {PW4}", ("secret", PW4))

p = "00966501234567"
add("chat_ar", f"للتواصل واتساب: {p}", ("phone", p))

add("chat_ar", f"حوّل لي المبلغ على حسابي {I_SA} وأرسل الإيصال", ("iban", I_SA))

u = "www.example.net/ar"
add("chat_ar", f"موقعنا الجديد: {u}", ("url", u))

# --- secrets with Arabic key names
add("secret_ar_key", f"كلمة المرور: {PW2}", ("secret", PW2))

add("secret_ar_key", f"بيانات الدخول للوحة التحكم\nاسم المستخدم: admin\nكلمة السر: {PW1}", ("secret", PW1))

add("secret_ar_key", f"الرمز السري: {TOK2}\nصالح حتى نهاية الشهر", ("secret", TOK2))

# --- emails
p, u = "+962 7 9012 3456", "https://clinic.example.net/booking"
add("email_ar", f"السيد أحمد المحترم،\nتم تأكيد موعدكم. للاستفسار يرجى الاتصال على {p} أو زيارة {u}\nمع التحية",
    ("phone", p), ("url", u))

e1, e2 = "h.mansour@example.org", "team-projects@example.org"
add("email_ar", f"من: {e1}\nإلى: {e2}\nالموضوع: محضر الاجتماع\n\nمرفق لكم المحضر للمراجعة.",
    ("email", e1), ("email", e2))

p1, p2, e = "+966 11 123 4567", "+966 55 123 4567", "k.alali@example.com"
add("email_ar", f"م. خالد العلي\nهاتف: {p1}\nجوال: {p2}\nبريد: {e}",
    ("phone", p1), ("phone", p2), ("email", e))

p = _ar("+966 50 123 4567")
add("email_ar", f"هاتف المكتب: {p}", ("phone", p))

p1, p2 = "+20 100 123 4567", "+962 6 501 2345"
add("email_ar", f"رقم خدمة العملاء في مصر {p1} وفي الأردن {p2}", ("phone", p1), ("phone", p2))

e, p, u = "info@example.com", "0112345678", "https://example.com/ar/contact"
add("email_ar", f"راسلنا على {e} أو اتصل بالرقم {p} أو زر {u}",
    ("email", e), ("phone", p), ("url", u))

# --- logs / network
ip = "198.51.100.88"
add("log_ar", f"خطأ: تعذر الاتصال بالخادم {ip} على المنفذ 443 بعد 3 محاولات", ("ip", ip))

ip = "2001:db8:85a3::8a2e:370:7334"
add("log_ar", f"تم تسجيل دخول من عنوان غير معروف: {ip}", ("ip", ip))

m = "00:00:5E:00:53:B4"
add("log_ar", f"الجهاز ذو العنوان الفيزيائي {m} غير مصرح له بالاتصال بالشبكة.", ("mac", m))

ip, m = "192.0.2.77", "00:00:5e:00:53:9d"
add("log_ar", f"الطابعة متصلة على {ip} وعنوان الماك {m}", ("ip", ip), ("mac", m))

p = "01001234567"
add("log_ar", f"تم إرسال رمز التحقق إلى الرقم {p} بنجاح", ("phone", p))

ip1, ip2 = "203.0.113.5", "203.0.113.6"
add("log_ar", f"الرجاء إضافة العنوان {ip1} إلى القائمة البيضاء، وحذف {ip2} منها", ("ip", ip1), ("ip", ip2))

m, ip = "00-00-5E-00-53-42", "192.0.2.129"
add("log_ar", f"الراوتر: {m}، البوابة: {ip}", ("mac", m), ("ip", ip))

# --- traces / shell / config
n = "yousef"
add("trace_ar", f"ظهر لي هذا الخطأ:\n  File \"/home/{n}/مشروع/app.py\", line 10\nSyntaxError: invalid syntax", ("user", n))

add("config_ar", f"أضف هذا السطر في ملف الإعدادات:\nAPI_TOKEN={TOK1}", ("secret", TOK1))

u = "https://api.example.org/v1/reports"
add("config_ar", f"استخدم الترويسة Authorization: Bearer {TOK4} عند طلب {u}", ("secret", TOK4), ("url", u))

add("config_ar", f"هذا التوكن ظهر في السجل: {JWT1}\nهل يجب إبطاله؟", ("secret", JWT1))

add("config_ar", f"وجدت هذا المفتاح في المستودع:\n{PK1}", ("secret", PK1))

n = "fatima"
add("shell_ar", f"$ cp تقرير.pdf /Users/{n}/Desktop/", ("user", n))

add("config_ar", f"db_password={PW3}  # لا تشاركه مع أحد", ("secret", PW3))

# --- invoices / CSV / notes
p = "+966 12 123 4567"
add("invoice_ar", f"فاتورة رقم 2026/118\nالمبلغ المستحق: 3,450.00 ريال\nالتحويل على الآيبان: {I_AE_S}\nللاستفسار: {p}",
    ("iban", I_AE_S), ("phone", p))

add("invoice_ar", f"طريقة الدفع: ماستركارد {C_MC}\nالإجمالي: 249.50 درهم", ("card", C_MC))

add("invoice_ar", f"رقم البطاقة {C_AMEX2} وتاريخ الانتهاء 08/28", ("card", C_AMEX2))

e, p = "sara@example.org", "+971 4 123 4567"
add("csv_ar", f"الاسم,البريد,الهاتف\nسارة,{e},{p}", ("email", e), ("phone", p))

e, u, p = "layla@example.net", "https://docs.example.com/ar/q2-plan", "+966 11 555 0000"
add("notes_ar", f"محضر اجتماع ٣ مارس:\n- ترسل ليلى العرض إلى {e}\n- رابط المستندات: {u}\n- رقم الاتصال الجماعي: {p}",
    ("email", e), ("url", u), ("phone", p))

e = "m.hassan@example.com"
add("notes_ar", f"حسابي البنكي {I_EG} والبريد {e}", ("iban", I_EG), ("email", e))

add("notes_ar", f"تم الاتفاق على السداد عبر الآيبان الأردني {I_JO} قبل نهاية الشهر.", ("iban", I_JO))

add("notes_ar", f"بطاقة الاختبار المستخدمة في العرض: {C_CALC3}", ("card", C_CALC3))

# ======================================================== ENGLISH, hard negatives
add("neg_datetime_en", "Meeting moved to 2026-03-14 at 09:30, room 4.12. Next one is on 21/03/2026.")
add("neg_order_en", "Your order #1002-4471-88 shipped on 12/03/2026 and should arrive in 3-5 days.")
add("neg_price_en", "Total: $1,249.99 (incl. 20% VAT of $208.33). Deposit paid: $250.00.")
add("neg_tracking_en", "Tracking number: 1Z 999 AA1 01 2345 6784, expected delivery Thursday.")
add("neg_version_en", "Upgraded from v2.14.3 to v2.15.0; Windows build 10.0.19045.3803 is required.")
add("neg_version4_en", "Chrome 124.0.6367.91 fixes the crash; the printer firmware is still at version 2.0.1.7.")
add("neg_measure_en", "The room is 4.5 m x 3.2 m, ceiling height 2.75 m, about 14.4 m2.")
add("neg_isbn_en", "ISBN 978-3-16-148410-0, 2nd edition, 384 pages, published 2019.")
add("neg_longid_en", f"Customer ID {NC1} is not a card number, it is our internal ledger key.")
add("neg_longid_en", f"Gift voucher {NC2} has already been redeemed.")
add("neg_longid_en", f"batch_id={NC3} rows=120000 duration=14.2s")
add("neg_hash_en", "sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  test.txt")
add("neg_hash_en", "md5 d41d8cd98f00b204e9800998ecf8427e  empty.txt")
add("neg_commit_en", "commit 9fceb02d0ae598e95dc970b74767f19372d61af8 was reverted in a1b2c3d")
add("neg_uuid_en", "request_id=123e4567-e89b-12d3-a456-426614174000 status=ok elapsed=12ms")
add("neg_product_en", "SKU: AB-1234-XZ, model WH-1000XM5, part no. 4C-22-9A, qty 12")
add("neg_coords_en", "Coordinates: 48.8584, 2.2945 (elevation 35 m)")
add("neg_percent_en", "CPU at 97.5%, memory 63%, disk 81.25% full")
add("neg_math_en", "3.14159 * 2 = 6.28318, and 1024 / 16 = 64")
add("neg_loopback_en", "Bind the dev server to 127.0.0.1:3000; the netmask is 255.255.255.0")
add("neg_loopback_en", "::1 localhost ip6-localhost ip6-loopback")
add("neg_handle_en", "Thanks @team and @maria_dev for the quick review! cc @ops")
add("neg_at_en", "Use @staticmethod or @property here; in CSS it's @media (max-width: 600px).")
add("neg_secretword_en", "Your password must be at least 12 characters and contain a number.")
add("neg_secretword_en", "Your token has expired. Please sign in again to get a new one.")
add("neg_keyvalue_en", "color: blue; margin: 0 auto; z-index: 1000; font-size: 14px")
add("neg_time_en", "The 10:30:45 train was delayed until 11:05:00; timecode 01:22:33:12")
add("neg_colons_en", "std::vector<int>::iterator it = v.begin(); // see ns::Foo::bar")
add("neg_invoice_en", "Invoice INV-2026-000123, PO 4500012345, due in 30 days, ref 20260314-0007")
add("neg_range_en", "Call volume rose from 1,200 to 1,850 between 2019-2023.")
add("neg_measure_en", "Operating range: -40 to 85 C; weight 1.25 kg; 220-240 V, 50/60 Hz")
add("neg_path_en", "Logs are in /var/log/app/2026-03-14.log and the binary in C:\\Program Files\\App\\bin\\app.exe")
add("neg_flight_en", "Flight BA2490 departs 14:05 from gate B32, seat 23A, booking ref XK4T9Q.")
add("neg_ratio_en", "Aspect ratio 16:9, resolution 1920x1080 at 59.94 fps, bitrate 8000 kbps")
add("neg_score_en", "The score was 3-2 after 90+4 minutes; attendance 54,321.")
add("neg_noemail_en", "Email us at support [at] our domain, the address is on the contact page.")
add("neg_version_en", "pip install requests==2.31.0 numpy>=1.26.4")
add("neg_secretword_en", "The secret to good bread is time: 18 hours of proofing at 4 C.")
add("neg_longid_en", "Dataset has 1,048,576 rows; IDs range from 100000000001 to 100000099999.")

# ========================================================= ARABIC, hard negatives
add("neg_datetime_ar", "الاجتماع يوم 14/03/2026 الساعة 10:30 صباحاً في القاعة رقم 5.")
add("neg_price_ar", "سعر المنتج 1,299.00 ريال بعد خصم 15%.")
add("neg_order_ar", "رقم الطلب 20260314-00871 وسيصل خلال ٣ إلى ٥ أيام.")
add("neg_tracking_ar", "رقم التتبع: RR123456785SA وحالة الشحنة: في الطريق")
add("neg_version4_ar", "تم التحديث إلى الإصدار 3.2.1.0 من التطبيق.")
add("neg_measure_ar", "مساحة الشقة ١٢٠ متراً مربعاً والإيجار ٤٥٠٠ ريال شهرياً.")
add("neg_isbn_ar", "ردمك 978-9953-0-1234-5، الطبعة الثالثة، ٢٥٦ صفحة.")
add("neg_longid_ar", f"رقم العضوية {NC1} ليس رقم بطاقة بنكية.")
add("neg_longid_ar", f"الرقم المرجعي للمعاملة: {NC4_AR}")
add("neg_coords_ar", "الإحداثيات: 24.7136, 46.6753")
add("neg_percent_ar", "نسبة الإنجاز 87.5% والمتبقي 12.5%.")
add("neg_handle_ar", "شكراً @فريق_الدعم و @sara_dev على المساعدة السريعة")
add("neg_loopback_ar", "اضبط العنوان على 127.0.0.1 وقناع الشبكة 255.255.255.0")
add("neg_secretword_ar", "كلمة المرور يجب أن تتكون من ٨ أحرف على الأقل.")
add("neg_secretword_ar", "انتهت صلاحية الرمز، يرجى تسجيل الدخول من جديد.")
add("neg_invoice_ar", "رقم الفاتورة INV-2026-0457 بتاريخ ٢٠٢٦/٠٣/١٤ بمبلغ ٣٬٤٥٠ ريال")
add("neg_measure_ar", "درجة الحرارة ٤٢ مئوية والرطوبة ١٥٪")
add("neg_uuid_ar", "معرف الطلب: 123e4567-e89b-12d3-a456-426614174998")
add("neg_commit_ar", "آخر تعديل: commit 4f9a2c1e7b3d على الفرع main")
add("neg_math_ar", "٢ + ٢ = ٤ و ١٠٠ ÷ ٤ = ٢٥")
add("neg_flight_ar", "الرحلة SV1021 تقلع الساعة 23:45 من البوابة 12، المقعد 14C.")
add("neg_product_ar", "كود المنتج: XK-4471-B، الكمية: 250، الوزن 1.5 كجم")
add("neg_number_ar", "عدد السكان ٣٥٬٩٥٠٬٠٠٠ نسمة تقريباً عام ٢٠٢٤")

# ---------------------------------------------------------------- self-check
_KINDS = {"email", "url", "ip", "mac", "phone", "card", "iban", "secret", "user"}
for _i, _item in enumerate(ITEMS):
    for _s in _item["spans"]:
        assert _s["kind"] in _KINDS, (_i, _s["kind"])
        assert _s["value"] and _s["value"] in _item["text"], (_i, _s["value"])
