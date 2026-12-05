import argparse, smtplib, ssl, sys, os
from email.message import EmailMessage
from email.utils import formataddr, make_msgid
import banner

def build_msg(a):
    m = EmailMessage()
    m["From"]       = formataddr((a.from_name or "", a.from_addr))
    m["To"]         = a.to
    m["Subject"]    = a.subject
    m["Message-ID"] = make_msgid(domain=a.from_addr.split("@")[-1])
    if a.reply_to:
        m["Reply-To"] = a.reply_to
    if a.html:
        m.set_content(a.body)
        m.add_alternative(a.body, subtype="html")
    else:
        m.set_content(a.body)
    return m

def send(a, msg):
    ctx = ssl.create_default_context()
    port = int(a.port)
    if port == 465:
        with smtplib.SMTP_SSL(a.relay, port, context=ctx, timeout=30) as s:
            s.login(a.user, a.password)
            s.send_message(msg)
        return
    with smtplib.SMTP(a.relay, port, timeout=30) as s:
        s.ehlo()
        if a.starttls:
            s.starttls(context=ctx)
            s.ehlo()
        if a.user and a.password:
            s.login(a.user, a.password)
        s.send_message(msg)

def main():
    banner.show()
    p = argparse.ArgumentParser()
    p.add_argument("--to", required=True)
    p.add_argument("--from-addr", required=True)
    p.add_argument("--from-name", default="")
    p.add_argument("--subject", required=True)
    p.add_argument("--body", required=True)
    p.add_argument("--html", action="store_true")
    p.add_argument("--reply-to", default=None)
    p.add_argument("--relay", required=True)
    p.add_argument("--port", default=587)
    p.add_argument("--user", required=True)
    p.add_argument("--pass", dest="password", default=os.environ.get("SMTP_PASS"))
    p.add_argument("--no-starttls", dest="starttls", action="store_false")
    a = p.parse_args()

    if not a.password:
        banner.die("no password — set SMTP_PASS or pass --pass", 2)

    msg = build_msg(a)
    try:
        send(a, msg)
        print(f"[+] sent -> {a.to} via {a.relay}:{a.port}")
    except smtplib.SMTPAuthenticationError as e:
        banner.die(f"auth failed: {e.smtp_code} {e.smtp_error}", 2)
    except smtplib.SMTPSenderRefused as e:
        banner.die(f"sender refused (SPF/DMARC?): {e.smtp_code} {e.smtp_error}", 4)
    except smtplib.SMTPRecipientsRefused as e:
        banner.die(f"recipients refused: {e.recipients}", 3)
    except smtplib.SMTPException as e:
        banner.die(f"smtp error: {e}", 5)
    except Exception as e:
        banner.die(f"{type(e).__name__}: {e}", 1)

if __name__ == "__main__":
    main()