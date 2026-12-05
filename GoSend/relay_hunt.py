import smtplib, ssl, json, sys
from pathlib import Path
import banner

def probe(entry, fake_from, fake_to):
    host, port = entry["host"], int(entry.get("port", 587))
    user, pw   = entry["user"], entry["pass"]
    ctx = ssl.create_default_context()
    result = {"host": host, "port": port, "auth": False, "accepted_from": False, "detail": ""}
    try:
        if port == 465:
            s = smtplib.SMTP_SSL(host, port, context=ctx, timeout=15)
        else:
            s = smtplib.SMTP(host, port, timeout=15)
            s.ehlo(); s.starttls(context=ctx); s.ehlo()
        try:
            s.login(user, pw)
            result["auth"] = True
        except smtplib.SMTPAuthenticationError as e:
            result["detail"] = f"auth failed: {e.smtp_code}"
            s.quit(); return result
        s.mail(fake_from)
        result["accepted_from"] = True
        try:
            s.rcpt(fake_to)
        except smtplib.SMTPRecipientsRefused:
            result["detail"] = "rcpt refused (ok — from accepted)"
        s.rset()
        s.quit()
    except Exception as e:
        result["detail"] = f"{type(e).__name__}: {e}"
    return result

def main():
    banner.show()
    if len(sys.argv) < 2:
        banner.die("usage: relay_hunt.py <relays.json> [fake_from] [fake_to]", 1)
    try:
        entries = json.loads(Path(sys.argv[1]).read_text())
    except FileNotFoundError:
        banner.die(f"relays file not found: {sys.argv[1]}", 1)
    except json.JSONDecodeError as e:
        banner.die(f"invalid json: {e}", 1)
    fake_from = sys.argv[2] if len(sys.argv) > 2 else "admin@example.com"
    fake_to   = sys.argv[3] if len(sys.argv) > 3 else "test@example.com"
    for e in entries:
        r = probe(e, fake_from, fake_to)
        mark = "OK " if (r["auth"] and r["accepted_from"]) else "-- "
        print(f"{mark}{r['host']}:{r['port']} auth={r['auth']} from={r['accepted_from']} {r['detail']}")

if __name__ == "__main__":
    main()