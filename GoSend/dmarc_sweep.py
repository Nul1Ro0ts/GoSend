import subprocess, sys, re, json
from pathlib import Path
import banner

def policy(domain):
    try:
        out = subprocess.run(["dig","+short","TXT",f"_dmarc.{domain}"],
                             capture_output=True, text=True, timeout=8).stdout.strip()
    except Exception as e:
        return {"domain": domain, "raw": "", "p": "unknown", "sp": None,
                "verdict": "error", "detail": f"{type(e).__name__}: {e}"}
    if not out:
        return {"domain": domain, "raw": "", "p": "missing", "sp": None, "verdict": "spoofable"}
    tags = dict(re.findall(r"(\w+)\s*=\s*([^;]+)", out))
    p  = tags.get("p",  "").strip().lower()
    sp = tags.get("sp", "").strip().lower() or None
    if p == "reject":       verdict = "blocked"
    elif p == "quarantine": verdict = "spam-likely"
    elif p == "none":       verdict = "spoofable"
    else:                   verdict = "unknown"
    return {"domain": domain, "raw": out, "p": p, "sp": sp, "verdict": verdict}

def main():
    banner.show()
    if len(sys.argv) < 2:
        banner.die("usage: dmarc_sweep.py domains.txt", 1)
    try:
        domains = [l.strip() for l in Path(sys.argv[1]).read_text().splitlines() if l.strip()]
    except FileNotFoundError:
        banner.die(f"domains file not found: {sys.argv[1]}", 1)
    if not domains:
        banner.die("domains file is empty", 1)
    out = [policy(d) for d in domains]
    for r in out:
        print(f"{r['verdict']:14} p={r['p']:10} {r['domain']}")
    Path("dmarc_results.json").write_text(json.dumps(out, indent=2))
    print(f"[i] wrote dmarc_results.json ({len(out)} entries)")

if __name__ == "__main__":
    main()