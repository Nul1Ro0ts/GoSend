package main

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)


type Provider struct {
	Name       string
	Host       string
	Port       int
	TLS        string 
	FreeLimit  string
	CustomFrom string 
	Notes      string
}

var Providers = []Provider{
	{"Brevo", "smtp-relay.brevo.com", 587, "starttls", "300/day", "verified domain or single sender", "most generous free tier; sender verification is manual"},
	{"Mailgun", "smtp.mailgun.org", 587, "starttls", "100/day", "verified domain", "sandbox domain only sends to authorized recipients"},
	{"Resend", "smtp.resend.com", 465, "implicit", "100/day, 3000/mo", "verified domain", "modern API; strict about domain ownership"},
	{"SMTP2GO", "mail.smtp2go.com", 587, "starttls", "1000/mo", "verified sender", "reliable; low ceiling"},
	{"Elastic Email", "smtp.elasticemail.com", 2525, "starttls", "100/day", "verified domain", "2525 fallback when 25/587 blocked"},
	{"Mailjet", "in-v3.mailjet.com", 587, "starttls", "200/day, 6000/mo", "verified domain", "requires DKIM records"},
	{"Mailtrap", "sandbox.smtp.mailtrap.io", 587, "starttls", "unlimited (sandbox)", "n/a — sandbox capture only", "best for testing rendering, never delivers"},
	{"Maileroo", "smtp.maileroo.com", 587, "starttls", "3000/mo, 2 domains", "verified domain", "no branding on free tier; domain CNAME verification"},
	{"Mailrelay", "(panel-issued host)", 587, "starttls", "80000/mo, 20k contacts", "verified sender/domain", "largest free volume; marketing-oriented; sender verification"},
	{"ZeptoMail", "smtp.zeptomail.com", 587, "starttls", "10k credits", "verified domain", "Zoho transactional; domain must be proven"},
	{"Gmail SMTP", "smtp.gmail.com", 587, "starttls", "500/day", "only sends as your own Gmail address", "app password + 2FA required; cannot spoof"},
	{"SendGrid", "smtp.sendgrid.net", 587, "starttls", "100/day (trial)", "verified sender", "trial now requires domain auth"},
	{"Amazon SES", "email-smtp.<region>.amazonaws.com", 587, "starttls", "62000/mo from EC2", "verified domain", "production access needs review"},
	{"M365 connector", "smtp.office365.com", 587, "starttls", "tenant-based", "fixed source IP, any From within tenant", "inbound connector trusts an IP — not public, not free-tier"},
}


type DomainReport struct {
	Domain      string   `json:"domain"`
	OrgDomain   string   `json:"org_domain"`
	SPF         string   `json:"spf"`
	SPFAll      string   `json:"spf_all"`      
	SPFRaw      string   `json:"spf_raw_all"`  
	SPFIncludes []string `json:"spf_includes"` 
	DMARCPolicy string   `json:"dmarc_policy"`
	SubPolicy   string   `json:"dmarc_sub_policy"` 
	DMARCPct    int      `json:"dmarc_pct"`
	DMARCRecord string   `json:"dmarc_record"`
	DKIM        string   `json:"dkim_selector"` 
	Gate        string   `json:"gate"`          
	Verdict     string   `json:"verdict"`
	Note        string   `json:"note"`
}

var dkimSelectors = []string{
	"google", "default", "selector1", "selector2", "k1", "s1", "s2",
	"mail", "dkim", "mandrill", "smtp", "protonmail", "zoho", "cm",
}

func lookupTXT(ctx context.Context, name string) []string {
	r := net.Resolver{}
	recs, err := r.LookupTXT(ctx, name)
	if err != nil {
		return nil
	}
	return recs
}

func firstTXT(recs []string, prefix string) string {
	for _, r := range recs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), strings.ToLower(prefix)) {
			return r
		}
	}
	return ""
}

func ProbeDomain(domain string) DomainReport {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return probeDomain(ctx, domain)
}

func probeDomain(ctx context.Context, domain string) DomainReport {
	domain = strings.ToLower(strings.TrimSpace(domain))
	rep := DomainReport{Domain: domain, OrgDomain: orgDomain(domain)}

	if spf := firstTXT(lookupTXT(ctx, domain), "v=spf1"); spf != "" {
		rep.SPF = spf
		rep.SPFRaw = allQualifier(spf)
		rep.SPFIncludes = spfIncludes(spf)
		rep.SPFAll = resolveSPFAll(ctx, domain, 0, map[string]bool{})
	} else {
		rep.SPFAll = "none"
		rep.SPFRaw = "none"
	}

	dm := firstTXT(lookupTXT(ctx, "_dmarc."+domain), "v=DMARC1")
	if dm == "" && rep.OrgDomain != domain {
		dm = firstTXT(lookupTXT(ctx, "_dmarc."+rep.OrgDomain), "v=DMARC1")
	}
	rep.DMARCRecord = dm
	rep.DMARCPolicy = dmarcPolicy(dm)
	rep.SubPolicy = dmarcTag(dm, "sp")
	rep.DMARCPct = dmarcPct(dm)

	for _, sel := range dkimSelectors {
		if rec := firstTXT(lookupTXT(ctx, sel+"._domainkey."+domain), "v=DKIM1"); rec != "" {
			rep.DKIM = sel
			break
		}
	}

	rep.Verdict, rep.Note = verdict(rep)
	rep.Gate = gmailGate(rep)
	return rep
}

func spfIncludes(spf string) []string {
	var out []string
	for _, f := range strings.Fields(spf) {
		lf := strings.ToLower(f)
		if strings.HasPrefix(lf, "include:") || strings.HasPrefix(lf, "redirect=") {
			i := strings.IndexByte(lf, ':')
			if i < 0 {
				i = strings.IndexByte(lf, '=')
			}
			target := strings.TrimSpace(f[i+1:])
			if target != "" && !containsFold(out, target) {
				out = append(out, target)
			}
		}
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

func allQualifier(spf string) string {
	for _, f := range strings.Fields(spf) {
		lf := strings.ToLower(f)
		if lf == "all" {
			return "+all"
		}
		if strings.HasSuffix(lf, "all") && len(lf) == 4 {
			switch lf[0] {
			case '-', '~', '?', '+':
				return lf
			}
		}
	}
	return "none"
}

func resolveSPFAll(ctx context.Context, domain string, depth int, seen map[string]bool) string {
	if depth > 3 || seen[domain] {
		return "none"
	}
	seen[domain] = true
	spf := firstTXT(lookupTXT(ctx, domain), "v=spf1")
	if spf == "" {
		return "none"
	}
	if q := allQualifier(spf); q != "none" {
		return q
	}
	for _, f := range strings.Fields(spf) {
		lf := strings.ToLower(f)
		if strings.HasPrefix(lf, "redirect=") {
			target := strings.TrimSpace(f[len("redirect="):])
			if target == "" {
				return "none"
			}
			return resolveSPFAll(ctx, target, depth+1, seen)
		}
	}
	return "none"
}

func dmarcPolicy(rec string) string {
	if rec == "" {
		return "missing"
	}
	if p := dmarcTag(rec, "p"); p != "" {
		return p
	}
	return "none"
}

func dmarcTag(rec, tag string) string {
	for _, part := range strings.Split(rec, ";") {
		part = strings.TrimSpace(part)
		eq := strings.IndexByte(part, '=')
		if eq < 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(part[:eq]), tag) {
			return strings.ToLower(strings.TrimSpace(part[eq+1:]))
		}
	}
	return ""
}

func dmarcPct(rec string) int {
	if v := dmarcTag(rec, "pct"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return 100
}

func orgDomain(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	labels := strings.Split(host, ".")
	if len(labels) < 3 {
		return host
	}
	twoLevel := map[string]bool{
		"co.uk": true, "org.uk": true, "gov.uk": true, "ac.uk": true, "me.uk": true,
		"com.au": true, "net.au": true, "org.au": true, "gov.au": true, "edu.au": true,
		"co.nz": true, "co.jp": true, "or.jp": true, "ne.jp": true, "co.kr": true,
		"com.br": true, "com.cn": true, "com.hk": true, "com.sg": true, "com.tr": true,
		"co.za": true, "co.in": true, "com.mx": true, "com.ar": true, "com.pl": true,
	}
	last2 := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if twoLevel[last2] {
		if len(labels) == 3 {
			return host // mail.gov.uk is already registrable
		}
		return labels[len(labels)-3] + "." + last2
	}
	return last2
}

func verdict(r DomainReport) (string, string) {
	enforced := r.DMARCPolicy == "reject" || r.DMARCPolicy == "quarantine"

	switch {
	case r.DMARCPolicy == "reject":
		return "blocked", "p=reject — forged From bounces at the receiving MTA"
	case r.DMARCPolicy == "quarantine":
		return "junk", "p=quarantine — DMARC action files it as junk"
	}

	switch r.SPFAll {
	case "+all":
		return "free-pass", "+all — any IP passes SPF, so DMARC aligns and passes even unsigned"
	case "?all":
		return "neutral", "?all — SPF neutral; Gmail needs a pass, so this is spam at best"
	case "~all":
		return "soft", "~all — SPF softfail; delivered to junk, Gmail scores it down hard"
	case "-all":
		return "hard", "-all — SPF fails from an unauthorized IP and there is no DKIM to fall back on; Gmail answers 550 5.7.26"
	case "none":
		if enforced {
			return "blocked", "no SPF record and DMARC enforced"
		}
		return "small-only", "no SPF and no DMARC — inbox at small MTAs that do not require auth, 550 5.7.26 at Gmail"
	}
	return "unknown", "unrecognized SPF shape"
}

func gmailGate(r DomainReport) string {
	switch r.DMARCPolicy {
	case "reject":
		return "reject"
	case "quarantine":
		return "junk"
	}
	switch r.SPFAll {
	case "+all":
		return "inbox"
	case "~all", "?all":
		return "junk"
	case "-all":
		return "reject"
	case "none":
		return "reject" 
	}
	return "unknown"
}

func ProbeDomains(domains []string, workers int) []DomainReport {
	if workers <= 0 {
		workers = 8
	}
	results := make([]DomainReport, len(domains))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, d string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = ProbeDomain(strings.TrimSpace(d))
		}(i, d)
	}
	wg.Wait()
	return results
}


func RankOrders(reports []DomainReport) []DomainReport {
	rank := map[string]int{
		"free-pass":  0,
		"small-only": 1,
		"neutral":    2,
		"soft":       3,
		"hard":       4,
		"junk":       5,
		"blocked":    6,
		"unknown":    7,
	}
	out := append([]DomainReport{}, reports...)
	sort.SliceStable(out, func(i, j int) bool {
		return rank[out[i].Verdict] < rank[out[j].Verdict]
	})
	return out
}

func RankDomains(reports []DomainReport) []DomainReport { return RankOrders(reports) }

type RelayReport struct {
	Addr        string `json:"addr"`
	From        string `json:"from"`
	To          string `json:"to"`
	Banner      string `json:"banner"`
	EHLO        bool   `json:"ehlo"`
	StartTLS    bool   `json:"starttls"`
	AUTH        string `json:"auth"`
	OpenRelay   bool   `json:"open_relay"`
	ForeignFrom bool   `json:"foreign_from"`
	Detail      string `json:"detail"`
}

func ProbeRelay(addr string, timeout time.Duration) RelayReport {
	nano := time.Now().UnixNano()
	return ProbeRelayAs(addr,
		fmt.Sprintf("spoof-probe-%d@example.org", nano),
		"postmaster@example.com",
		timeout)
}

func ProbeRelayAs(addr, from, to string, timeout time.Duration) RelayReport {
	rep := RelayReport{Addr: addr, From: from, To: to}
	if timeout == 0 {
		timeout = 12 * time.Second
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		rep.Detail = "bad address: " + err.Error()
		return rep
	}

	c, err := DialSMTP(DialOptions{Addr: addr, TLSMode: "none", ServerName: host, Timeout: timeout})
	if err != nil {
		rep.Detail = "dial: " + err.Error()
		return rep
	}
	defer c.Quit()

	rep.Banner = "220 connected"

	if err := c.EHLO("probe.local"); err != nil {
		rep.Detail = "ehlo: " + err.Error()
		return rep
	}
	rep.EHLO = true
	if _, ok := c.Extension("STARTTLS"); ok {
		rep.StartTLS = true
	}
	if v, ok := c.Extension("AUTH"); ok {
		rep.AUTH = v
	}

	if err := c.MailFrom(from); err != nil {
		rep.Detail = "MAIL FROM refused: " + err.Error()
		return rep
	}
	rep.ForeignFrom = true

	if err := c.RcptTo(to); err != nil {
		rep.Detail = "MAIL accepted, RCPT refused: " + err.Error()
		c.RSET()
		return rep
	}
	rep.OpenRelay = true
	rep.Detail = "accepts " + from + " -> " + to + " with no auth — relayable"
	c.RSET()
	return rep
}

func ProbeRelays(addrs []string, workers int, timeout time.Duration) []RelayReport {
	if workers <= 0 {
		workers = 8
	}
	out := make([]RelayReport, len(addrs))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, a string) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = ProbeRelay(a, timeout)
		}(i, a)
	}
	wg.Wait()
	return out
}


type MXReport struct {
	Domain string        `json:"domain"`
	MX     []string      `json:"mx"`
	Tests  []RelayReport `json:"tests"`
	Note   string        `json:"note"`
}

func ProbeMX(domain string, timeout time.Duration) MXReport {
	rep := MXReport{Domain: domain}
	reachable := 0

	mxs, err := net.LookupMX(domain)
	if err != nil || len(mxs) == 0 {
		rep.Note = "no MX"
		return rep
	}
	sort.Slice(mxs, func(i, j int) bool { return mxs[i].Pref < mxs[j].Pref })

	
	if len(mxs) == 1 && strings.Trim(mxs[0].Host, ".") == "" {
		rep.Note = "null MX — domain accepts no mail"
		return rep
	}

	for _, mx := range mxs {
		hostName := strings.TrimSuffix(mx.Host, ".")
		if hostName == "" {
			continue
		}
		host := net.JoinHostPort(hostName, "25")
		rep.MX = append(rep.MX, host)
		r := ProbeRelayAs(host, "postmaster@"+domain, "postmaster@"+domain, timeout)
		rep.Tests = append(rep.Tests, r)
		if r.EHLO {
			reachable++
		}
		if r.OpenRelay {
			rep.Note = "INTERNAL SPOOF: " + host + " relays same-domain envelope without auth"
		}
	}
	if rep.Note == "" {
		if reachable == 0 {
			rep.Note = "MX unreachable — outbound port 25 filtered from here"
		} else {
			rep.Note = "MX requires auth or refuses same-domain relay"
		}
	}
	return rep
}

func ProbeMXs(domains []string, workers int, timeout time.Duration) []MXReport {
	if workers <= 0 {
		workers = 6
	}
	out := make([]MXReport, len(domains))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, d := range domains {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, d string) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = ProbeMX(d, timeout)
		}(i, d)
	}
	wg.Wait()
	return out
}


type Source struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Kind    string `json:"kind"`
	Verdict string `json:"verdict"`
}

var Sources = []Source{
	{
		Name:    "chenjj/espoofer",
		URL:     "https://github.com/chenjj/espoofer",
		Kind:    "reference tool",
		Verdict: "the canonical SPF/DKIM/DMARC bypass test harness (USENIX Sec '20). Its Gmail/Outlook/Yahoo bypasses were reported and fixed in 2020. Current value is as a test-case index: server_a1..a6, client_a1..a5. Same-domain envelope spoof (server_a*) still works on misconfigured MXes.",
	},
	{
		Name:    "ncaio/mxmap",
		URL:     "https://github.com/ncaio/mxmap",
		Kind:    "scanner",
		Verdict: "closest match to what this project does: MX resolution, SPF/DMARC/DKIM probing, open-relay test, and the internal-spoof test (postmaster -> postmaster on the target's own MX). Written in Go. gosend mxscan implements the same mechanic natively.",
	},
	{
		Name:    "bl4ckmamb4/OpenRelayMagic",
		URL:     "https://github.com/bl4ckmamb4/OpenRelayMagic",
		Kind:    "scanner",
		Verdict: "checks 587 and 465 for open-relay behaviour. Useful as a ports list but almost nothing answers open in 2026 — modern MTAs auth-gate at MAIL FROM.",
	},
	{
		Name:    "aziz0x48/xSMTP",
		URL:     "https://github.com/aziz0x48/xSMTP",
		Kind:    "mass scanner",
		Verdict: "multithreaded CIDR sweeper that saves live hosts and then attempts a test send. Output lists from this class of tool age out in hours: relays get RBL'd, port 25 gets filtered, and the lists circulate long after they stop working.",
	},
	{
		Name:    "nmap/scripts/smtp-open-relay.nse",
		URL:     "https://github.com/nmap/nmap/blob/master/scripts/smtp-open-relay.nse",
		Kind:    "scan module",
		Verdict: "the reference implementation of the relay test — tries 16 different MAIL FROM / RCPT TO combinations. gosend relay does the single most indicative pair; nmap's is the thorough version.",
	},
	{
		Name:    "SeppPenner/SimpleEmailSpoofer",
		URL:     "https://github.com/SeppPenner/SimpleEmailSpoofer",
		Kind:    "client tool",
		Verdict: "raw MX sender, no relay. Exactly gosend send -mx. Requires outbound port 25 and a clean IP; without PTR and reputation Gmail drops it before the header matters.",
	},
	{
		Name:    "Triotion/email-spoofing",
		URL:     "https://github.com/Triotion/email-spoofing",
		Kind:    "client tool",
		Verdict: "authenticated relay + forged header From. This is the path that still delivers: your relay authenticates the envelope, the header From is whatever the weak target domain allows.",
	},
	{
		Name:    "SmookeyDev/spf-spoofer",
		URL:     "https://github.com/SmookeyDev/spf-spoofer",
		Kind:    "client tool",
		Verdict: "direct-to-MX SPF test. Same class as -mx.",
	},
	{
		Name:    "r/sysadmin — 'email sender spoofed without detectable'",
		URL:     "https://reddit.com/r/sysadmin/comments/1uo1rw1/",
		Kind:    "community consensus",
		Verdict: "the accurate answer from working mail admins: spoofing succeeds only when the target domain has no strict SPF/DKIM/DMARC, or when the sending provider fails to rewrite. Gmail's own classifier catches the rest.",
	},
	{
		Name:    "r/Hacking_Tutorials — 'Is email spoofing dead?'",
		URL:     "https://reddit.com/r/Hacking_Tutorials/comments/1r2hka3/",
		Kind:    "community consensus",
		Verdict: "ML filtering overtook auth as the barrier. Even a message that passes SPF/DKIM/DMARC gets scored on link structure, header anomalies and sending history — authentication is necessary, not sufficient.",
	},
	{
		Name:    "r/msp — 'outbound SMTP without sender verification'",
		URL:     "https://www.reddit.com/r/msp/comments/1l4v1hv/",
		Kind:    "provider behaviour",
		Verdict: "no commercial provider offers it. SMTP2GO's change (every sender domain must publish CNAME verification) is the industry-wide direction; the answer in that thread is that such a relay no longer exists.",
	},
	{
		Name:    "lbesecker195/AI-Agent-Email-List",
		URL:     "https://github.com/lbesecker195/AI-Agent-Email-List",
		Kind:    "self-hostable relay",
		Verdict: "free, no-card, agent-signup SMTP relay — and it still refuses to send from an unverified domain ('A domain must be verified in DNS before it can send'). Confirms the pattern at the source level: the gate is DNS proof of ownership, not a paywall.",
	},
	{
		Name:    "suped.com — Gmail rejects unauthenticated gmail.com",
		URL:     "https://suped.com/learn/email-deliverability/why-is-gmail-rejecting-unauthenticated-email-from-gmailcom-due-to-dmarc-policy-when-sending-via-",
		Kind:    "deliverability analysis",
		Verdict: "resolves the p=none paradox: gmail.com's published DMARC is p=none, but that binds other receivers; Google as a mailbox provider applies stricter internal policy and returns 550 5.7.26 for forged @gmail.com even through SendGrid. Forging gmail.com is dead at Gmail.",
	},
	{
		Name:    "nanoPost — Free and unauthenticated SMTP in 2026",
		URL:     "https://nanopo.st/reference/free-smtp-servers-and-open-relays",
		Kind:    "industry reference",
		Verdict: "the open-relay class is functionally extinct: RBLs index it in hours, clouds block port 25, and bulk-sender auth rejects it. Every 'free SMTP' provider authenticates. Three real free paths and none is unauthenticated relay.",
	},
	{
		Name:    "emkei.cz — free fake mailer",
		URL:     "https://emkei.cz",
		Kind:    "online spoof service",
		Verdict: "live since 2009; arbitrary header From injected via its own MTA. Gives header control, not authentication: no DKIM for the forged domain, so strict receivers reject and gmail.com is refused. Useful to demonstrate missing DMARC, not to reach Gmail.",
	},
	{
		Name:    "Wang et al. — Email Spoofing with SMTP Smuggling (USENIX Sec '25)",
		URL:     "https://gangw.cs.illinois.edu/smtp-usenix25.pdf",
		Kind:    "academic",
		Verdict: "smuggling bypasses SPF and DMARC by abusing end-of-data parsing differences on shared infrastructure. Postfix/Sendmail/Exim patched; Haraka and Axigen still vulnerable to some payloads. Spoofs tenants of the vulnerable relay, not gmail.com.",
	},
	{
		Name:    "Exim CVE-2026-94057 / Postfix 3.11.7",
		URL:     "https://seclists.org/oss-sec/2026/q3/701",
		Kind:    "patch advisory",
		Verdict: "the 2026 smuggling fixes: Exim before 4.100.1 and the 3.11.7 legacy releases close crafted-DATA smuggling. Any relay hunt must check the MTA version, because an unpatched Exim 4.x still smuggles.",
	},
	{
		Name:    "Maileroo / Mailrelay free tiers",
		URL:     "https://maileroo.com/pricing",
		Kind:    "provider behaviour",
		Verdict: "the most generous 2026 free tiers (3,000/mo across 2 verified domains; 80,000/mo with verified senders) still require DNS proof of the sending domain. More volume, same gate: no foreign From.",
	},
}
