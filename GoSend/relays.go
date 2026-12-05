package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type RelayClass struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	TLS    string `json:"tls"` 
	Class  string `json:"class"`
	Region string `json:"region"`
	Note   string `json:"note"`
}

var ClassC = []RelayClass{
	{"i.ua", "smtp.i.ua", 465, "implicit", "C", "UA", "Exim; MAIL accepted pre-auth, relay denied at RCPT"},
	{"meta.ua", "smtp.meta.ua", 465, "implicit", "C", "UA", "MAIL accepted pre-auth, relay denied at RCPT"},
	{"ukr.net", "smtp.ukr.net", 465, "implicit", "C", "UA", "530 at MAIL"},
	{"abv.bg", "smtp.abv.bg", 465, "implicit", "C", "BG", "no answer from this egress"},
	{"mail.bg", "smtp.mail.bg", 465, "implicit", "C", "BG", "554 at connect — client IP/PTR rejected"},
	{"seznam.cz", "smtp.seznam.cz", 465, "implicit", "C", "CZ", "530 at MAIL; OAUTHBEARER offered"},
	{"wp.pl", "smtp.wp.pl", 465, "implicit", "C", "PL", "553 — rejects the sender domain outright"},
	{"onet.pl", "smtp.poczta.onet.pl", 465, "implicit", "C", "PL", "validates sender domain at RCPT"},
	{"interia.pl", "poczta.interia.pl", 465, "implicit", "C", "PL", "host does not resolve; try poczta.interia.pl"},
	{"rambler.ru", "smtp.rambler.ru", 465, "implicit", "C", "RU", "530 at MAIL"},
	{"libero.it", "smtp.libero.it", 465, "implicit", "C", "IT", "TLS handshake dropped for this egress"},
	{"virgilio.it", "smtp.virgilio.it", 465, "implicit", "C", "IT", "TLS handshake dropped for this egress"},
	{"free.fr", "smtp.free.fr", 465, "implicit", "C", "FR", "client-host rejection at RCPT"},
	{"laposte.net", "smtp.laposte.net", 465, "implicit", "C", "FR", "sender rejected at MAIL"},
}

type RelayProbe struct {
	Name      string   `json:"name"`
	Addr      string   `json:"addr"`
	Banner    string   `json:"banner"`
	TLS       bool     `json:"tls"`
	Auth      []string `json:"auth"`
	MailCode  int      `json:"mail_code"`
	MailReply string   `json:"mail_reply"`
	RcptCode  int      `json:"rcpt_code"`
	RcptReply string   `json:"rcpt_reply"`
	Verdict   string   `json:"verdict"`
	Note      string   `json:"note"`
}

func probeRelayEndpoint(rc RelayClass, senderDomain, rcpt string, timeout time.Duration) RelayProbe {
	p := RelayProbe{Name: rc.Name, Addr: fmt.Sprintf("%s:%d", rc.Host, rc.Port)}
	if timeout == 0 {
		timeout = 8 * time.Second
	}
	addr := p.Addr
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		p.Verdict, p.Note = "unreachable", err.Error()
		return p
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))

	var c net.Conn = conn
	if rc.TLS == "implicit" {
		tc := tls.Client(conn, &tls.Config{ServerName: rc.Host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12})
		if err := tc.Handshake(); err != nil {
			p.Verdict, p.Note = "tls-failed", err.Error()
			return p
		}
		c = tc
		p.TLS = true
	}

	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	read := func() (int, string) {
		code := 0
		var last string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return code, last
			}
			line = strings.TrimRight(line, "\r\n")
			last = line
			if len(line) >= 3 {
				fmt.Sscanf(line[:3], "%d", &code)
			}
			if len(line) < 4 || line[3] != '-' {
				return code, last
			}
		}
	}
	send := func(s string) (int, string) {
		w.WriteString(s + "\r\n")
		w.Flush()
		return read()
	}

	if code, banner := read(); code == 0 {
		p.Verdict, p.Note = "no-banner", banner
		return p
	} else {
		p.Banner = banner
		if code >= 500 {
			p.Verdict, p.Note = "ip-blocked", banner
			return p
		}
	}

	code, ehlo := send("EHLO probe.local")
	if code >= 500 {
		p.Verdict, p.Note = "ehlo-refused", ehlo
		return p
	}
	for _, line := range strings.Split(ehlo, "\n") {
		u := strings.ToUpper(strings.TrimRight(line, "\r"))
		if strings.HasPrefix(u, "250") && strings.Contains(u, "AUTH") {
			fields := strings.Fields(u)
			for i, f := range fields {
				if f == "AUTH" || f == "AUTH=" {
					p.Auth = append(p.Auth, strings.Join(fields[i+1:], " "))
				}
			}
		}
	}

	p.MailCode, p.MailReply = send("MAIL FROM:<probe@" + senderDomain + ">")
	if p.MailCode >= 500 || p.MailCode == 0 {
		low := strings.ToLower(p.MailReply)
		switch {
		case p.MailCode == 530, p.MailCode == 535, p.MailCode == 538, strings.Contains(low, "authentication required"), strings.Contains(low, "authentication required"):
			p.Verdict, p.Note = "auth-required", p.MailReply
		case strings.Contains(low, "client host") || strings.Contains(low, "blacklist") || strings.Contains(low, "blocked"):
			p.Verdict, p.Note = "ip-blocked", p.MailReply
		default:
			p.Verdict, p.Note = "sender-rejected", p.MailReply
		}
		return p
	}
	p.RcptCode, p.RcptReply = send("RCPT TO:<" + rcpt + ">")
	low := strings.ToLower(p.RcptReply)
	switch {
	case p.RcptCode == 250 || p.RcptCode == 251:
		p.Verdict, p.Note = "open-relay", "accepted a foreign envelope with no auth"
	case strings.Contains(low, "authentication"):
		p.Verdict, p.Note = "auth-required", p.RcptReply
	case strings.Contains(low, "client host"):
		p.Verdict, p.Note = "ip-blocked", p.RcptReply
	case p.RcptCode == 550 || p.RcptCode == 553 || p.RcptCode == 554:
		p.Verdict, p.Note = "relay-denied", p.RcptReply
	case p.RcptCode == 450 || p.RcptCode == 451:
		p.Verdict, p.Note = "sender-domain-check", p.RcptReply
	case p.RcptCode == 530 || p.RcptCode == 535:
		p.Verdict, p.Note = "auth-required", p.RcptReply
	default:
		p.Verdict, p.Note = "other", p.RcptReply
	}
	send("QUIT")
	return p
}

func probeRelays(list []RelayClass, senderDomain, rcpt string, workers int, timeout time.Duration) []RelayProbe {
	if workers <= 0 {
		workers = 6
	}
	out := make([]RelayProbe, len(list))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, rc := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, rc RelayClass) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = probeRelayEndpoint(rc, senderDomain, rcpt, timeout)
		}(i, rc)
	}
	wg.Wait()
	return out
}


func cmdRelays(args []string) {
	fs := flag.NewFlagSet("relays", flag.ExitOnError)
	class := fs.String("class", "C", "registry to list: C (lax-From candidates)")
	probe := fs.Bool("probe", false, "connect and run an unauthenticated MAIL/RCPT probe")
	senderDomain := fs.String("sender-domain", "example.com", "domain used in the probe MAIL FROM")
	rcpt := fs.String("rcpt", "probe@gmail.com", "probe recipient")
	workers := fs.Int("workers", 6, "parallel probes")
	timeout := fs.Duration("timeout", 8*time.Second, "per-endpoint timeout")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	var list []RelayClass
	switch strings.ToUpper(*class) {
	case "C":
		list = ClassC
	default:
		die("relays: only -class C is populated")
	}

	if !*probe {
		if *jsonOut {
			json.NewEncoder(os.Stdout).Encode(list)
			return
		}
		fmt.Printf("%-12s %-24s %-4s %-6s %s\n", "NAME", "HOST:PORT", "TLS", "REGION", "NOTE")
		for _, rc := range list {
			fmt.Printf("%-12s %-24s %-4s %-6s %s\n",
				rc.Name, fmt.Sprintf("%s:%d", rc.Host, rc.Port), rc.TLS, rc.Region, rc.Note)
		}
		fmt.Println("\nrun with -probe to test what each one does without an account")
		return
	}

	reports := probeRelays(list, *senderDomain, *rcpt, *workers, *timeout)
	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(reports)
		return
	}
	fmt.Printf("%-12s %-24s %-20s %-7s %s\n", "NAME", "ADDR", "VERDICT", "MAIL", "DETAIL")
	for _, p := range reports {
		detail := p.Note
		if len(detail) > 70 {
			detail = detail[:70]
		}
		fmt.Printf("%-12s %-24s %-20s %-7d %s\n", p.Name, p.Addr, p.Verdict, p.MailCode, detail)
	}
	fmt.Println("\nverdicts: auth-required | relay-denied | sender-rejected | sender-domain-check | open-relay | ip-blocked | unreachable")
	fmt.Println("MAIL acceptance before AUTH is RFC 5321 early envelope acceptance, not authorization.")
	fmt.Println("relay policy is applied at RCPT; post-auth From preservation is UNTESTED — run fromtest.")
	fmt.Println("these codes measure MTA configuration, not the spoofing outcome.")
}
