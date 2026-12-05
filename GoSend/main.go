package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

const banner = `GoSend — spoof-aware SMTP`

func usage() {
	fmt.Println(banner)
	fmt.Print(`
usage: gosend <command> [flags]

commands:
  send       deliver a message with a forged header From
  serve      run a submission SMTP server that accepts any From, then delivers
  relay      probe hosts for open-relay / foreign-From acceptance
  relays     Class C lax-From provider registry; -probe tests them without an account
  fromtest   send through a relay, fetch the copy by IMAP, read what the receiver got
  scan       rank domains by how easily a forged From gets through
  mxscan     test a domain's own MX for internal same-domain relay
  providers  the free-SMTP registry and what each actually allows
  sources    research bibliography: GitHub tools and community verdicts
  glyph      generate lookalike domains for a brand

run "gosend <command> -h" for flags
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "send":
		cmdSend(os.Args[2:])
	case "serve":
		cmdServe(os.Args[2:])
	case "relay":
		cmdRelay(os.Args[2:])
	case "relays":
		cmdRelays(os.Args[2:])
	case "fromtest":
		cmdFromTest(os.Args[2:])
	case "scan":
		cmdScan(os.Args[2:])
	case "mxscan":
		cmdMXs(os.Args[2:])
	case "providers":
		cmdProviders(os.Args[2:])
	case "sources":
		cmdSources(os.Args[2:])
	case "glyph":
		cmdGlyph(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
}


func cmdSend(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)

	to := fs.String("to", "", "recipient(s), comma-separated")
	from := fs.String("from", "", "header From address (what the recipient sees)")
	rawFrom := fs.String("raw-from", "", "verbatim From value for parser-differential tests; overrides -from/-name in the header")
	sender := fs.String("sender", "", "optional Sender header (Outlook on-behalf-of path)")
	envFrom := fs.String("envelope-from", "", "MAIL FROM override (defaults to -from)")
	name := fs.String("name", "", "display name shown next to the address")
	subject := fs.String("subject", "", "subject")
	body := fs.String("body", "", "plain body")
	bodyFile := fs.String("body-file", "", "read the body from a file")
	htmlBody := fs.String("html", "", "HTML body; forces multipart/alternative")
	replyTo := fs.String("reply-to", "", "Reply-To override")

	mx := fs.Bool("mx", false, "resolve recipient MX and deliver directly (no relay)")
	relay := fs.String("relay", "", "relay host:port")
	user := fs.String("user", "", "SMTP username")
	pass := fs.String("pass", "", "SMTP password (or SMTP_PASS env)")
	tlsMode := fs.String("tls", "auto", "auto|starttls|none|implicit")
	socks := fs.String("socks5", "", "socks5 proxy host:port")
	helo := fs.String("helo", "", "EHLO name (defaults to header From domain)")
	dry := fs.Bool("dry", false, "print the message, do not send")
	timeout := fs.Duration("timeout", 20*time.Second, "per-step timeout")

	fs.Parse(args)

	if *to == "" || *from == "" {
		die("send: -to and -from are required")
	}
	if !*dry && !*mx && *relay == "" {
		die("send: need either -mx or -relay host:port")
	}
	if *pass == "" {
		*pass = os.Getenv("SMTP_PASS")
	}
	if *bodyFile != "" {
		data, err := os.ReadFile(*bodyFile)
		if err != nil {
			die("read body-file: " + err.Error())
		}
		*body = string(data)
	}

	recipients := splitList(*to)

	msg := BuildMessage(MessageOptions{
		HeaderFrom: *from,
		RawFrom:    *rawFrom,
		Sender:     *sender,
		FromName:   *name,
		To:         recipients,
		ReplyTo:    *replyTo,
		Subject:    *subject,
		Body:       *body,
		HTMLBody:   *htmlBody,
	})

	if *dry {
		fmt.Print("---- message ----\n")
		os.Stdout.Write(msg)
		fmt.Println("---- end ----")
		return
	}

	envelope := *envFrom
	if envelope == "" {
		envelope = *from
	}

	if *helo == "" {
		heloName := "localhost"
		if i := strings.LastIndex(*from, "@"); i >= 0 {
			heloName = (*from)[i+1:]
		}
		*helo = heloName
	}

	if *mx {
		deliverDirect(recipients, envelope, msg, *helo, *tlsMode, *socks, *user, *pass, *timeout)
		return
	}

	deliverRelay(*relay, recipients, envelope, msg, *helo, *tlsMode, *socks, *user, *pass, *timeout)
}

func deliverDirect(recipients []string, envelope string, msg []byte, helo, tlsMode, socks, user, pass string, timeout time.Duration) {
	
	byDomain := map[string][]string{}
	for _, r := range recipients {
		i := strings.LastIndex(r, "@")
		if i < 0 {
			die("bad recipient: " + r)
		}
		d := r[i+1:]
		byDomain[d] = append(byDomain[d], r)
	}

	failed := 0
	for domain, rcpts := range byDomain {
		mxs, err := net.LookupMX(domain)
		if err != nil || len(mxs) == 0 {
			fmt.Printf("[!] %s: MX lookup failed (%v)\n", domain, err)
			failed++
			continue
		}
		delivered := false
		for _, mx := range mxs {
			host := strings.TrimSuffix(mx.Host, ".")
			addr := net.JoinHostPort(host, "25")
			fmt.Printf("[*] %s -> %s\n", domain, addr)
			if err := runSession(addr, rcpts, envelope, msg, helo, tlsMode, socks, user, pass, timeout); err != nil {
				fmt.Printf("[-] %s: %v\n", addr, err)
				continue
			}
			delivered = true
			break
		}
		if !delivered {
			failed++
		}
	}
	if failed > 0 {
		os.Exit(1)
	}
}

func deliverRelay(relay string, recipients []string, envelope string, msg []byte, helo, tlsMode, socks, user, pass string, timeout time.Duration) {
	fmt.Printf("[*] relay %s\n", relay)
	if err := runSession(relay, recipients, envelope, msg, helo, tlsMode, socks, user, pass, timeout); err != nil {
		die(err.Error())
	}
}

func runSession(addr string, recipients []string, envelope string, msg []byte, helo, tlsMode, socks, user, pass string, timeout time.Duration) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}

	c, err := DialSMTP(DialOptions{
		Addr:       addr,
		Socks5:     socks,
		TLSMode:    tlsMode,
		ServerName: host,
		Timeout:    timeout,
	})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer c.Quit()

	if err := c.EHLO(helo); err != nil {
		return fmt.Errorf("ehlo: %w", err)
	}

	if tlsMode != "implicit" && tlsMode != "none" {
		if _, ok := c.Extension("STARTTLS"); ok {
			if err := c.STARTTLS(host); err != nil {
				return fmt.Errorf("starttls: %w", err)
			}
			if err := c.EHLO(helo); err != nil {
				return fmt.Errorf("ehlo after tls: %w", err)
			}
			fmt.Println("[+] TLS up")
		} else {
			fmt.Println("[i] no STARTTLS offered")
		}
	}

	if user != "" {
		if err := c.NegotiateAuth(user, pass); err != nil {
			return fmt.Errorf("auth: %w", err)
		}
		fmt.Println("[+] authenticated")
	}

	if err := c.MailFrom(envelope); err != nil {
		return err
	}
	for _, r := range recipients {
		if err := c.RcptTo(r); err != nil {
			return err
		}
	}
	if err := c.Data(msg); err != nil {
		return err
	}
	fmt.Printf("[+] delivered to %s\n", strings.Join(recipients, ", "))
	return nil
}


func cmdRelay(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	list := fs.String("list", "", "file with host:port per line")
	workers := fs.Int("workers", 8, "parallel probes")
	timeout := fs.Duration("timeout", 12*time.Second, "per-probe timeout")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	var addrs []string
	if *list != "" {
		data, err := os.ReadFile(*list)
		if err != nil {
			die("read list: " + err.Error())
		}
		for _, l := range strings.Split(string(data), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			addrs = append(addrs, l)
		}
	}
	addrs = append(addrs, fs.Args()...)
	if len(addrs) == 0 {
		die("relay: give host:port args or -list file")
	}

	reports := ProbeRelays(addrs, *workers, *timeout)
	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(reports)
		return
	}
	for _, r := range reports {
		mark := "-- "
		if r.OpenRelay {
			mark = "OK "
		} else if r.ForeignFrom {
			mark = "~~ "
		}
		fmt.Printf("%s%-32s open=%v foreignFrom=%v starttls=%v auth=%q %s\n",
			mark, r.Addr, r.OpenRelay, r.ForeignFrom, r.StartTLS, r.AUTH, r.Detail)
	}
}


func cmdScan(args []string) {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	workers := fs.Int("workers", 8, "parallel DNS lookups")
	jsonOut := fs.Bool("json", false, "emit JSON")
	outFile := fs.String("out", "", "write JSON report to file")
	onlyOpen := fs.Bool("open", false, "only domains whose DMARC policy does not enforce (p=none or absent)")
	onlyGmail := fs.Bool("gmail", false, "only domains where an unsigned forged From reaches a Gmail inbox")
	includes := fs.String("includes", "", "only domains whose SPF includes any of these tokens, comma-separated (ESP surface)")
	fs.Parse(args)

	var domains []string
	for _, a := range fs.Args() {
		if fi, err := os.Stat(a); err == nil && !fi.IsDir() {
			data, _ := os.ReadFile(a)
			for _, l := range strings.Split(string(data), "\n") {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "#") {
					domains = append(domains, l)
				}
			}
			continue
		}
		domains = append(domains, strings.TrimSpace(a))
	}
	if len(domains) == 0 {
		die("scan: pass domains or a domains file")
	}

	reports := RankOrders(ProbeDomains(domains, *workers))

	if *onlyOpen || *onlyGmail || *includes != "" {
		needles := splitList(strings.ToLower(*includes))
		kept := make([]DomainReport, 0, len(reports))
		for _, r := range reports {
			if *onlyGmail && r.Gate != "inbox" {
				continue
			}
			if *onlyOpen && r.Gate == "reject" {
				continue
			}
			if len(needles) > 0 {
				hit := false
				for _, inc := range r.SPFIncludes {
					for _, n := range needles {
						if strings.Contains(strings.ToLower(inc), n) {
							hit = true
						}
					}
				}
				if !hit {
					continue
				}
			}
			kept = append(kept, r)
		}
		reports = kept
	}

	if *outFile != "" {
		if f, err := os.Create(*outFile); err == nil {
			enc := json.NewEncoder(f)
			enc.SetIndent("", "  ")
			enc.Encode(reports)
			f.Close()
			fmt.Printf("[i] wrote %s (%d)\n", *outFile, len(reports))
		}
	}
	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(reports)
		return
	}

	fmt.Printf("%-11s %-5s %-6s %-4s %-11s %-22s %s\n", "GMAIL", "SPF", "DMARC", "INC", "VERDICT", "DOMAIN", "NOTE")
	for _, r := range reports {
		fmt.Printf("%-11s %-5s p=%-4s %-4d %-11s %-22s %s\n",
			r.Gate, r.SPFAll, r.DMARCPolicy, len(r.SPFIncludes), r.Verdict, trunc(r.Domain, 22), r.Note)
	}
}


func cmdProviders(args []string) {
	fs := flag.NewFlagSet("providers", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(Providers)
		return
	}

	fmt.Printf("%-14s %-32s %-6s %-16s %-18s %s\n",
		"PROVIDER", "HOST", "PORT", "FREE LIMIT", "FROM POLICY", "TLS")
	for _, p := range Providers {
		fmt.Printf("%-14s %-32s %-6d %-16s %-18s %s\n",
			p.Name, p.Host, p.Port, p.FreeLimit, p.CustomFrom, p.TLS)
	}
	fmt.Println()
	fmt.Println("The FROM POLICY column is the answer to \"can it spoof\": none of these")
	fmt.Println("carry an unverified foreign domain. They DKIM-sign and SPF-align against")
	fmt.Println("the domain you registered, so gmail.com is out. gmail.com publishes")
	fmt.Println("DMARC p=none, but Google's inbound overrides it for its own domain and")
	fmt.Println("rejects unauthenticated @gmail.com mail with 550 5.7.26. See RESEARCH-2026.md.")
}

func cmdGlyph(args []string) {
	fs := flag.NewFlagSet("glyph", flag.ExitOnError)
	fs.Parse(args)
	if fs.NArg() == 0 {
		die("glyph: give a brand name, e.g. gosend glyph gmail")
	}
	for _, brand := range fs.Args() {
		for _, d := range GenerateLookalikes(brand) {
			fmt.Println(d)
		}
	}
}


func cmdMXs(args []string) {
	fs := flag.NewFlagSet("mxscan", flag.ExitOnError)
	workers := fs.Int("workers", 6, "parallel domain probes")
	timeout := fs.Duration("timeout", 12*time.Second, "per-host SMTP timeout")
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	if fs.NArg() == 0 {
		die("mxscan: give a domain or a domains file")
	}

	var domains []string
	for _, a := range fs.Args() {
		if fi, err := os.Stat(a); err == nil && !fi.IsDir() {
			data, _ := os.ReadFile(a)
			for _, l := range strings.Split(string(data), "\n") {
				l = strings.TrimSpace(l)
				if l != "" && !strings.HasPrefix(l, "#") {
					domains = append(domains, l)
				}
			}
			continue
		}
		domains = append(domains, strings.TrimSpace(a))
	}

	reports := ProbeMXs(domains, *workers, *timeout)
	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(reports)
		return
	}

	for _, r := range reports {
		fmt.Printf("%s: %s\n", r.Domain, r.Note)
		for _, t := range r.Tests {
			mark := "-- "
			if t.OpenRelay {
				mark = "OK "
			} else if t.ForeignFrom {
				mark = "~~ "
			}
			fmt.Printf("  %s%-40s open=%v starttls=%v %s\n",
				mark, t.Addr, t.OpenRelay, t.StartTLS, t.Detail)
		}
	}
}


func cmdSources(args []string) {
	fs := flag.NewFlagSet("sources", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "emit JSON")
	fs.Parse(args)

	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(Sources)
		return
	}

	for _, s := range Sources {
		fmt.Printf("%s (%s)\n  %s\n  %s\n\n", s.Name, s.Kind, s.URL, s.Verdict)
	}
}


func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)

	addr := fs.String("addr", "127.0.0.1:2525", "listen address; 0.0.0.0:25 for a real MX-facing box")
	hostname := fs.String("hostname", "", "EHLO banner host (default: os hostname)")
	user := fs.String("user", "", "AUTH PLAIN/LOGIN username; empty = open submission (bind loopback)")
	pass := fs.String("pass", "", "AUTH password")
	relay := fs.String("relay", "", "relay host:port; empty = direct-to-MX")
	relayUser := fs.String("relay-user", "", "relay AUTH username")
	relayPass := fs.String("relay-pass", "", "relay AUTH password")
	relayTLS := fs.String("relay-tls", "auto", "relay TLS mode: auto|starttls|implicit|none")
	mx := fs.Bool("mx", false, "force direct-to-MX even if -relay is empty (default when no relay)")
	envelope := fs.String("envelope", "", "fixed MAIL FROM override for every message")
	forceFrom := fs.String("force-from", "", "rewrite header From on every message")
	spool := fs.String("spool", "spool", "spool directory for queued .eml + metadata")
	workers := fs.Int("workers", 4, "delivery worker count")
	timeout := fs.Int("timeout", 30, "per-delivery timeout in seconds")
	maxBytes := fs.Int64("max-bytes", 25<<20, "max message size accepted")
	maxAttempts := fs.Int("max-attempts", 3, "delivery attempts before the job goes to spool/failed")
	tlsCert := fs.String("tls-cert", "", "PEM certificate; with -tls-key enables STARTTLS")
	tlsKey := fs.String("tls-key", "", "PEM private key")
	fs.Parse(args)

	cfg := ServerConfig{
		Addr:        *addr,
		Hostname:    *hostname,
		AuthUser:    *user,
		AuthPass:    *pass,
		Relay:       *relay,
		RelayUser:   *relayUser,
		RelayPass:   *relayPass,
		RelayTLS:    *relayTLS,
		DirectMX:    *mx,
		Envelope:    *envelope,
		ForceFrom:   *forceFrom,
		SpoolDir:    *spool,
		Workers:     *workers,
		Timeout:     time.Duration(*timeout) * time.Second,
		MaxBytes:    *maxBytes,
		MaxAttempts: *maxAttempts,
		TLSCert:     *tlsCert,
		TLSKey:      *tlsKey,
	}
	if cfg.Relay != "" && cfg.DirectMX {
		die("pick one: -relay or -mx")
	}
	if cfg.AuthUser == "" && !isLoopback(cfg.Addr) {
		fmt.Fprintln(os.Stderr, "[!] no -user set on a non-loopback bind: this is an open submission server.")
	}

	srv := NewServer(cfg)
	if err := srv.Listen(); err != nil {
		die("listen: " + err.Error())
	}

	mode := "direct-to-MX"
	if cfg.Relay != "" {
		mode = "relay " + cfg.Relay + " tls=" + cfg.RelayTLS
	}
	fmt.Printf("[*] gosend serve on %s  mode=%s  workers=%d  spool=%s\n",
		srv.Addr(), mode, cfg.Workers, cfg.SpoolDir)
	if cfg.AuthUser != "" {
		fmt.Printf("[*] auth required: %s\n", cfg.AuthUser)
	} else {
		fmt.Println("[*] auth disabled — accept any MAIL FROM, any header From")
	}
	if cfg.ForceFrom != "" {
		fmt.Printf("[*] header From rewritten to %q\n", cfg.ForceFrom)
	}
	if cfg.Envelope != "" {
		fmt.Printf("[*] envelope forced to %q\n", cfg.Envelope)
	}

	sig := make(chan os.Signal, 1)
	notifyShutdown(sig)
	go func() {
		<-sig
		fmt.Println("\n[*] draining, closing listener")
		srv.Close()
		os.Exit(0)
	}()

	if err := srv.Serve(); err != nil {
		die("serve: " + err.Error())
	}
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}


func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "[-] "+msg)
	os.Exit(1)
}
