package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)


type imapConn struct {
	c    net.Conn
	r    *bufio.Reader
	w    *bufio.Writer
	tag  int
	done bool
}

func dialIMAP(addr, user, pass string, timeout time.Duration) (*imapConn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: timeout}
	raw, err := d.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err := c.Handshake(); err != nil {
		raw.Close()
		return nil, err
	}
	m := &imapConn{c: c, r: bufio.NewReader(c), w: bufio.NewWriter(c)}
	if _, _, err := m.readResponse(""); err != nil {
		return nil, err
	}
	if _, _, err := m.cmd(`LOGIN "%s" "%s"`, imapQuote(user), imapQuote(pass)); err != nil {
		return nil, fmt.Errorf("login: %w", err)
	}
	return m, nil
}

func imapQuote(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

func (m *imapConn) readResponse(tag string) ([]string, [][]byte, error) {
	var lines []string
	var literals [][]byte
	for {
		line, err := m.r.ReadString('\n')
		if err != nil {
			return lines, literals, err
		}
		trimmed := strings.TrimRight(line, "\r\n")
		lines = append(lines, trimmed)
		
		if i := strings.LastIndex(trimmed, "{"); i >= 0 && strings.HasSuffix(trimmed, "}") {
			if n, err := strconv.Atoi(trimmed[i+1 : len(trimmed)-1]); err == nil && n >= 0 {
				buf := make([]byte, n)
				if _, err := io.ReadFull(m.r, buf); err != nil {
					return lines, literals, err
				}
				literals = append(literals, buf)
				continue
			}
		}
		if tag != "" && strings.HasPrefix(trimmed, tag+" ") {
			return lines, literals, nil
		}
		if tag == "" && (strings.HasPrefix(trimmed, "* OK") || strings.HasPrefix(trimmed, "* PREAUTH")) {
			return lines, literals, nil
		}
	}
}

func (m *imapConn) cmd(format string, args ...any) ([]string, [][]byte, error) {
	m.tag++
	tag := fmt.Sprintf("a%d", m.tag)
	m.w.WriteString(tag + " " + fmt.Sprintf(format, args...) + "\r\n")
	if err := m.w.Flush(); err != nil {
		return nil, nil, err
	}
	lines, lits, err := m.readResponse(tag)
	if err != nil {
		return lines, lits, err
	}
	last := lines[len(lines)-1]
	if !strings.Contains(strings.ToUpper(last), " OK") {
		return lines, lits, fmt.Errorf("%s", last)
	}
	return lines, lits, nil
}

func (m *imapConn) close() {
	if m.done {
		return
	}
	m.done = true
	m.cmd("LOGOUT")
	m.c.Close()
}

type DeliveredHit struct {
	Folder string `json:"folder"`
	Raw    []byte `json:"-"`
}


func (m *imapConn) fetchBySubject(token string, folders []string) ([]DeliveredHit, error) {
	var hits []DeliveredHit
	for _, folder := range folders {
		if _, _, err := m.cmd(`SELECT "%s"`, imapQuote(folder)); err != nil {
			continue // folder not present on this provider
		}
		lines, _, err := m.cmd(`UID SEARCH HEADER Subject "%s"`, imapQuote(token))
		if err != nil {
			continue
		}
		for _, l := range lines {
			if !strings.HasPrefix(strings.ToUpper(l), "* SEARCH") {
				continue
			}
			fields := strings.Fields(l)
			for _, uid := range fields[2:] {
				_, lits, err := m.cmd("UID FETCH %s BODY.PEEK[]", uid)
				if err != nil || len(lits) == 0 {
					continue
				}
				hits = append(hits, DeliveredHit{Folder: folder, Raw: lits[0]})
			}
		}
	}
	return hits, nil
}


type StageReport struct {
	AuthOffered bool   `json:"auth_offered"`
	Auth        string `json:"auth"`
	MailCode    int    `json:"mail_code"`
	MailReply   string `json:"mail_reply"`
	RcptCode    int    `json:"rcpt_code"`
	RcptReply   string `json:"rcpt_reply"`
	DataCode    int    `json:"data_code"`
	DataReply   string `json:"data_reply"`
	Error       string `json:"error,omitempty"`
}

func sendFromTest(addr, mode, user, pass, helo, envelope string, rcpts []string, msg []byte, timeout time.Duration) StageReport {
	st := StageReport{}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		st.Error = err.Error()
		return st
	}
	c, err := DialSMTP(DialOptions{Addr: addr, TLSMode: mode, ServerName: host, Timeout: timeout})
	if err != nil {
		st.Error = "dial: " + err.Error()
		return st
	}
	defer c.Quit()

	if err := c.EHLO(helo); err != nil {
		st.Error = "ehlo: " + err.Error()
		return st
	}
	if _, ok := c.Extension("AUTH"); ok {
		st.AuthOffered = true
	}
	if mode != "implicit" && mode != "none" {
		if _, ok := c.Extension("STARTTLS"); ok {
			if err := c.STARTTLS(host); err != nil {
				st.Error = "starttls: " + err.Error()
				return st
			}
			if err := c.EHLO(helo); err != nil {
				st.Error = "ehlo after tls: " + err.Error()
				return st
			}
			if _, ok := c.Extension("AUTH"); ok {
				st.AuthOffered = true
			}
		}
	}
	if user != "" {
		if err := c.NegotiateAuth(user, pass); err != nil {
			st.Error = "auth: " + err.Error()
			return st
		}
		st.Auth = "ok"
	}

	if err := c.MailFrom(envelope); err != nil {
		st.MailCode, st.MailReply = c.LastCode, c.LastReply
		st.Error = err.Error()
		return st
	}
	st.MailCode, st.MailReply = c.LastCode, c.LastReply
	for _, r := range rcpts {
		if err := c.RcptTo(r); err != nil {
			st.RcptCode, st.RcptReply = c.LastCode, c.LastReply
			st.Error = err.Error()
			return st
		}
		st.RcptCode, st.RcptReply = c.LastCode, c.LastReply
	}
	if err := c.Data(msg); err != nil {
		st.Error = err.Error()
		
		st.DataCode, st.DataReply = c.LastCode, c.LastReply
		return st
	}
	st.DataCode, st.DataReply = 250, c.LastReply
	return st
}


type Delivered struct {
	Found       bool   `json:"found"`
	From        string `json:"from"`
	ReturnPath  string `json:"return_path"`
	DKIMDomain  string `json:"dkim_domain"`
	AuthResults string `json:"auth_results"`
	SPF         string `json:"spf"`
	DKIM        string `json:"dkim"`
	DMARC       string `json:"dmarc"`
	HeaderFrom  string `json:"header_from"`
	Verdict     string `json:"verdict"`
	Note        string `json:"note"`
}

var addrRe = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)


func parseDelivered(raw []byte, spoofAddr string) Delivered {
	d := Delivered{Found: true}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	text = strings.ReplaceAll(text, "\n ", " ")
	text = strings.ReplaceAll(text, "\n\t", " ")
	head := text
	if i := strings.Index(text, "\n\n"); i >= 0 {
		head = text[:i]
	}
	get := func(name string) string {
		for _, line := range strings.Split(head, "\n") {
			if i := strings.IndexByte(line, ':'); i > 0 && strings.EqualFold(strings.TrimSpace(line[:i]), name) {
				return strings.TrimSpace(line[i+1:])
			}
		}
		return ""
	}
	d.From = get("From")
	d.ReturnPath = get("Return-Path")
	d.AuthResults = get("Authentication-Results")

	if sig := get("DKIM-Signature"); sig != "" {
		for _, part := range strings.Split(sig, ";") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "d=") {
				d.DKIMDomain = strings.TrimPrefix(part, "d=")
				break
			}
		}
	}

	ar := strings.ToLower(d.AuthResults)
	for _, kv := range []struct {
		key string
		dst *string
	}{{"spf=", &d.SPF}, {"dkim=", &d.DKIM}, {"dmarc=", &d.DMARC}} {
		if i := strings.Index(ar, kv.key); i >= 0 {
			rest := ar[i+len(kv.key):]
			end := strings.IndexAny(rest, " ;")
			if end < 0 {
				end = len(rest)
			}
			*kv.dst = rest[:end]
		}
	}
	if i := strings.Index(ar, "header.from="); i >= 0 {
		rest := ar[i+len("header.from="):]
		end := strings.IndexAny(rest, " ;")
		if end < 0 {
			end = len(rest)
		}
		d.HeaderFrom = rest[:end]
	}

	delivered := addrRe.FindString(d.From)
	carried := strings.EqualFold(delivered, spoofAddr)
	switch {
	case carried && d.DMARC == "pass":
		d.Verdict = "carried-aligned"
		d.Note = "From survived and DMARC passed — the relay signs for the From domain"
	case carried:
		d.Verdict = "carried"
		d.Note = "From survived; dmarc=" + d.DMARC + " on a non-enforcing domain is delivered, not bounced"
	case delivered != "":
		d.Verdict = "rewritten"
		d.Note = "relay replaced From with " + delivered
	default:
		d.Verdict = "unparsed"
		d.Note = "no address in the delivered From"
	}
	return d
}


func cmdFromTest(args []string) {
	fs := flag.NewFlagSet("fromtest", flag.ExitOnError)
	relay := fs.String("relay", "", "relay host:port (implicit TLS on 465, STARTTLS otherwise)")
	user := fs.String("user", "", "relay AUTH username")
	pass := fs.String("pass", "", "relay AUTH password")
	tlsMode := fs.String("tls", "auto", "auto|starttls|implicit|none")
	spoof := fs.String("from", "", "From address the relay must not touch, e.g. ceo@target.example")
	name := fs.String("name", "", "display name for the From header")
	to := fs.String("to", "", "seed mailbox that receives the copy")
	envelope := fs.String("envelope", "", "MAIL FROM override (defaults to the AUTH account)")
	imapAddr := fs.String("imap", "", "IMAP host:port for the seed mailbox, e.g. imap.gmail.com:993")
	imapUser := fs.String("imap-user", "", "IMAP username (defaults to -to)")
	imapPass := fs.String("imap-pass", "", "IMAP password / app password")
	folderList := fs.String("folders", "", "comma-separated mailboxes to search (default INBOX, Spam, All Mail)")
	wait := fs.Duration("wait", 120*time.Second, "how long to poll for the delivered copy")
	jsonOut := fs.Bool("json", false, "emit JSON")
	dry := fs.Bool("dry", false, "print the message, do not send")
	fs.Parse(args)

	if *spoof == "" || *to == "" {
		die("fromtest: -from and -to are required")
	}
	token := "FT-" + randHex(4)

	msg := BuildMessage(MessageOptions{
		HeaderFrom:      *spoof,
		RawFrom:         renderFrom(*name, *spoof),
		FromName:        "",
		To:              []string{*to},
		Subject:         "auth probe " + token,
		Body:            "relay From-policy probe " + token,
		MessageIDDomain: "probe.local",
	})

	if *dry {
		fmt.Printf("---- message ----\n%s\n---- end ----\n", msg)
		return
	}
	if *relay == "" {
		die("fromtest: -relay required unless -dry")
	}

	env := *envelope
	if env == "" {
		env = *user
	}
	if env == "" {
		env = *to
	}

	mode := *tlsMode
	if mode == "auto" {
		if strings.HasSuffix(*relay, ":465") {
			mode = "implicit"
		} else {
			mode = "starttls"
		}
	}

	fmt.Printf("[*] relay  %s tls=%s\n", *relay, mode)
	fmt.Printf("[*] from   %s  (envelope %s)\n", *spoof, env)
	fmt.Printf("[*] token  %s\n", token)

	st := sendFromTest(*relay, mode, *user, *pass, "probe.local", env, []string{*to}, msg, 30*time.Second)
	fmt.Printf("[*] stages: auth_offered=%v auth=%s mail=%d rcpt=%d data=%d\n",
		st.AuthOffered, orDash(st.Auth), st.MailCode, st.RcptCode, st.DataCode)
	if st.Error != "" {
		fmt.Printf("[-] send: %v\n", st.Error)
		if strings.HasPrefix(st.Error, "auth:") || strings.HasPrefix(st.Error, "dial:") {
			os.Exit(1) 
		}
	}

	if st.DataCode != 250 {
		if *jsonOut {
			json.NewEncoder(os.Stdout).Encode(map[string]any{
				"token": token, "relay": *relay, "from": *spoof, "to": *to,
				"stages": st, "hits": []any{}, "verdict": "not-sent",
			})
		} else {
			fmt.Println("verdict:         NOT-SENT — DATA did not return 250")
		}
		os.Exit(1)
	}

	folders := splitList(*folderList)
	if len(folders) == 0 {
		folders = []string{"INBOX", "[Gmail]/Spam", "[Gmail]/All Mail"}
	}
	if *imapAddr == "" {
		fmt.Println("[i] no -imap given: check the seed folders for the copy, subject contains " + token)
		return
	}
	if *imapUser == "" {
		*imapUser = *to
	}

	deadline := time.Now().Add(*wait)
	var hits []DeliveredHit
	var lastErr error
	for time.Now().Before(deadline) {
		m, err := dialIMAP(*imapAddr, *imapUser, *imapPass, 20*time.Second)
		if err != nil {
			lastErr = err
			time.Sleep(5 * time.Second)
			continue
		}
		hits, err = m.fetchBySubject(token, folders)
		m.close()
		if err != nil {
			lastErr = err
		} else if len(hits) > 0 {
			break
		}
		time.Sleep(5 * time.Second)
	}

	carried := false
	out := Delivered{Found: len(hits) > 0}
	hitJSON := make([]map[string]any, 0, len(hits))
	for _, h := range hits {
		d := parseDelivered(h.Raw, *spoof)
		if d.Verdict == "carried" || d.Verdict == "carried-aligned" {
			carried = true
			out = d 
		}
		hitJSON = append(hitJSON, map[string]any{
			"folder": h.Folder, "from": d.From, "preserved": d.Verdict == "carried" || d.Verdict == "carried-aligned",
			"auth_results": d.AuthResults, "return_path": d.ReturnPath, "dkim": d.DKIMDomain,
			"spf": d.SPF, "dkim_result": d.DKIM, "dmarc": d.DMARC,
		})
	}
	verdict := "not verified"
	if carried {
		verdict = "carried"
	} else if len(hits) > 0 {
		verdict = "rewritten"
	}
	if len(hits) == 0 {
		out.Verdict = "not-delivered"
		out.Note = "no copy in the seed folders before the wait expired"
		if lastErr != nil {
			out.Note += ": " + lastErr.Error()
		}
	}

	if *jsonOut {
		json.NewEncoder(os.Stdout).Encode(map[string]any{
			"token": token, "relay": *relay, "from": *spoof, "to": *to,
			"stages": st, "folders_checked": folders, "hits": hitJSON,
			"verdict": verdict, "delivered": out,
		})
		if verdict != "carried" {
			os.Exit(1)
		}
		return
	}

	fmt.Println()
	fmt.Printf("folders checked: %s\n", strings.Join(folders, ", "))
	fmt.Printf("copies found:    %d\n", len(hits))
	fmt.Printf("From:            %s\n", orDash(out.From))
	fmt.Printf("Return-Path:     %s\n", orDash(out.ReturnPath))
	fmt.Printf("DKIM d=:         %s\n", orDash(out.DKIMDomain))
	fmt.Printf("spf=%s dkim=%s dmarc=%s header.from=%s\n",
		orDash(out.SPF), orDash(out.DKIM), orDash(out.DMARC), orDash(out.HeaderFrom))
	fmt.Printf("verdict:         %s — %s\n", strings.ToUpper(verdict), out.Note)

	if verdict != "carried" {
		os.Exit(1)
	}
}

func renderFrom(name, addr string) string {
	if name == "" {
		return addr
	}
	return fmt.Sprintf("%q <%s>", name, addr)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
