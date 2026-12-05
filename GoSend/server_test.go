package main

import (
	"bufio"
	"encoding/base64"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRelay struct {
	ln   net.Listener
	mu   sync.Mutex
	msgs []string
	envs []string
	done chan struct{}
}

func newFakeRelay(t *testing.T) *fakeRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRelay{ln: ln, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return r
}

func (r *fakeRelay) serve(c net.Conn) {
	defer c.Close()
	f := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	write := func(s string) { f.WriteString(s + "\r\n"); f.Flush() }
	write("220 fake ESMTP")
	var env string
	for {
		line, err := f.ReadString('\n')
		if err != nil {
			return
		}
		up := strings.ToUpper(strings.TrimRight(line, "\r\n"))
		switch {
		case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
			write("250-fake")
			write("250 SIZE 26214400")
		case strings.HasPrefix(up, "MAIL"):
			s := strings.TrimRight(line, "\r\n")
			if i := strings.IndexByte(s, '<'); i >= 0 {
				env = s[i+1 : strings.LastIndexByte(s, '>')]
			}
			write("250 ok")
		case strings.HasPrefix(up, "RCPT"):
			write("250 ok")
		case strings.HasPrefix(up, "DATA"):
			write("354 go")
			var b strings.Builder
			for {
				d, err := f.ReadString('\n')
				if err != nil {
					return
				}
				if d == ".\r\n" || d == ".\n" {
					break
				}
				b.WriteString(d)
			}
			r.mu.Lock()
			r.msgs = append(r.msgs, b.String())
			r.envs = append(r.envs, env)
			r.mu.Unlock()
			write("250 accepted")
		case strings.HasPrefix(up, "QUIT"):
			write("221 bye")
			return
		default:
			write("250 ok")
		}
	}
}

func (r *fakeRelay) got(t *testing.T) (msg, env string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		if len(r.msgs) > 0 {
			m, e := r.msgs[0], r.envs[0]
			r.mu.Unlock()
			return m, e
		}
		r.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("relay never received a message")
	return "", ""
}

func startTestServer(t *testing.T, cfg ServerConfig) *Server {
	t.Helper()
	cfg.Addr = "127.0.0.1:0"
	if cfg.SpoolDir == "" {
		cfg.SpoolDir = t.TempDir()
	}
	if cfg.Workers == 0 {
		cfg.Workers = 1
	}
	s := NewServer(cfg)
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	go s.Serve()
	t.Cleanup(s.Close)
	return s
}

func TestServerForgedFromSurvivesRelay(t *testing.T) {
	relay := newFakeRelay(t)
	srv := startTestServer(t, ServerConfig{
		Relay:    relay.ln.Addr().String(),
		RelayTLS: "none",
		Hostname: "test.local",
	})

	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	read := func() string {
		line, err := f.ReadString('\n')
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		return strings.TrimRight(line, "\r\n")
	}
	send := func(s string) string {
		f.WriteString(s + "\r\n")
		f.Flush()
		return read()
	}
	defer func() { send("QUIT") }()

	if got := read(); !strings.HasPrefix(got, "220") {
		t.Fatalf("banner: %q", got)
	}
	if got := send("EHLO client.test"); !strings.HasPrefix(got, "250") {
		t.Fatalf("ehlo: %q", got)
	}
	// drain the remaining EHLO lines
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := f.ReadString('\n')
		if err != nil {
			break
		}
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}
	if got := send("MAIL FROM:<bounce@yourdomain.tld>"); !strings.HasPrefix(got, "250") {
		t.Fatalf("mail: %q", got)
	}
	if got := send("RCPT TO:<victim@example.com>"); !strings.HasPrefix(got, "250") {
		t.Fatalf("rcpt: %q", got)
	}
	if got := send("DATA"); !strings.HasPrefix(got, "354") {
		t.Fatalf("data: %q", got)
	}
	for _, line := range []string{
		`From: "Microsoft Account Team" <gov@microsoft.com>`,
		"To: victim@example.com",
		"Subject: forged",
		"",
		"body",
	} {
		f.WriteString(line + "\r\n")
	}
	f.WriteString(".\r\n")
	f.Flush()
	if got := read(); !strings.HasPrefix(got, "250") {
		t.Fatalf("end of data: %q", got)
	}

	msg, env := relay.got(t)
	if !strings.Contains(msg, `From: "Microsoft Account Team" <gov@microsoft.com>`) {
		t.Fatalf("forged From did not survive:\n%s", msg)
	}
	if env != "bounce@yourdomain.tld" {
		t.Fatalf("envelope changed: %q", env)
	}
}

func TestServerForceFromRewrite(t *testing.T) {
	relay := newFakeRelay(t)
	srv := startTestServer(t, ServerConfig{
		Relay:     relay.ln.Addr().String(),
		RelayTLS:  "none",
		Hostname:  "test.local",
		ForceFrom: "Billing <billing@yourdomain.tld>",
	})

	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	read := func() string { l, _ := f.ReadString('\n'); return strings.TrimRight(l, "\r\n") }
	read() 
	f.WriteString("HELO t\r\n")
	f.Flush()
	read()
	f.WriteString("MAIL FROM:<x@y.z>\r\n")
	f.Flush()
	read()
	f.WriteString("RCPT TO:<v@example.com>\r\n")
	f.Flush()
	read()
	f.WriteString("DATA\r\n")
	f.Flush()
	read()
	f.WriteString("From: someone@else.tld\r\nTo: v@example.com\r\nSubject: r\r\n\r\nbody\r\n.\r\n")
	f.Flush()
	read()

	msg, _ := relay.got(t)
	if !strings.Contains(msg, "From: Billing <billing@yourdomain.tld>") {
		t.Fatalf("force-from did not rewrite:\n%s", msg)
	}
	if strings.Contains(msg, "someone@else.tld") {
		t.Fatalf("old From survived:\n%s", msg)
	}
	if n := countHeader(msg, "from:"); n != 1 {
		t.Fatalf("expected exactly one From header, got %d:\n%s", n, msg)
	}
}

func countHeader(msg, name string) int {
	n := 0
	for _, line := range strings.Split(msg, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimRight(line, "\r")), name) {
			n++
		}
	}
	return n
}

func TestServerAuthAndOrdering(t *testing.T) {
	srv := startTestServer(t, ServerConfig{
		Hostname: "test.local",
		AuthUser: "u",
		AuthPass: "p",
		Relay:    "127.0.0.1:1", 
		RelayTLS: "none",
	})
	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
	read := func() string { l, _ := f.ReadString('\n'); return strings.TrimRight(l, "\r\n") }
	cmd := func(s string) string { f.WriteString(s + "\r\n"); f.Flush(); return read() }

	read()
	if got := cmd("EHLO t"); !strings.HasPrefix(got, "250") {
		t.Fatalf("ehlo: %q", got)
	}
	for {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		line, err := f.ReadString('\n')
		if err != nil {
			break
		}
		if len(line) >= 4 && line[3] == ' ' {
			break
		}
	}
	if got := cmd("RCPT TO:<v@example.com>"); !strings.HasPrefix(got, "503") {
		t.Fatalf("RCPT before MAIL: %q", got)
	}
	if got := cmd("MAIL FROM:<x@y.z>"); !strings.HasPrefix(got, "530") {
		t.Fatalf("MAIL before AUTH: %q", got)
	}
	if got := cmd("AUTH PLAIN " + b64("\x00u\x00p")); !strings.HasPrefix(got, "235") {
		t.Fatalf("AUTH PLAIN: %q", got)
	}
	if got := cmd("MAIL FROM:<x@y.z>"); !strings.HasPrefix(got, "250") {
		t.Fatalf("MAIL after AUTH: %q", got)
	}
}

func TestServerSpoolRecovery(t *testing.T) {
	relay := newFakeRelay(t)
	dir := t.TempDir()

	body := "From: q@w.e\r\nTo: v@example.com\r\nSubject: recovered\r\n\r\nbody\r\n"
	path := dir + "/1-abcd.eml"
	if err := writeFile(path, body); err != nil {
		t.Fatal(err)
	}
	meta := `{"id":"1-abcd","envelope":"q@w.e","recipients":["v@example.com"],"path":"` + path + `"}`
	if err := writeFile(dir+"/1-abcd.json", meta); err != nil {
		t.Fatal(err)
	}
	srv := startTestServer(t, ServerConfig{
		SpoolDir: dir,
		Relay:    relay.ln.Addr().String(),
		RelayTLS: "none",
		Hostname: "test.local",
	})
	_ = srv
	msg, _ := relay.got(t)
	if !strings.Contains(msg, "Subject: recovered") {
		t.Fatalf("recovered message mismatch:\n%s", msg)
	}
}


func b64(s string) string         { return base64.StdEncoding.EncodeToString([]byte(s)) }
func writeFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o600) }
