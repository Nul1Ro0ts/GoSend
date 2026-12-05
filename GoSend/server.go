package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

type ServerConfig struct {
	Addr        string
	Hostname    string 
	AuthUser    string 
	AuthPass    string
	Relay       string 
	RelayUser   string
	RelayPass   string
	RelayTLS    string 
	DirectMX    bool
	Envelope    string        
	ForceFrom   string        
	SpoolDir    string        
	Workers     int           
	Timeout     time.Duration 
	MaxBytes    int64         
	MaxAttempts int           
	TLSCert     string        
	TLSKey      string
}

type smtpSession struct {
	srv    *Server
	conn   net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	helo   string
	authed bool
	tls    bool
	from   string
	rcpts  []string
}

type Server struct {
	cfg    ServerConfig
	ln     net.Listener
	tlsCfg *tls.Config
	jobs   chan *Job
	done   chan struct{}
	once   sync.Once
	wg     sync.WaitGroup
	mu     sync.Mutex
	seq    uint64
	start  time.Time
}

type Job struct {
	ID         string    `json:"id"`
	Envelope   string    `json:"envelope"`
	Recipients []string  `json:"recipients"`
	HeaderFrom string    `json:"header_from"`
	Peer       string    `json:"peer"`
	Created    time.Time `json:"created"`
	Attempts   int       `json:"attempts"`
	LastError  string    `json:"last_error,omitempty"`
	Path       string    `json:"path"`
}

func NewServer(cfg ServerConfig) *Server {
	if cfg.Addr == "" {
		cfg.Addr = ":2525"
	}
	if cfg.Hostname == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "gosend.local"
		}
		cfg.Hostname = h
	}
	if cfg.SpoolDir == "" {
		cfg.SpoolDir = "spool"
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 4
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 25 << 20
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 3
	}
	s := &Server{
		cfg:   cfg,
		jobs:  make(chan *Job, 256),
		done:  make(chan struct{}),
		start: time.Now(),
	}
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] tls: %v — STARTTLS disabled\n", err)
		} else {
			s.tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		}
	}
	return s
}

func (s *Server) Listen() error {
	os.MkdirAll(s.cfg.SpoolDir, 0o700)
	os.MkdirAll(filepath.Join(s.cfg.SpoolDir, "failed"), 0o700)
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	for i := 0; i < s.cfg.Workers; i++ {
		s.wg.Add(1)
		go s.worker(i)
	}
	s.recoverSpool()
	return nil
}

func (s *Server) recoverSpool() {
	entries, err := os.ReadDir(s.cfg.SpoolDir)
	if err != nil {
		return
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		metaPath := filepath.Join(s.cfg.SpoolDir, e.Name())
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var job Job
		if err := json.Unmarshal(raw, &job); err != nil || job.Path == "" {
			continue
		}
		if _, err := os.Stat(job.Path); err != nil {
			continue
		}
		job.Attempts = 0
		s.jobs <- &job
		n++
	}
	if n > 0 {
		fmt.Fprintf(os.Stdout, "[*] recovered %d queued message(s) from %s\n", n, s.cfg.SpoolDir)
	}
}

func (s *Server) Addr() string { return s.ln.Addr().String() }

func (s *Server) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(c)
	}
}

func (s *Server) Close() {
	s.once.Do(func() {
		close(s.done)
		if s.ln != nil {
			s.ln.Close()
		}
	})
	s.wg.Wait()
}


func (s *Server) handle(c net.Conn) {
	defer c.Close()
	sess := &smtpSession{
		srv:  s,
		conn: c,
		r:    bufio.NewReader(c),
		w:    bufio.NewWriter(c),
	}
	sess.reply(220, s.cfg.Hostname+" ESMTP gosend")
	for {
		c.SetReadDeadline(time.Now().Add(5 * time.Minute))
		line, err := sess.r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		verb, arg := splitVerb(line)
		switch strings.ToUpper(verb) {
		case "EHLO":
			sess.helo = arg
			ext := []string{
				s.cfg.Hostname,
				"SIZE " + strconv.FormatInt(s.cfg.MaxBytes, 10),
				"8BITMIME",
				"PIPELINING",
			}
			if s.cfg.AuthUser != "" {
				ext = append(ext, "AUTH PLAIN LOGIN")
			}
			if s.tlsCfg != nil {
				ext = append(ext, "STARTTLS")
			}
			sess.multiline(250, ext)
		case "HELO":
			sess.helo = arg
			sess.reply(250, s.cfg.Hostname)
		case "STARTTLS":
			if s.tlsCfg == nil {
				sess.reply(502, "TLS not configured")
				continue
			}
			if sess.tls {
				sess.reply(503, "already in TLS")
				continue
			}
			sess.reply(220, "2.0.0 ready to start TLS")
			tc := tls.Server(sess.conn, s.tlsCfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			sess.conn = tc
			sess.r = bufio.NewReader(tc)
			sess.w = bufio.NewWriter(tc)
			sess.tls = true
			
			sess.authed = false
			sess.from, sess.rcpts = "", nil
		case "AUTH":
			sess.cmdAuth(arg)
		case "MAIL":
			if !sess.authed && s.cfg.AuthUser != "" {
				sess.reply(530, "authentication required")
				continue
			}
			addr, ok := angleAddr(arg)
			if !ok {
				sess.reply(501, "syntax: MAIL FROM:<addr>")
				continue
			}
			sess.from = addr
			sess.rcpts = nil
			sess.reply(250, "ok")
		case "RCPT":
			if sess.from == "" {
				sess.reply(503, "need MAIL FROM first")
				continue
			}
			addr, ok := angleAddr(arg)
			if !ok {
				sess.reply(501, "syntax: RCPT TO:<addr>")
				continue
			}
			sess.rcpts = append(sess.rcpts, addr)
			sess.reply(250, "ok")
		case "DATA":
			if sess.from == "" || len(sess.rcpts) == 0 {
				sess.reply(503, "need MAIL FROM and RCPT TO first")
				continue
			}
			sess.data()
		case "RSET":
			sess.from, sess.rcpts = "", nil
			sess.reply(250, "ok")
		case "NOOP":
			sess.reply(250, "ok")
		case "QUIT":
			sess.reply(221, "bye")
			return
		default:
			sess.reply(502, "command not implemented")
		}
	}
}

func splitVerb(line string) (string, string) {
	if i := strings.IndexByte(line, ' '); i >= 0 {
		return line[:i], strings.TrimSpace(line[i+1:])
	}
	return line, ""
}

func angleAddr(arg string) (string, bool) {
	
	i := strings.IndexByte(arg, '<')
	j := strings.LastIndexByte(arg, '>')
	if i < 0 || j <= i {
		return "", false
	}
	a := strings.TrimSpace(arg[i+1 : j])
	if !strings.Contains(a, "@") {
		return "", false
	}
	return a, true
}

func (s *smtpSession) reply(code int, msg string) {
	s.w.WriteString(strconv.Itoa(code) + " " + msg + "\r\n")
	s.w.Flush()
}

func (s *smtpSession) multiline(code int, lines []string) {
	for i, l := range lines {
		sep := " "
		if i < len(lines)-1 {
			sep = "-"
		}
		s.w.WriteString(strconv.Itoa(code) + sep + l + "\r\n")
	}
	s.w.Flush()
}

func (s *smtpSession) cmdAuth(arg string) {
	if s.srv.cfg.AuthUser == "" {
		s.reply(503, "no auth configured")
		return
	}
	if !s.tls && !isLoopback(s.conn.RemoteAddr().String()) {
		s.reply(538, "5.7.11 encryption required for authentication")
		return
	}
	fields := strings.Fields(arg)
	if len(fields) == 0 {
		s.reply(501, "syntax: AUTH PLAIN <b64> | AUTH LOGIN")
		return
	}
	switch strings.ToUpper(fields[0]) {
	case "PLAIN":
		var b64 string
		if len(fields) > 1 {
			b64 = fields[1]
		} else {
			s.reply(334, "")
			line, err := s.r.ReadString('\n')
			if err != nil {
				return
			}
			b64 = strings.TrimSpace(line)
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			s.reply(501, "bad base64")
			return
		}
		parts := strings.Split(string(raw), "\x00")
		if len(parts) < 3 {
			s.reply(501, "bad plain")
			return
		}
		s.checkAuth(parts[len(parts)-2], parts[len(parts)-1])
	case "LOGIN":
		s.reply(334, "VXNlcm5hbWU6") 
		u, err := s.readB64()
		if err != nil {
			return
		}
		s.reply(334, "UGFzc3dvcmQ6") 
		p, err := s.readB64()
		if err != nil {
			return
		}
		s.checkAuth(u, p)
	default:
		s.reply(504, "mechanism not supported")
	}
}

func (s *smtpSession) readB64() (string, error) {
	line, err := s.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func (s *smtpSession) checkAuth(user, pass string) {
	if user == s.srv.cfg.AuthUser && pass == s.srv.cfg.AuthPass {
		s.authed = true
		s.reply(235, "2.7.0 accepted")
		return
	}
	s.reply(535, "5.7.8 bad credentials")
}


func (s *smtpSession) data() {
	s.reply(354, "end with <CRLF>.<CRLF>")
	var buf strings.Builder
	for {
		s.conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		line, err := s.r.ReadString('\n')
		if err != nil {
			return
		}
		if line == ".\r\n" || line == ".\n" {
			break
		}
		if strings.HasPrefix(line, "..") {
			line = line[1:]
		}
		if int64(buf.Len())+int64(len(line)) > s.srv.cfg.MaxBytes {
			s.reply(552, "message too large")
			return
		}
		buf.WriteString(line)
	}

	msg := []byte(buf.String())
	if s.srv.cfg.ForceFrom != "" {
		msg = rewriteFrom(msg, s.srv.cfg.ForceFrom)
	}
	env := s.from
	if s.srv.cfg.Envelope != "" {
		env = s.srv.cfg.Envelope
	}

	job, err := s.srv.persist(env, s.rcpts, msg, s.conn.RemoteAddr().String())
	if err != nil {
		s.reply(451, "spool failure: "+err.Error())
		return
	}
	select {
	case s.srv.jobs <- job:
		s.reply(250, "2.0.0 queued as "+job.ID)
	case <-s.srv.done:
		//
		s.reply(451, "4.3.0 shutting down, message spooled as "+job.ID)
	}
}

	text := string(msg)
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines)+1)
	replaced := false
	skipping := false
	for _, ln := range lines {
		trimmed := strings.TrimRight(ln, "\r")
		lower := strings.ToLower(trimmed)
		if skipping {
			if strings.HasPrefix(trimmed, " ") || strings.HasPrefix(trimmed, "\t") {
				continue
			}
			skipping = false
		}
		if strings.HasPrefix(lower, "from:") {
			out = append(out, "From: "+value+"\r")
			replaced = true
			skipping = true
			continue
		}
		out = append(out, ln)
	}
	if !replaced {

		out = append([]string{"From: " + value + "\r"}, out...)
	}
	return []byte(strings.Join(out, "\n"))
}

func (s *Server) persist(env string, rcpts []string, msg []byte, peer string) (*Job, error) {
	s.mu.Lock()
	s.seq++
	id := fmt.Sprintf("%d-%s", time.Now().Unix(), randHex(4))
	s.mu.Unlock()

	path := filepath.Join(s.cfg.SpoolDir, id+".eml")
	if err := os.WriteFile(path, msg, 0o600); err != nil {
		return nil, err
	}
	job := &Job{
		ID:         id,
		Envelope:   env,
		Recipients: rcpts,
		HeaderFrom: headerFrom(msg),
		Peer:       peer,
		Created:    time.Now().UTC(),
		Path:       path,
	}
	meta, _ := json.MarshalIndent(job, "", "  ")
	if err := os.WriteFile(filepath.Join(s.cfg.SpoolDir, id+".json"), meta, 0o600); err != nil {
		return nil, err
	}
	return job, nil
}

func headerFrom(msg []byte) string {
	for _, ln := range strings.Split(string(msg), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if len(ln) >= 5 && strings.EqualFold(ln[:5], "from:") {
			return strings.TrimSpace(ln[5:])
		}
	}
	return ""
}

func (s *Server) worker(n int) {
	defer s.wg.Done()
	for {
		var job *Job
		select {
		case job = <-s.jobs:
		case <-s.done:
			return
		}
		data, err := os.ReadFile(job.Path)
		if err != nil {
			s.logEvent(job, "read", err)
			continue
		}
		var last error
		for attempt := 1; attempt <= s.cfg.MaxAttempts; attempt++ {
			job.Attempts = attempt
			last = s.deliver(job, data)
			if last == nil {
				s.logEvent(job, "delivered", nil)
				os.Remove(job.Path)
				os.Remove(strings.TrimSuffix(job.Path, ".eml") + ".json")
				break
			}
			s.logEvent(job, "attempt", last)
			if attempt == s.cfg.MaxAttempts {
				break
			}
			select {
			case <-time.After(time.Duration(attempt*attempt) * 15 * time.Second):
			case <-s.done:
				return
			}
		}
		if last != nil {
			job.LastError = last.Error()
			meta, _ := json.MarshalIndent(job, "", "  ")
			os.WriteFile(filepath.Join(s.cfg.SpoolDir, "failed", job.ID+".json"), meta, 0o600)
			os.Rename(job.Path, filepath.Join(s.cfg.SpoolDir, "failed", job.ID+".eml"))
		}
	}
}

func (s *Server) deliver(job *Job, msg []byte) error {
	if s.cfg.Relay != "" {
		return runSession(s.cfg.Relay, job.Recipients, job.Envelope, msg,
			s.cfg.Hostname, s.cfg.RelayTLS, "", s.cfg.RelayUser, s.cfg.RelayPass, s.cfg.Timeout)
	}

	byDomain := map[string][]string{}
	for _, r := range job.Recipients {
		i := strings.LastIndex(r, "@")
		if i < 0 {
			return fmt.Errorf("bad recipient %q", r)
		}
		byDomain[strings.ToLower(r[i+1:])] = append(byDomain[strings.ToLower(r[i+1:])], r)
	}
	var firstErr error
	for domain, rcpts := range byDomain {
		mxs, err := net.LookupMX(domain)
		if err != nil || len(mxs) == 0 {
			if firstErr == nil {
				firstErr = fmt.Errorf("MX %s: %v", domain, err)
			}
			continue
		}
		ok := false
		for _, mx := range mxs {
			host := strings.TrimSuffix(mx.Host, ".")
			addr := net.JoinHostPort(host, "25")
			if err := runSession(addr, rcpts, job.Envelope, msg, s.cfg.Hostname, "auto", "", "", "", s.cfg.Timeout); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", addr, err)
				}
				continue
			}
			ok = true
			break
		}
		if !ok && firstErr == nil {
			firstErr = fmt.Errorf("%s: no MX accepted", domain)
		}
	}
	return firstErr
}

func (s *Server) logEvent(job *Job, event string, err error) {
	rec := map[string]any{
		"ts":       time.Now().UTC().Format(time.RFC3339),
		"event":    event,
		"id":       job.ID,
		"envelope": job.Envelope,
		"from":     job.HeaderFrom,
		"rcpts":    job.Recipients,
		"peer":     job.Peer,
		"attempts": job.Attempts,
	}
	if err != nil {
		rec["error"] = err.Error()
	}
	line, _ := json.Marshal(rec)
	f, e := os.OpenFile(filepath.Join(s.cfg.SpoolDir, "server.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if e == nil {
		f.Write(append(line, '\n'))
		f.Close()
	}
	fmt.Fprintf(os.Stdout, "%s %s %s from=%s rcpt=%v%s\n",
		rec["ts"], event, job.ID, job.HeaderFrom, job.Recipients, errSuffix(err))
}

func errSuffix(err error) string {
	if err == nil {
		return ""
	}
	return " err=" + err.Error()
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}


func drainReader(r io.Reader) { io.Copy(io.Discard, r) }

func notifyShutdown(c chan os.Signal) {
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
}
