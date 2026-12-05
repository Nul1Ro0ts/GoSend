package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)


type DialOptions struct {
	Addr       string 
	Socks5     string 
	TLSMode    string 
	ServerName string 
	Timeout    time.Duration
}


type SMTPClient struct {
	conn    net.Conn
	r       *bufio.Reader
	w       *bufio.Writer
	timeout time.Duration
	ext     map[string]string
	greeted bool
	LastCode  int
	LastReply string
}

func DialSMTP(o DialOptions) (*SMTPClient, error) {
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	host, _, err := net.SplitHostPort(o.Addr)
	if err != nil {
		return nil, fmt.Errorf("bad address %q: %w", o.Addr, err)
	}
	if o.ServerName == "" {
		o.ServerName = host
	}

	var raw net.Conn
	if o.TLSMode == "implicit" {
		d := &net.Dialer{Timeout: o.Timeout}
		raw, err = tls.DialWithDialer(d, "tcp", o.Addr, &tls.Config{ServerName: o.ServerName})
	} else {
		d := proxy.Dialer(&net.Dialer{Timeout: o.Timeout})
		if o.Socks5 != "" {
			pd, perr := proxy.SOCKS5("tcp", o.Socks5, nil, d)
			if perr != nil {
				return nil, fmt.Errorf("socks5: %w", perr)
			}
			d = pd
		}
		raw, err = d.Dial("tcp", o.Addr)
	}
	if err != nil {
		return nil, err
	}

	c := &SMTPClient{
		conn:    raw,
		r:       bufio.NewReader(raw),
		w:       bufio.NewWriter(raw),
		timeout: o.Timeout,
		ext:     map[string]string{},
	}
	raw.SetDeadline(time.Now().Add(o.Timeout))

	code, msg, err := c.readReply()
	if err != nil {
		raw.Close()
		return nil, err
	}
	if code != 220 {
		raw.Close()
		return nil, fmt.Errorf("banner %d: %s", code, msg)
	}
	return c, nil
}

func (c *SMTPClient) Conn() net.Conn { return c.conn }

func (c *SMTPClient) readReply() (int, string, error) {
	var last string
	for {
		c.conn.SetDeadline(time.Now().Add(c.timeout))
		line, err := c.r.ReadString('\n')
		if err != nil {
			c.LastCode, c.LastReply = 0, last
			return 0, last, err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			c.LastCode, c.LastReply = 0, line
			return 0, line, fmt.Errorf("short reply %q", line)
		}
		code, cerr := strconv.Atoi(line[:3])
		if cerr != nil {
			c.LastCode, c.LastReply = 0, line
			return 0, line, fmt.Errorf("bad reply code %q", line)
		}
		last = line[4:]

		if len(line) > 3 && line[3] == '-' {
			continue
		}
		c.LastCode, c.LastReply = code, last
		return code, last, nil
	}
}

func (c *SMTPClient) cmd(format string, args ...any) (int, string, error) {
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	line := fmt.Sprintf(format, args...)
	if _, err := c.w.WriteString(line + "\r\n"); err != nil {
		return 0, "", err
	}
	if err := c.w.Flush(); err != nil {
		return 0, "", err
	}
	return c.readReply()
}


func (c *SMTPClient) EHLO(name string) error {
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	if _, err := c.w.WriteString("EHLO " + name + "\r\n"); err != nil {
		return err
	}
	if err := c.w.Flush(); err != nil {
		return err
	}

	for {
		c.conn.SetDeadline(time.Now().Add(c.timeout))
		line, err := c.r.ReadString('\n')
		if err != nil {
			return err
		}
		line = strings.TrimRight(line, "\r\n")
		if len(line) < 3 {
			return fmt.Errorf("short ehlo reply %q", line)
		}
		code, _ := strconv.Atoi(line[0:3])
		if code != 250 {
			return fmt.Errorf("EHLO refused: %s", line)
		}
		body := ""
		if len(line) > 4 {
			body = line[4:]
		}
		if body != "" {
			parts := strings.SplitN(body, " ", 2)
			key := strings.ToUpper(parts[0])
			val := ""
			if len(parts) > 1 {
				val = parts[1]
			}
			if _, seen := c.ext[key]; !seen {
				c.ext[key] = val
			}
		}
		if line[3] == ' ' {
			break
		}
	}
	c.greeted = true
	return nil
}

func (c *SMTPClient) Extension(name string) (string, bool) {
	v, ok := c.ext[strings.ToUpper(name)]
	return v, ok
}

func (c *SMTPClient) STARTTLS(serverName string) error {
	code, msg, err := c.cmd("STARTTLS")
	if err != nil {
		return err
	}
	if code != 220 {
		return fmt.Errorf("STARTTLS refused %d: %s", code, msg)
	}
	tlsConn := tls.Client(c.conn, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	c.conn = tlsConn
	c.r = bufio.NewReader(tlsConn)
	c.w = bufio.NewWriter(tlsConn)
	c.ext = map[string]string{}
	return nil
}

func (c *SMTPClient) AUTHPlain(user, pass string) error {
	blob := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	code, msg, err := c.cmd("AUTH PLAIN %s", blob)
	if err != nil {
		return err
	}
	if code != 235 {
		return fmt.Errorf("AUTH PLAIN failed %d: %s", code, msg)
	}
	return nil
}

func (c *SMTPClient) AUTHLogin(user, pass string) error {
	code, msg, err := c.cmd("AUTH LOGIN")
	if err != nil {
		return err
	}
	if code != 334 {
		return fmt.Errorf("AUTH LOGIN refused %d: %s", code, msg)
	}
	code, msg, err = c.cmd("%s", base64.StdEncoding.EncodeToString([]byte(user)))
	if err != nil {
		return err
	}
	if code != 334 {
		return fmt.Errorf("AUTH LOGIN user rejected %d: %s", code, msg)
	}
	code, msg, err = c.cmd("%s", base64.StdEncoding.EncodeToString([]byte(pass)))
	if err != nil {
		return err
	}
	if code != 235 {
		return fmt.Errorf("AUTH LOGIN failed %d: %s", code, msg)
	}
	return nil
}

func (c *SMTPClient) NegotiateAuth(user, pass string) error {
	mechs, ok := c.Extension("AUTH")
	if !ok {
		return fmt.Errorf("server advertises no AUTH")
	}
	up := strings.ToUpper(mechs)
	if strings.Contains(up, "PLAIN") {
		return c.AUTHPlain(user, pass)
	}
	if strings.Contains(up, "LOGIN") {
		return c.AUTHLogin(user, pass)
	}
	return fmt.Errorf("no supported AUTH mechanism in %q", mechs)
}

func (c *SMTPClient) MailFrom(addr string) error {
	code, msg, err := c.cmd("MAIL FROM:<%s>", addr)
	if err != nil {
		return err
	}
	if code != 250 {
		return fmt.Errorf("MAIL FROM rejected %d: %s", code, msg)
	}
	return nil
}

func (c *SMTPClient) RcptTo(addr string) error {
	code, msg, err := c.cmd("RCPT TO:<%s>", addr)
	if err != nil {
		return err
	}
	if code != 250 && code != 251 {
		return fmt.Errorf("RCPT TO %s rejected %d: %s", addr, code, msg)
	}
	return nil
}

func (c *SMTPClient) Data(msg []byte) error {
	code, resp, err := c.cmd("DATA")
	if err != nil {
		return err
	}
	if code != 354 {
		return fmt.Errorf("DATA refused %d: %s", code, resp)
	}

	body := strings.ReplaceAll(string(msg), "\r\n.", "\r\n..")
	if !strings.HasSuffix(body, "\r\n") {
		body += "\r\n"
	}
	c.conn.SetDeadline(time.Now().Add(c.timeout))
	if _, err := c.w.WriteString(body + ".\r\n"); err != nil {
		return err
	}
	if err := c.w.Flush(); err != nil {
		return err
	}

	code, resp, err = c.readReply()
	if err != nil {
		return err
	}
	if code != 250 {
		return fmt.Errorf("message rejected %d: %s", code, resp)
	}
	return nil
}

func (c *SMTPClient) RSET() error {
	_, _, err := c.cmd("RSET")
	return err
}

func (c *SMTPClient) Quit() {
	if c.conn == nil {
		return
	}
	c.conn.SetDeadline(time.Now().Add(5 * time.Second))
	c.cmd("QUIT")
	c.conn.Close()
}

func (c *SMTPClient) Close() {
	if c.conn != nil {
		c.conn.Close()
	}
}
