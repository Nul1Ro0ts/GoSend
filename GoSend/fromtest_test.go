package main

import (
	"bufio"
	"net"
	"strings"
	"testing"
)

const deliveredSample = `Delivered-To: seed@gmail.com
Received: by 2002:a05:7000:1a0b:b0:5c1:2f3a:9d21 with SMTP id abc123;
        Tue, 24 Nov 2026 19:02:11 -0800 (PST)
Return-Path: <bounces+1234-abc@relay.example>
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=relay.example;
        s=s1; t=1795532531; bh=abc=;
        h=from:to:subject; b=xyz
From: "CEO" <ceo@target.example>
To: seed@gmail.com
Subject: auth probe FT-deadbeef
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of bounces+1234-abc@relay.example
        designates 203.0.113.9 as permitted sender) smtp.mailfrom=relay.example;
       dkim=pass header.i=@relay.example header.s=s1 header.b=abc;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=target.example
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

relay From-policy probe FT-deadbeef
`

func TestParseDeliveredCarried(t *testing.T) {
	d := parseDelivered([]byte(deliveredSample), "ceo@target.example")
	if !d.Found {
		t.Fatal("not found")
	}
	if !strings.Contains(d.From, "ceo@target.example") {
		t.Fatalf("From: %q", d.From)
	}
	if d.ReturnPath != "<bounces+1234-abc@relay.example>" {
		t.Fatalf("Return-Path: %q", d.ReturnPath)
	}
	if d.DKIMDomain != "relay.example" {
		t.Fatalf("DKIM d=: %q", d.DKIMDomain)
	}
	if d.SPF != "pass" || d.DKIM != "pass" || d.DMARC != "fail" {
		t.Fatalf("auth: spf=%q dkim=%q dmarc=%q", d.SPF, d.DKIM, d.DMARC)
	}
	if d.HeaderFrom != "target.example" {
		t.Fatalf("header.from: %q", d.HeaderFrom)
	}
	if d.Verdict != "carried" {
		t.Fatalf("verdict: %q (%s)", d.Verdict, d.Note)
	}
}

func TestParseDeliveredRewritten(t *testing.T) {
	rewritten := strings.Replace(deliveredSample,
		`From: "CEO" <ceo@target.example>`, `From: "acct" <acct@i.ua>`, 1)
	d := parseDelivered([]byte(rewritten), "ceo@target.example")
	if d.Verdict != "rewritten" {
		t.Fatalf("verdict: %q (%s)", d.Verdict, d.Note)
	}
	if !strings.Contains(d.Note, "acct@i.ua") {
		t.Fatalf("note should name the replacement: %q", d.Note)
	}
}

func TestParseDeliveredAligned(t *testing.T) {
	aligned := strings.Replace(deliveredSample,
		`dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=target.example`,
		`dmarc=pass (p=NONE sp=NONE dis=NONE) header.from=target.example`, 1)
	d := parseDelivered([]byte(aligned), "ceo@target.example")
	if d.Verdict != "carried-aligned" {
		t.Fatalf("verdict: %q", d.Verdict)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestIMAPFetchBySubjectConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		f := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
		f.WriteString("* OK fake IMAP ready\r\n")
		f.Flush()
		for {
			line, err := f.ReadString('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			tag := fields[0]
			up := strings.ToUpper(line)
			switch {
			case strings.Contains(up, "LOGIN"):
				f.WriteString(tag + " OK logged in\r\n")
			case strings.Contains(up, "SELECT"):
				f.WriteString("* 1 EXISTS\r\n" + tag + " OK done\r\n")
			case strings.Contains(up, "UID SEARCH"):
				f.WriteString("* SEARCH 42\r\n" + tag + " OK done\r\n")
			case strings.Contains(up, "UID FETCH"):
				f.WriteString("* 42 FETCH (BODY[] {" + itoa(len(deliveredSample)) + "}\r\n")
				f.WriteString(deliveredSample)
				f.WriteString(")\r\n" + tag + " OK done\r\n")
			case strings.Contains(up, "LOGOUT"):
				f.WriteString(tag + " OK bye\r\n")
				f.Flush()
				c.Close()
				return
			default:
				f.WriteString(tag + " OK\r\n")
			}
			f.Flush()
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	m := &imapConn{c: c, r: bufio.NewReader(c), w: bufio.NewWriter(c)}
	defer m.c.Close()
	if _, _, err := m.readResponse(""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.cmd(`LOGIN "u" "p"`); err != nil {
		t.Fatal(err)
	}
	hits, err := m.fetchBySubject("FT-deadbeef", []string{"INBOX"})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 {
		t.Fatalf("hits: %d", len(hits))
	}
	if string(hits[0].Raw) != deliveredSample {
		t.Fatalf("literal framing broke: got %d bytes want %d", len(hits[0].Raw), len(deliveredSample))
	}
	d := parseDelivered(hits[0].Raw, "ceo@target.example")
	if d.Verdict != "carried" {
		t.Fatalf("verdict: %q", d.Verdict)
	}
}

func TestRenderFrom(t *testing.T) {
	if got := renderFrom("CEO", "ceo@target.example"); got != `"CEO" <ceo@target.example>` {
		t.Fatalf("renderFrom: %q", got)
	}
	if got := renderFrom("", "ceo@target.example"); got != "ceo@target.example" {
		t.Fatalf("renderFrom bare: %q", got)
	}
}
