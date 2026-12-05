package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"mime"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

type MessageOptions struct {
	HeaderFrom      string   
	RawFrom         string   
	Sender          string   
	FromName        string   
	To              []string 
	ReplyTo         string   
	Subject         string
	Body            string            
	HTMLBody        string            
	ExtraHeaders    map[string]string 
	MessageIDDomain string            
	Date            time.Time
}

const crlf = "\r\n"


func sanitize(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return s
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
.
func BuildMessage(o MessageOptions) []byte {
	if o.Date.IsZero() {
		o.Date = time.Now()
	}
	if o.MessageIDDomain == "" {
		if i := strings.LastIndex(o.HeaderFrom, "@"); i >= 0 {
			o.MessageIDDomain = o.HeaderFrom[i+1:]
		}
		if o.MessageIDDomain == "" {
			o.MessageIDDomain = "localhost"
		}
	}

	from := o.HeaderFrom
	if o.FromName != "" {
		from = fmt.Sprintf("%s <%s>", mime.QEncoding.Encode("utf-8", o.FromName), o.HeaderFrom)
	}
	if o.RawFrom != "" {

		from = o.RawFrom
	}

	var b strings.Builder
	b.WriteString("Date: " + o.Date.Format(time.RFC1123Z) + crlf)
	b.WriteString("From: " + sanitize(from) + crlf)
	if o.Sender != "" {
		b.WriteString("Sender: " + sanitize(o.Sender) + crlf)
	}
	b.WriteString("To: " + sanitize(strings.Join(o.To, ", ")) + crlf)
	if o.ReplyTo != "" {
		b.WriteString("Reply-To: " + sanitize(o.ReplyTo) + crlf)
	}
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", o.Subject) + crlf)
	b.WriteString("Message-ID: <" + randomHex(12) + "@" + o.MessageIDDomain + ">" + crlf)
	b.WriteString("MIME-Version: 1.0" + crlf)
	b.WriteString("X-Mailer: Microsoft Outlook 16.0" + crlf)
	for k, v := range o.ExtraHeaders {
		b.WriteString(sanitize(k) + ": " + sanitize(v) + crlf)
	}

	boundary := "----=_Part_" + randomHex(8)
	if o.HTMLBody != "" {
		b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"" + crlf + crlf)
		b.WriteString("--" + boundary + crlf)
		b.WriteString("Content-Type: text/plain; charset=UTF-8" + crlf + crlf)
		b.WriteString(o.Body + crlf)
		b.WriteString("--" + boundary + crlf)
		b.WriteString("Content-Type: text/html; charset=UTF-8" + crlf + crlf)
		b.WriteString(o.HTMLBody + crlf)
		b.WriteString("--" + boundary + "--" + crlf)
	} else {
		b.WriteString("Content-Type: text/plain; charset=UTF-8" + crlf)
		b.WriteString("Content-Transfer-Encoding: 8bit" + crlf + crlf)
		b.WriteString(o.Body + crlf)
	}

	return []byte(b.String())
}

func DisplayNameSpoof(trustedName, actualAddr string) (name, addr string) {
	return trustedName, actualAddr
}

var homoglyphs = map[rune][]rune{
	'a': {'а', 'ɑ'}, 
	'c': {'с'},
	'e': {'е'},
	'g': {'ɡ'},
	'i': {'ı', 'і'},
	'l': {'ӏ', '1', 'I'},
	'o': {'о', '0'},
	'p': {'р'},
	's': {'ѕ', '5'},
	'x': {'х'},
	'y': {'у'},
	'k': {'к'},
	'm': {'м'},
	'n': {'п'},
	'u': {'υ'},
}

func GenerateLookalikes(brand string) []string {
	brand = strings.ToLower(strings.TrimSpace(brand))
	if brand == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(d string) {
		if d == "" || seen[d] {
			return
		}
		seen[d] = true
		out = append(out, d)
	}

	runes := []rune(brand)

	for i, r := range runes {
		for _, sub := range homoglyphs[r] {
			mut := append(append([]rune{}, runes[:i]...), sub)
			mut = append(mut, runes[i+1:]...)
			cand := string(mut)
			if ascii, err := idna.ToASCII(cand); err == nil {
				add(ascii + ".com")
			}
		}
	}

	for i := 0; i < len(runes)-1; i++ {
		mut := append([]rune{}, runes...)
		mut[i], mut[i+1] = mut[i+1], mut[i]
		add(string(mut) + ".com")
	}

	for i := 0; i < len(runes); i++ {
		mut := append(append([]rune{}, runes[:i]...), runes[i+1:]...)
		add(string(mut) + ".com")
	}

	for _, tld := range []string{"co", "net", "org", "info", "online", "site", "xyz", "app"} {
		add(brand + "." + tld)
	}

	add(brand + "-mail.com")
	add(brand + "-support.com")
	add("mail-" + brand + ".com")
	add(brand + "s.com")

	return out
}
