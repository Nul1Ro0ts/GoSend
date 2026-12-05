package main

import "testing"

func TestSPFIncludes(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"v=spf1 include:_spf.google.com include:spf.brevo.com ~all", []string{"_spf.google.com", "spf.brevo.com"}},
		{"v=spf1 redirect=_spf.example.net", []string{"_spf.example.net"}},
		{"v=spf1 ip4:192.0.2.0/24 -all", nil},
		{"v=spf1 include:a include:a -all", []string{"a"}},
		{"v=spf1 include:sendgrid.net include:a -all", []string{"sendgrid.net", "a"}},
	}
	for _, c := range cases {
		got := spfIncludes(c.in)
		if len(got) != len(c.want) {
			t.Errorf("spfIncludes(%q) = %v, want %v", c.in, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("spfIncludes(%q)[%d] = %q, want %q", c.in, i, got[i], c.want[i])
			}
		}
	}
}

func TestAllQualifier(t *testing.T) {
	cases := []struct{ in, want string }{
		{"v=spf1 +all", "+all"},
		{"v=spf1 -all", "-all"},
		{"v=spf1 ~all", "~all"},
		{"v=spf1 ?all", "?all"},
		{"v=spf1 all", "+all"}, 
		{"v=spf1 include:_spf.google.com ~all", "~all"},
		{"v=spf1 ip4:192.0.2.0/24 -all", "-all"},
		{"v=spf1 mx", "none"},
		{"v=spf1 redirect=_spf.example.com", "none"},
		{"v=spf1 include:example.com", "none"},
	}
	for _, c := range cases {
		if got := allQualifier(c.in); got != c.want {
			t.Errorf("allQualifier(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDMARCTags(t *testing.T) {
	rec := "v=DMARC1; p=reject; sp=quarantine; pct=50; adkim=s"
	if got := dmarcPolicy(rec); got != "reject" {
		t.Errorf("p = %q", got)
	}
	if got := dmarcTag(rec, "sp"); got != "quarantine" {
		t.Errorf("sp = %q", got)
	}
	if got := dmarcPct(rec); got != 50 {
		t.Errorf("pct = %d", got)
	}
	if got := dmarcPolicy(""); got != "missing" {
		t.Errorf("empty record policy = %q", got)
	}
	if got := dmarcPolicy("v=DMARC1; rua=mailto:x@example.com"); got != "none" {
		t.Errorf("no p= should read none, got %q", got)
	}
	if got := dmarcPct("v=DMARC1; p=none"); got != 100 {
		t.Errorf("default pct = %d", got)
	}
}

func TestOrgDomain(t *testing.T) {
	cases := map[string]string{
		"example.com":      "example.com",
		"mail.example.com": "example.com",
		"a.b.example.com":  "example.com",
		"a.b.co.uk":        "b.co.uk",
		"mail.gov.uk":      "mail.gov.uk", 
		"news.corp.com.au": "corp.com.au",
		"localhost":        "localhost",
	}
	for in, want := range cases {
		if got := orgDomain(in); got != want {
			t.Errorf("orgDomain(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestGateMatrix(t *testing.T) {
	cases := []struct {
		policy  string
		spf     string
		verdict string
		gate    string
	}{
		{"none", "+all", "free-pass", "inbox"},
		{"none", "-all", "hard", "reject"},
		{"none", "~all", "soft", "junk"},
		{"none", "?all", "neutral", "junk"},
		{"none", "none", "small-only", "reject"}, 
		{"missing", "+all", "free-pass", "inbox"},
		{"missing", "none", "small-only", "reject"},
		{"quarantine", "+all", "junk", "junk"},
		{"quarantine", "-all", "junk", "junk"},
		{"reject", "+all", "blocked", "reject"},
		{"reject", "none", "blocked", "reject"},
		{"reject", "-all", "blocked", "reject"},
	}
	for _, c := range cases {
		r := DomainReport{DMARCPolicy: c.policy, SPFAll: c.spf}
		v, _ := verdict(r)
		g := gmailGate(r)
		if v != c.verdict || g != c.gate {
			t.Errorf("p=%s spf=%s -> verdict=%q gate=%q, want %q/%q",
				c.policy, c.spf, v, g, c.verdict, c.gate)
		}
	}
}


func TestRankOrders(t *testing.T) {
	in := []DomainReport{
		{Verdict: "blocked"},
		{Verdict: "free-pass"},
		{Verdict: "small-only"},
		{Verdict: "junk"},
		{Verdict: "hard"},
	}
	got := RankOrders(in)
	want := []string{"free-pass", "small-only", "hard", "junk", "blocked"}
	for i, w := range want {
		if got[i].Verdict != w {
			t.Fatalf("rank[%d] = %q, want %q", i, got[i].Verdict, w)
		}
	}
}
