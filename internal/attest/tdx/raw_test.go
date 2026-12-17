package tdx

import (
	"bytes"
	"context"
	"crypto/x509"
	"reflect"
	"strings"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/tdx/tdxtest"
)

// TestAppraiseQuoteAsAppraise checks that a quote is appraised alike as
// evidence and as a quote that other evidence embeds: the same claims and
// the same links, but for the link of the report data.
func TestAppraiseQuoteAsAppraise(t *testing.T) {
	chain := tdxtest.NewChain(t)
	other := tdxtest.NewChain(t)
	for name, test := range map[string]struct {
		fixture tdxtest.Options
		options attest.Options
		root    []byte
		change  func(quote []byte) []byte
	}{
		"valid":                   {tdxtest.Options{}, attest.Options{}, chain.RootPEM(), nil},
		"no root":                 {tdxtest.Options{}, attest.Options{CollateralDir: t.TempDir()}, nil, nil},
		"another root":            {tdxtest.Options{}, attest.Options{}, other.RootPEM(), nil},
		"a garbage root":          {tdxtest.Options{}, attest.Options{}, []byte("garbage"), nil},
		"debug":                   {tdxtest.Options{Debug: true}, attest.Options{}, chain.RootPEM(), nil},
		"debug allowed":           {tdxtest.Options{Debug: true}, attest.Options{AllowDebug: true}, chain.RootPEM(), nil},
		"a minimum TCB":           {tdxtest.Options{}, attest.Options{MinimumTCB: "05010900000000000000000000000000"}, chain.RootPEM(), nil},
		"a higher minimum TCB":    {tdxtest.Options{}, attest.Options{MinimumTCB: "06010900000000000000000000000000"}, chain.RootPEM(), nil},
		"a malformed minimum TCB": {tdxtest.Options{}, attest.Options{MinimumTCB: "0x0a04000000000302"}, chain.RootPEM(), nil},
		"revocation asked for":    {tdxtest.Options{}, attest.Options{CheckRevocation: true}, chain.RootPEM(), nil},
		"a quote that is cut off": {tdxtest.Options{}, attest.Options{}, chain.RootPEM(), func(quote []byte) []byte { return quote[:700] }},
		"a quote of version 5":    {tdxtest.Options{}, attest.Options{}, chain.RootPEM(), func(quote []byte) []byte { return append([]byte{5}, quote[1:]...) }},
		"a changed signature": {tdxtest.Options{}, attest.Options{}, chain.RootPEM(), func(quote []byte) []byte {
			return append(append(append([]byte(nil), quote[:640]...), quote[640]^1), quote[641:]...)
		}},
	} {
		test.fixture.Chain = chain
		fixture := tdxtest.New(t, test.fixture)
		test.options.EmulationRoot = test.root
		if test.change != nil {
			fixture.Evidence.Report = test.change(fixture.Evidence.Report)
		}
		binding, err := fixture.Evidence.Binding()
		if err != nil {
			t.Fatal(err)
		}
		want, wantErr := NewAppraiser().Appraise(context.Background(), fixture.Evidence, test.options)
		got, gotErr := AppraiseQuote(context.Background(), fixture.Evidence.Report, binding, test.options)
		if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
			t.Fatalf("%s: error %v, want %v", name, gotErr, wantErr)
		}
		for index := range got.Links {
			if got.Links[index].Name == ReportDataLink {
				if got.Links[index].Status != attest.StatusPass || index >= len(want.Links) || want.Links[index].Name != "freshness" {
					t.Fatalf("%s: links %v, want %v", name, got.Links, want.Links)
				}
				got.Links[index] = want.Links[index]
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: claims\n%+v\nwant\n%+v", name, got, want)
		}

		// Other report data fails where freshness fails, without measurements.
		changed := binding
		changed[0] ^= 1
		got, gotErr = AppraiseQuote(context.Background(), fixture.Evidence.Report, changed, test.options)
		if gotErr == nil || len(got.Measurements) != 0 {
			t.Fatalf("%s: a quote with other report data passed", name)
		}
		if last := got.Links[len(got.Links)-1]; last.Status != attest.StatusFail || (last.Name != ReportDataLink && (wantErr == nil || len(want.Links) > len(got.Links))) {
			t.Fatalf("%s: links for other report data: %v", name, got.Links)
		}
	}

	// What a quote states about its TD.
	fixture := tdxtest.New(t, tdxtest.Options{Chain: chain})
	td, err := ParseQuotedTD(fixture.Evidence.Report)
	if err != nil {
		t.Fatal(err)
	}
	binding, _ := fixture.Evidence.Binding()
	if !bytes.Equal(td.ReportData, binding[:]) || !bytes.Equal(td.MRTD, bytes.Repeat([]byte{0xd0}, 48)) || !bytes.Equal(td.RTMRs[2], bytes.Repeat([]byte{0xa2}, 48)) ||
		!bytes.Equal(td.RTMRs[3], make([]byte, 48)) || !bytes.Equal(td.TEETCBSVN, tdxtest.TEETCBSVN) || len(td.Attributes) != 8 || len(td.XFAM) != 8 ||
		len(td.MRSEAM) != 48 || len(td.MRSignerSEAM) != 48 || len(td.MRConfigID) != 48 || len(td.MROwner) != 48 || len(td.MROwnerConfig) != 48 {
		t.Fatalf("quoted TD = %+v", td)
	}
	for _, quote := range [][]byte{nil, fixture.Evidence.Report[:631], append([]byte{5}, fixture.Evidence.Report[1:]...), bytes.Repeat([]byte{0xff}, 5000)} {
		if _, err := ParseQuotedTD(quote); err == nil {
			t.Fatalf("a quote of %d bytes was parsed", len(quote))
		}
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if claims, err := AppraiseQuote(cancelled, fixture.Evidence.Report, binding, attest.Options{EmulationRoot: chain.RootPEM()}); err != context.Canceled || len(claims.Measurements) != 0 {
		t.Fatalf("a cancelled appraisal: %v", err)
	}
}

// TestAppraiseQuoteWithCollateral checks the same for a quote under the
// pinned root, for which a fixture chain stands in: the TCB status and the
// revocation lists are evaluated for an embedded quote as for evidence, and
// a status that was not evaluated is not reported.
func TestAppraiseQuoteWithCollateral(t *testing.T) {
	fixture := tdxtest.New(t, tdxtest.Options{})
	appraiser := &Appraiser{roots: func() (*x509.CertPool, error) { return emulationRoots(fixture.Root) }}
	binding, err := fixture.Evidence.Binding()
	if err != nil {
		t.Fatal(err)
	}
	store := func(options tdxtest.CollateralOptions, skip string) string {
		t.Helper()
		directory := t.TempDir()
		for rawURL, response := range fixture.Chain.Collateral(t, options) {
			if skip != "" && strings.Contains(rawURL, skip) {
				continue
			}
			if err := StoreCollateral(directory, rawURL, response.Header, response.Body); err != nil {
				t.Fatal(err)
			}
		}
		return directory
	}
	for name, test := range map[string]struct {
		collateral tdxtest.CollateralOptions
		skip       string
		options    attest.Options
		link       string
	}{
		"up to date":                     {tdxtest.CollateralOptions{}, "", attest.Options{}, ""},
		"up to date, revocation checked": {tdxtest.CollateralOptions{}, "", attest.Options{CheckRevocation: true}, ""},
		"platform out of date":           {tdxtest.CollateralOptions{Status: "OutOfDate"}, "", attest.Options{}, "tcb-status"},
		"TDX module out of date":         {tdxtest.CollateralOptions{ModuleStatus: "OutOfDate"}, "", attest.Options{}, "tcb-status"},
		"quoting enclave out of date":    {tdxtest.CollateralOptions{QEStatus: "OutOfDate"}, "", attest.Options{}, "tcb-status"},
		"no TCB info":                    {tdxtest.CollateralOptions{}, "/tcb?", attest.Options{}, "tcb-status"},
		"no collateral":                  {tdxtest.CollateralOptions{}, "/", attest.Options{}, "tcb-status"},
		"revoked PCK certificate":        {tdxtest.CollateralOptions{RevokePCK: true}, "", attest.Options{CheckRevocation: true}, "revocation"},
		"no PCK revocation list":         {tdxtest.CollateralOptions{}, "pckcrl", attest.Options{CheckRevocation: true}, "revocation"},
	} {
		test.options.CollateralDir = store(test.collateral, test.skip)
		want, wantErr := appraiser.Appraise(context.Background(), fixture.Evidence, test.options)
		got, gotErr := appraiser.appraiseQuote(context.Background(), fixture.Evidence.Report, binding, test.options)
		if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
			t.Fatalf("%s: error %v, want %v", name, gotErr, wantErr)
		}
		status := map[string]string{}
		for index := range got.Links {
			status[got.Links[index].Name] = got.Links[index].Status
			if got.Links[index].Name == ReportDataLink {
				if index >= len(want.Links) || want.Links[index].Name != "freshness" {
					t.Fatalf("%s: links %v, want %v", name, got.Links, want.Links)
				}
				got.Links[index] = want.Links[index]
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: claims\n%+v\nwant\n%+v", name, got, want)
		}
		if test.link == "" {
			if gotErr != nil || got.Rooted != attest.RootedHardware || got.TCB["status"] != TCBStatusUpToDate || status["tcb-status"] != attest.StatusPass ||
				status[ReportDataLink] != attest.StatusPass || len(got.Measurements) != 5 || (test.options.CheckRevocation && status["revocation"] != attest.StatusPass) {
				t.Fatalf("%s: %v\n%+v", name, gotErr, got)
			}
			continue
		}
		_, evaluated := got.TCB["status"]
		if gotErr == nil || evaluated || len(got.Measurements) != 0 || status[test.link] != attest.StatusFail || got.Links[len(got.Links)-1].Name != test.link ||
			status[ReportDataLink] != "" || (test.link == "revocation" && status["tcb-status"] != "") {
			t.Fatalf("%s: %v\n%+v", name, gotErr, got)
		}
	}
}
