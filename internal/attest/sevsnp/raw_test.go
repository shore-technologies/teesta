package sevsnp

import (
	"context"
	"reflect"
	"testing"

	"github.com/shore-technologies/teesta/internal/attest"
	"github.com/shore-technologies/teesta/internal/attest/sevsnp/sevsnptest"
)

// TestAppraiseReportAsAppraise checks that a report is appraised alike as
// evidence and as a report that other evidence embeds: the same claims and
// the same links, but for the link of the report data.
func TestAppraiseReportAsAppraise(t *testing.T) {
	for name, test := range map[string]struct {
		fixture sevsnptest.Options
		options attest.Options
		root    bool
	}{
		"valid":                    {sevsnptest.Options{}, attest.Options{}, true},
		"VLEK":                     {sevsnptest.Options{VLEK: true}, attest.Options{}, true},
		"no root":                  {sevsnptest.Options{}, attest.Options{CollateralDir: t.TempDir()}, false},
		"a garbage root":           {sevsnptest.Options{}, attest.Options{EmulationRoot: []byte("garbage")}, false},
		"debug":                    {sevsnptest.Options{Debug: true}, attest.Options{}, true},
		"debug allowed":            {sevsnptest.Options{Debug: true}, attest.Options{AllowDebug: true}, true},
		"a minimum TCB":            {sevsnptest.Options{}, attest.Options{MinimumTCB: "0x0a04000000000302"}, true},
		"a higher minimum TCB":     {sevsnptest.Options{}, attest.Options{MinimumTCB: "0x0a04000000000303"}, true},
		"a malformed minimum TCB":  {sevsnptest.Options{}, attest.Options{MinimumTCB: "high"}, true},
		"revocation asked for":     {sevsnptest.Options{}, attest.Options{CheckRevocation: true}, true},
		"another measurement":      {sevsnptest.Options{Measurement: make([]byte, 48)}, attest.Options{}, true},
		"debug and a minimum TCB":  {sevsnptest.Options{Debug: true}, attest.Options{AllowDebug: true, MinimumTCB: "0x0a04000000000302"}, true},
		"debug and a higher TCB":   {sevsnptest.Options{Debug: true}, attest.Options{AllowDebug: true, MinimumTCB: "0xff04000000000302"}, true},
		"a report that is cut off": {sevsnptest.Options{}, attest.Options{}, true},
	} {
		fixture := sevsnptest.New(t, test.fixture)
		if test.root {
			test.options.EmulationRoot = fixture.Root
		}
		if name == "a report that is cut off" {
			fixture.Evidence.Report = fixture.Evidence.Report[:100]
		}
		binding, err := fixture.Evidence.Binding()
		if err != nil {
			t.Fatal(err)
		}
		want, wantErr := NewAppraiser().Appraise(context.Background(), fixture.Evidence, test.options)
		got, gotErr := AppraiseReport(context.Background(), fixture.Evidence.Report, nil, binding, test.options)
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
		other := binding
		other[63] ^= 1
		got, gotErr = AppraiseReport(context.Background(), fixture.Evidence.Report, nil, other, test.options)
		if gotErr == nil || len(got.Measurements) != 0 {
			t.Fatalf("%s: a report with other report data passed", name)
		}
		if last := got.Links[len(got.Links)-1]; last.Status != attest.StatusFail || (last.Name != ReportDataLink && (wantErr == nil || len(want.Links) > len(got.Links))) {
			t.Fatalf("%s: links for other report data: %v", name, got.Links)
		}
	}

	// The certificate of the key apart from the report, as other evidence
	// carries it: with it the bare report passes, without it nothing is
	// fetched under an emulation root, and twice is once too often.
	fixture := sevsnptest.New(t, sevsnptest.Options{})
	binding, _ := fixture.Evidence.Binding()
	options := attest.Options{EmulationRoot: fixture.Root}
	extended := fixture.Evidence.Report
	const reportSize = 1184
	whole, err := AppraiseReport(context.Background(), extended, nil, binding, options)
	if err != nil || len(whole.Chain) != 3 {
		t.Fatalf("the extended report: %v", err)
	}
	if claims, err := AppraiseReport(context.Background(), extended[:reportSize], nil, binding, options); err == nil || claims.Links[len(claims.Links)-1].Name != "vendor-chain" || claims.Rooted != attest.RootedUnsigned {
		t.Fatalf("a bare report without a certificate: %v", err)
	}
	if claims, err := AppraiseReport(context.Background(), extended, []byte{0x30}, binding, options); err == nil || claims.Links[len(claims.Links)-1].Name != "report-format" {
		t.Fatalf("a certificate table and a certificate: %v", err)
	}
	if claims, err := AppraiseReport(context.Background(), extended[:reportSize], []byte("certificate"), binding, options); err == nil || claims.Links[len(claims.Links)-1].Name != "vendor-chain" {
		t.Fatalf("a certificate that is none: %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if claims, err := AppraiseReport(cancelled, extended[:reportSize], nil, binding, attest.Options{CollateralDir: t.TempDir()}); err == nil || len(claims.Measurements) != 0 {
		t.Fatalf("a cancelled appraisal: %v", err)
	}
}
