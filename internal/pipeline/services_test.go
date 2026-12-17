package pipeline

import (
	"reflect"
	"strings"
	"testing"

	teesta "github.com/shore-technologies/teesta"
)

func TestEmbeddedTargetsDeclareTheirServices(t *testing.T) {
	targets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range targets {
		var want []string
		if target.Name == "cvm" {
			want = []string{"aws-ec2", "aws-snp", "gcp-tdx", "gcp-snp", "azure-snp", "azure-tdx"}
		}
		if !reflect.DeepEqual(target.Services, want) {
			t.Errorf("target %s has services %v, want %v", target.Name, target.Services, want)
		}
	}
}

func TestParseTargetRejectsInvalidServiceNames(t *testing.T) {
	contents := "target = \"x\"\nfamily = \"f\"\nsettings = {\n  services = \"good,bad name\"\n}\n"
	if _, err := parseTarget(contents, "extensions/f/targets/x.pkrvars.hcl"); err == nil || !strings.Contains(err.Error(), "invalid service") {
		t.Fatalf("error = %v", err)
	}
}

func TestSelectServices(t *testing.T) {
	target := Target{Name: "cvm", Services: []string{"aws-ec2", "gcp-tdx", "azure-snp"}}
	if selected, err := SelectServices(target, nil); err != nil || selected != "" {
		t.Fatalf("no choice = %q, %v", selected, err)
	}
	// The order of the target, whatever the order of the choice.
	if selected, err := SelectServices(target, []string{"azure-snp", "aws-ec2"}); err != nil || selected != "aws-ec2,azure-snp" {
		t.Fatalf("selection = %q, %v", selected, err)
	}
	for name, item := range map[string]struct {
		target Target
		chosen []string
		want   string
	}{
		"unknown service":         {target, []string{"aws-ec2", "nope"}, `has no service "nope"; its services are: aws-ec2, gcp-tdx, azure-snp`},
		"service given twice":     {target, []string{"aws-ec2", "aws-ec2"}, "more than once"},
		"target without services": {Target{Name: "tdx"}, []string{"aws-ec2"}, "target tdx has no services"},
	} {
		if _, err := SelectServices(item.target, item.chosen); err == nil || !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v, want %q", name, err, item.want)
		}
	}
}
