package pipeline

import (
	"reflect"
	"strings"
	"testing"

	teesta "github.com/shore-technologies/teesta"
)

func TestEmbeddedTargetsDeclareTheirProfiles(t *testing.T) {
	type profiles struct {
		names     []string
		selection string
	}
	want := map[string]profiles{
		"cvm":     {[]string{"aws-ec2", "aws-snp", "gcp-tdx", "gcp-snp", "azure-snp", "azure-tdx", "qemu"}, ProfilesAll},
		"nitro":   {[]string{"qemu"}, ProfilesAny},
		"trusty":  {[]string{"qemu", "imx95"}, ProfilesOne},
		"sev-snp": {[]string{"qemu"}, ProfilesAny},
		"tdx":     {[]string{"qemu"}, ProfilesAny},
		"cca":     {[]string{"qemu"}, ProfilesAll},
		"optee":   {[]string{"qemu"}, ProfilesAll},
	}
	targets, err := ListTargets(teesta.Pipeline)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != len(want) {
		t.Errorf("embedded targets = %d, want %d", len(targets), len(want))
	}
	for _, target := range targets {
		expected, known := want[target.Name]
		if !known {
			t.Errorf("unexpected target %s", target.Name)
			continue
		}
		if !reflect.DeepEqual(target.Profiles, expected.names) || target.ProfileSelection != expected.selection {
			t.Errorf("target %s has profiles %v (%s), want %v (%s)", target.Name, target.Profiles, target.ProfileSelection, expected.names, expected.selection)
		}
	}
}

func TestParseTargetRejectsInvalidProfiles(t *testing.T) {
	base := "target = \"x\"\npipeline = \"f\"\n"
	for contents, want := range map[string]string{
		base + "profiles = \"good,bad name\"\n":                          "invalid profile",
		base + "profiles = \"a,b\"\nprofile_selection = \"sometimes\"\n": "all, any or one",
	} {
		if _, err := parseTarget(contents, "extensions/f/targets/x.pkrvars.hcl"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error = %v, want %q for:\n%s", err, want, contents)
		}
	}
}

func TestSelectProfiles(t *testing.T) {
	all := Target{Name: "cvm", Profiles: []string{"aws-ec2", "gcp-tdx", "azure-snp"}, ProfileSelection: ProfilesAll}
	any := Target{Name: "nitro", Profiles: []string{"qemu"}, ProfileSelection: ProfilesAny}
	one := Target{Name: "trusty", Profiles: []string{"qemu", "imx95"}, ProfileSelection: ProfilesOne}
	for name, item := range map[string]struct {
		target       Target
		chosen       []string
		settingGiven bool
		want         string
	}{
		"no choice leaves the rule of the target":   {all, nil, false, ""},
		"the order of the target":                   {all, []string{"azure-snp", "aws-ec2"}, false, "aws-ec2,azure-snp"},
		"an optional profile is not selected":       {any, nil, false, ""},
		"an optional profile is selected":           {any, []string{"qemu"}, false, "qemu"},
		"one profile":                               {one, []string{"imx95"}, false, "imx95"},
		"one profile chosen through the setting":    {one, nil, true, ""},
		"a target without profiles needs no choice": {Target{Name: "tdx", ProfileSelection: ProfilesOne}, nil, false, ""},
	} {
		if selected, err := SelectProfiles(item.target, item.chosen, item.settingGiven); err != nil || selected != item.want {
			t.Errorf("%s: selection = %q, %v; want %q", name, selected, err, item.want)
		}
	}
	for name, item := range map[string]struct {
		target Target
		chosen []string
		want   string
	}{
		"unknown profile":         {all, []string{"aws-ec2", "nope"}, `has no profile "nope"; its profiles are: aws-ec2, gcp-tdx, azure-snp`},
		"profile given twice":     {all, []string{"aws-ec2", "aws-ec2"}, "more than once"},
		"target without profiles": {Target{Name: "tdx", ProfileSelection: ProfilesAll}, []string{"aws-ec2"}, "target tdx has no profiles"},
		"no profile of one":       {one, nil, "target trusty needs a profile: pass --profile qemu or --profile imx95"},
		"two profiles of one":     {one, []string{"qemu", "imx95"}, "target trusty builds one profile at a time"},
	} {
		if _, err := SelectProfiles(item.target, item.chosen, false); err == nil || !strings.Contains(err.Error(), item.want) {
			t.Errorf("%s: error = %v, want %q", name, err, item.want)
		}
	}
}
