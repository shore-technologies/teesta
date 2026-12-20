package pipeline

import "testing"

func FuzzParseKeyValue(f *testing.F) {
	f.Add("key=value")
	f.Add("setting=")
	f.Add("=missing-key")
	f.Add("no separator")
	f.Fuzz(func(t *testing.T, input string) {
		key, value, err := ParseKeyValue(input)
		if err != nil {
			return
		}
		if key == "" {
			t.Fatal("accepted an empty key")
		}
		gotKey, gotValue, err := ParseKeyValue(key + "=" + value)
		if err != nil || gotKey != key || gotValue != value {
			t.Fatalf("parsed pair did not round-trip: (%q, %q), error %v", gotKey, gotValue, err)
		}
	})
}

func FuzzParseTarget(f *testing.F) {
	f.Add("target = \"custom\"\npipeline = \"nitro\"\npayload_kind = \"image\"\npayload_source = \"app:latest\"\n")
	f.Add("target = \"../escape\"\npipeline = \"nitro\"\n")
	f.Add("target = \"one\"\ntarget = \"two\"\npipeline = \"tdx\"\n")
	f.Add("target = \"custom\"\npipeline = \"../escape\"\n")
	f.Fuzz(func(t *testing.T, contents string) {
		target, err := parseTarget(contents, "custom.pkrvars.hcl")
		if err != nil {
			return
		}
		if !safeNamePattern.MatchString(target.Name) || (target.Pipeline != "" && !safeNamePattern.MatchString(target.Pipeline)) {
			t.Fatalf("accepted unsafe target metadata: %#v", target)
		}
		for _, profile := range target.Profiles {
			if !safeNamePattern.MatchString(profile) {
				t.Fatalf("accepted unsafe profile name %q", profile)
			}
		}
	})
}
