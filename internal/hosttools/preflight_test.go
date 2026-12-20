package hosttools

import (
	"context"
	"os"
	"strings"
	"testing"
)

func TestCheckRequirementsReportsEveryFailure(t *testing.T) {
	err := CheckRequirements(context.Background(),
		Requirement{Name: "Docker", Check: func(context.Context) error { return os.ErrNotExist }, Fix: "start Docker"},
		Requirement{Name: "Packer", Check: func(context.Context) error { return os.ErrPermission }},
	)
	if err == nil {
		t.Fatal("expected failed requirements")
	}
	for _, expected := range []string{"Docker: file does not exist; start Docker", "Packer: permission denied"} {
		if !strings.Contains(err.Error(), expected) {
			t.Errorf("error %q does not contain %q", err, expected)
		}
	}
}

func TestCheckRequirementsPassesWhenChecksPass(t *testing.T) {
	if err := CheckRequirements(context.Background(), Requirement{
		Name:  "available",
		Check: func(context.Context) error { return nil },
	}); err != nil {
		t.Fatalf("CheckRequirements returned %v", err)
	}
}
