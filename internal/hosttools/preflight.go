package hosttools

import (
	"context"
	"fmt"
	"strings"
)

type Requirement struct {
	Name  string
	Check func(context.Context) error
	Fix   string
}

func CheckRequirements(ctx context.Context, requirements ...Requirement) error {
	var failures []string
	for _, requirement := range requirements {
		if requirement.Check == nil {
			failures = append(failures, fmt.Sprintf("%s: no check is configured", requirement.Name))
			continue
		}
		if err := requirement.Check(ctx); err != nil {
			detail := err.Error()
			if requirement.Fix != "" {
				detail += "; " + requirement.Fix
			}
			failures = append(failures, fmt.Sprintf("%s: %s", requirement.Name, detail))
		}
	}
	if len(failures) == 0 {
		return nil
	}
	return fmt.Errorf("required prerequisites are unavailable:\n- %s", strings.Join(failures, "\n- "))
}

func DockerRequirement() Requirement {
	return Requirement{
		Name: "Docker",
		Check: func(ctx context.Context) error {
			_, err := CheckDocker(ctx)
			return err
		},
		Fix: "install Docker and start its daemon",
	}
}
