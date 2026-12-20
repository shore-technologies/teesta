package main

import (
	"fmt"
	"io"

	"github.com/shore-technologies/teesta/internal/ui"
)

func printBanner(w io.Writer) error {
	styles := ui.New(w)
	if !styles.IsTerminal() {
		return nil
	}
	_, err := fmt.Fprint(w, styles.Banner())
	return err
}
