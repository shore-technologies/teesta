package main

import (
	"fmt"
	"io"

	"github.com/shore-technologies/teesta/internal/ui"
)

func printBanner(w io.Writer) {
	styles := ui.New(w)
	if !styles.IsTerminal() {
		return
	}
	fmt.Fprint(w, styles.Banner())
}
