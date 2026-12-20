package teesta

import "embed"

// Pipeline contains the files needed to build TEESTA images.
//
//go:embed images/build images/builder images/scripts extensions
var Pipeline embed.FS
