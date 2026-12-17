package teesta

import "embed"

// Pipeline contains the files needed to build TEESTA images.
//
//go:embed packer extensions scripts examples
var Pipeline embed.FS
