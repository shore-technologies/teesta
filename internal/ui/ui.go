package ui

import (
	"fmt"
	"io"
	"os"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/term"
)

const (
	coatOutlineColor = "#17524F"
	coatShadeColor   = "#21756E"
	coatColor        = "#288C80"
	coatLightColor   = "#58C2A9"
	kernelShadeColor = "#DFBC6A"
	kernelColor      = "#F2D692"
	kernelLightColor = "#FDF1CC"
	leafShadeColor   = "#52AC7F"
	leafColor        = "#84C67E"
	leafLightColor   = "#B1D981"
	liningColor      = "#C5E39C"
	soilShadeColor   = "#333F47"
	soilColor        = "#3D5560"
	soilLightColor   = "#586F7C"
	accentColor      = "#2B9A87"
	textColor        = ""
	mutedColor       = "#9BB8B3"

	bannerWidth = artWidth + 1
)

type Styles struct {
	terminal bool
	profile  colorprofile.Profile
	unicode  bool
	width    int
	height   int
}

func New(w io.Writer) *Styles {
	profile := colorprofile.Detect(w, os.Environ())
	width, height := 0, 0
	if file, ok := w.(*os.File); ok {
		width, height, _ = term.GetSize(file.Fd())
	}
	return &Styles{
		terminal: IsTerminal(w),
		profile:  profile,
		unicode:  supportsUTF8Locale() && os.Getenv("TEESTA_ASCII") != "1",
		width:    width,
		height:   height,
	}
}

func IsTerminal(w io.Writer) bool {
	file, ok := w.(*os.File)
	if !ok {
		return false
	}
	return term.IsTerminal(file.Fd())
}

func (s *Styles) IsTerminal() bool {
	return s.terminal
}

func supportsUTF8Locale() bool {
	locale := os.Getenv("LC_ALL")
	if locale == "" {
		locale = os.Getenv("LC_CTYPE")
	}
	if locale == "" {
		locale = os.Getenv("LANG")
	}
	locale = strings.ToLower(locale)
	return strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8")
}

func (s *Styles) Heading(text string) string {
	return s.style(coatLightColor, true).Render(text)
}

func (s *Styles) Command(text string) string {
	return s.style(textColor, true).Render(text)
}

func (s *Styles) Success(text string) string {
	if !s.terminal {
		return text
	}
	return s.style(kernelColor, true).Render(s.seedBullet()) + " " + s.style(textColor, false).Render(text)
}

func (s *Styles) Target(name, family string) string {
	return s.TargetColumn(name, family, 14)
}

// TargetColumn renders a target line with the name padded to width.
func (s *Styles) TargetColumn(name, family string, width int) string {
	if !s.terminal {
		return fmt.Sprintf("%-*s %s", width, name, family)
	}
	icon := s.style(coatLightColor, true).Render(s.seedBullet())
	target := s.style(textColor, true).Render(fmt.Sprintf("%-*s", width, name))
	familyName := s.style(s.muted(), false).Render(family)
	return icon + " " + target + " " + familyName
}

func (s *Styles) style(color string, bold bool) lipgloss.Style {
	style := lipgloss.NewStyle().Bold(bold)
	if !s.terminal {
		return lipgloss.NewStyle()
	}
	if color != "" && s.profile != colorprofile.NoTTY {
		style = style.Foreground(s.profile.Convert(lipgloss.Color(color)))
	}
	return style
}

func (s *Styles) muted() string {
	if s.profile == colorprofile.ANSI {
		return "8"
	}
	return mutedColor
}

func (s *Styles) colorEnabled() bool {
	return s.profile != colorprofile.NoTTY && s.profile != colorprofile.Ascii
}

func (s *Styles) seedBullet() string {
	if s.unicode {
		return "●"
	}
	return "*"
}

func (s *Styles) colorFor(pixel rune) string {
	if s.profile == colorprofile.ANSI {
		return ansiColorFor(pixel)
	}
	switch pixel {
	case 'c':
		return coatOutlineColor
	case 'e':
		return coatShadeColor
	case 't':
		return coatColor
	case 'i':
		return coatLightColor
	case 'y':
		return kernelShadeColor
	case 'k':
		return kernelColor
	case 'g':
		return kernelLightColor
	case 's':
		return leafShadeColor
	case 'l', 'v':
		return leafColor
	case 'f':
		return leafLightColor
	case 'n':
		return liningColor
	case 'd':
		return soilShadeColor
	case 'm':
		return soilColor
	case 'h':
		return soilLightColor
	case 'a':
		return accentColor
	default:
		return ""
	}
}

func ansiColorFor(pixel rune) string {
	switch pixel {
	case 'c':
		return "4"
	case 'e', 't', 'a':
		return "6"
	case 'i':
		return "14"
	case 'y':
		return "3"
	case 'k':
		return "11"
	case 'g':
		return "15"
	case 's':
		return "2"
	case 'l', 'v', 'f', 'n':
		return "10"
	case 'd', 'm':
		return "8"
	case 'h':
		return "7"
	default:
		return ""
	}
}

func (s *Styles) renderColor(text string, color string, bold bool) string {
	return s.style(color, bold).Render(text)
}

func (s *Styles) compactBanner() string {
	if s.width > 0 && s.width < markWidth {
		return "  ,--.   ,--,\n  `--.\\ /.--'\n      `|'\n     .-|-.\n    / /o\\ \\\n    \\ \\o/ /\n  ~~~`---'~~~\n     " + s.Wordmark() + "\n"
	}
	mark := s.renderPixelArt(finalFrame())
	lines := strings.Split(strings.TrimSuffix(mark, "\n"), "\n")
	lines = append(lines, s.Wordmark())
	return strings.Join(lines, "\n") + "\n"
}
