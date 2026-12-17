package ui

import (
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/harmonica"
	"github.com/charmbracelet/x/ansi"
	"github.com/charmbracelet/x/term"
)

const (
	animationFrameLimit = 70
	introReservedRows   = 1
)

type Growth struct {
	frame        int
	dropPosition float64
	dropVelocity float64
	dropSpring   harmonica.Spring
	kernelGlow   float64
	glowVelocity float64
	glowSpring   harmonica.Spring
}

func NewGrowth() *Growth {
	return &Growth{
		dropPosition: -8,
		dropSpring:   harmonica.NewSpring(1.0/60, 9, 0.58),
		glowSpring:   harmonica.NewSpring(1.0/60, 8, 0.7),
	}
}

func (g *Growth) Step() bool {
	if g.frame >= animationFrameLimit {
		return true
	}
	g.frame++
	if g.frame <= 32 {
		g.dropPosition, g.dropVelocity = g.dropSpring.Update(g.dropPosition, g.dropVelocity, 0)
	}
	glowTarget := 0.0
	if g.frame >= 24 && g.frame < 43 {
		glowTarget = 1
	}
	g.kernelGlow, g.glowVelocity = g.glowSpring.Update(g.kernelGlow, g.glowVelocity, glowTarget)
	if g.frame == animationFrameLimit {
		g.dropPosition = 0
		g.dropVelocity = 0
	}
	return g.frame >= animationFrameLimit
}

func (g *Growth) FrameNumber() int {
	return g.frame
}

func (g *Growth) Finish() {
	g.frame = animationFrameLimit
	g.dropPosition = 0
	g.dropVelocity = 0
	g.kernelGlow = 0
	g.glowVelocity = 0
}

func (g *Growth) Scene() Frame {
	frame := g.frame
	split := clampFloat(float64(frame-22)/12, 0, 1)
	if frame < 22 {
		split = 0
	}
	sproutPixels := clampInt((frame-34)*len(sproutPath)/28, 0, len(sproutPath))
	return Frame{
		DropOffset:   int(math.Round(g.dropPosition)),
		Split:        split,
		KernelGlow:   g.kernelGlow >= 0.5,
		SproutPixels: sproutPixels,
	}
}

func (g *Growth) Banner(styles *Styles) string {
	if g.frame >= animationFrameLimit {
		return styles.renderFrame(finalFrame())
	}
	return styles.renderFrame(g.Scene())
}

func ShouldAnimate(output io.Writer, input io.Reader) bool {
	if !IsTerminal(output) || !isTerminalReader(input) {
		return false
	}
	if animationDisabled() {
		return false
	}
	outFile := output.(*os.File)
	width, height, err := term.GetSize(outFile.Fd())
	return err == nil && fitsAnimation(width, height)
}

func fitsAnimation(width, height int) bool {
	return width >= bannerWidth && height >= markHeight/2+introReservedRows
}

func animationDisabled() bool {
	return os.Getenv("TERM") == "dumb" || os.Getenv("CI") != "" || os.Getenv("TEESTA_NO_ANIMATION") != ""
}

func ShowIntro(output io.Writer, input io.Reader, text string) error {
	if !IsTerminal(output) {
		_, err := io.WriteString(output, text)
		return err
	}
	styles := New(output)
	if !ShouldAnimate(output, input) {
		_, err := io.WriteString(output, styles.Banner()+text)
		return err
	}
	visible, rest := splitIntroText(text, styles.width, styles.height-markHeight/2-introReservedRows)
	program := tea.NewProgram(
		&growthModel{growth: NewGrowth(), styles: styles, text: visible},
		tea.WithInput(input),
		tea.WithOutput(output),
		tea.WithFPS(60),
	)
	if _, err := program.Run(); err != nil {
		return fmt.Errorf("play startup animation: %w", err)
	}
	_, err := io.WriteString(output, rest)
	return err
}

func splitIntroText(text string, width, rows int) (string, string) {
	if text == "" || width <= 0 || rows <= 0 {
		return "", text
	}
	lines := strings.SplitAfter(text, "\n")
	var visible strings.Builder
	used := 0
	for index, line := range lines {
		if line == "" {
			continue
		}
		wrapped := ansi.Hardwrap(strings.TrimSuffix(line, "\n"), width, true)
		needed := strings.Count(wrapped, "\n") + 1
		if used+needed > rows {
			return visible.String(), strings.Join(lines[index:], "")
		}
		used += needed
		visible.WriteString(wrapped)
		visible.WriteString("\n")
	}
	return visible.String(), ""
}

func isTerminalReader(input io.Reader) bool {
	file, ok := input.(*os.File)
	return ok && IsTerminal(file)
}

type animationTick time.Time

type growthModel struct {
	growth *Growth
	styles *Styles
	text   string
}

func (m *growthModel) Init() tea.Cmd {
	return nextAnimationTick()
}

func (m *growthModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch message.(type) {
	case tea.KeyPressMsg:
		m.growth.Finish()
		return m, tea.Quit
	case animationTick:
		if m.growth.Step() {
			return m, tea.Quit
		}
		return m, nextAnimationTick()
	}
	return m, nil
}

func (m *growthModel) View() tea.View {
	return tea.NewView(m.growth.Banner(m.styles) + m.text)
}

func nextAnimationTick() tea.Cmd {
	return tea.Tick(time.Second/60, func(now time.Time) tea.Msg {
		return animationTick(now)
	})
}

func clampInt(value, minimum, maximum int) int {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func clampFloat(value, minimum, maximum float64) float64 {
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}
