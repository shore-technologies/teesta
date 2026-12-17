package ui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

func (s *Styles) Banner() string {
	if s.terminal && s.width > 0 && s.width < bannerWidth {
		return s.compactBanner()
	}
	return s.renderFrame(finalFrame())
}

func (s *Styles) renderFrame(frame Frame) string {
	canvas := newPixelCanvas(artWidth, markHeight)
	drawMark(canvas, frame)
	drawWordmark(canvas)

	lines := make([]string, markHeight/2)
	for y := 0; y < markHeight; y += 2 {
		line := s.renderPixelRange(canvas, y, 0, artWidth)
		if y/2 == taglineRow {
			line = s.renderPixelRange(canvas, y, 0, textOffset) + s.renderColor(tagline, s.muted(), false)
		}
		lines[y/2] = lipgloss.PlaceHorizontal(bannerWidth, lipgloss.Left, line)
	}
	return strings.Join(lines, "\n") + "\n"
}

func (s *Styles) Wordmark() string {
	if !s.terminal || !s.colorEnabled() {
		return wordmarkText
	}
	return s.style(accentColor, true).Render(wordmarkText[:wordmarkAccent]) + s.style(textColor, true).Render(wordmarkText[wordmarkAccent:])
}
