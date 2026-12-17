package ui

import (
	"math"
	"strings"

	"charm.land/lipgloss/v2"
)

const (
	markWidth      = 24
	markHeight     = 28
	wordmarkText   = "TEESTA"
	wordmarkAccent = 3
	wordmarkTop    = 8
	glyphWidth     = 6
	glyphHeight    = 10
	glyphGap       = 2
	taglineRow     = 10
	textOffset     = 27
	textWidth      = len(wordmarkText)*(glyphWidth+glyphGap) - glyphGap
	artWidth       = textOffset + textWidth
	tagline        = "trusted execution images, built with care"
)

type Frame struct {
	DropOffset   int
	Split        float64
	KernelGlow   bool
	SproutPixels int
}

type pixelCanvas [][]rune

func newPixelCanvas(width, height int) pixelCanvas {
	canvas := make(pixelCanvas, height)
	for y := range canvas {
		canvas[y] = []rune(strings.Repeat(".", width))
	}
	return canvas
}

func (c pixelCanvas) set(x, y int, pixel rune) {
	if y < 0 || y >= len(c) || x < 0 || x >= len(c[y]) {
		return
	}
	c[y][x] = pixel
}

func (c pixelCanvas) get(x, y int) rune {
	if y < 0 || y >= len(c) || x < 0 || x >= len(c[y]) {
		return '.'
	}
	return c[y][x]
}

type sprite struct {
	top  int
	rows []string
}

func (s sprite) get(x, y int) rune {
	row := y - s.top
	if row < 0 || row >= len(s.rows) || x < 0 || x >= len(s.rows[row]) {
		return '.'
	}
	return rune(s.rows[row][x])
}

type spritePixel struct {
	x, y  int
	color rune
}

var soilSprite = sprite{top: 22, rows: []string{
	"....hhmddddddddddmdd....",
	"..hhmmmmdddddddmmmdddd..",
	".hmmmmhmmmmmmmmmmmmdddd.",
	"mmmmmmmmmmhhmmmmmddddddd",
	".mmmmmmmmmmmmmmdddddddd.",
	"....dmmmmmmmdddddd......",
}}

var closedSeedSprite = sprite{top: 10, rows: []string{
	"...........ittte........",
	".........iittttcte......",
	"........iitttttctee.....",
	"........iittttcttee.....",
	".......iitttttcttee.....",
	".......iittttctttee.....",
	"......iittttcttttee.....",
	"......iitttctttttee.....",
	"......ittttctttttee.....",
	"......itttcttttteee.....",
	"......ttttctttteee......",
	"......ettctttteeee......",
	".......ettttteeee.......",
	"........eeeeeeee........",
}}

var openSeedSprite = sprite{top: 10, rows: []string{
	"...........ittte........",
	".........iittccyye......",
	"........iitncykkyee.....",
	"........iincykgkyee.....",
	".......iincykgkkyee.....",
	".......iinykgkkynee.....",
	"......iinykgkkyntee.....",
	"......iinykkkynttee.....",
	"......itnykkyntttee.....",
	"......itnykynttteee.....",
	"......ttnyynttteee......",
	"......etnynttteeee......",
	".......ectttteeee.......",
	"........eeeeeeee........",
}}

var sproutSprite = sprite{top: 0, rows: []string{
	"................ffff....",
	"..............fffffl....",
	"......ffff...ffffffl....",
	"....ffffffl..fffflls....",
	".....lffflll.ffflls.....",
	"......ssllll.fllss......",
	".......sssll.llss.......",
	".........sslvls.........",
	"...........lv...........",
	"............v...........",
	"............v...........",
	"............v...........",
	"............v...........",
	"............v...........",
}}

var (
	kernelPath = openingOrder(closedSeedSprite, openSeedSprite)
	sproutPath = sproutGrowth()
)

func stemBase(s sprite) (int, int) {
	last := len(s.rows) - 1
	return strings.IndexRune(s.rows[last], 'v'), s.top + last
}

func sproutGrowth() []spritePixel {
	x, y := stemBase(sproutSprite)
	return growthOrder(sproutSprite, x, y)
}

func openingOrder(closed, open sprite) []spritePixel {
	var path []spritePixel
	for row, pixels := range open.rows {
		for x, pixel := range pixels {
			if pixel != closed.get(x, open.top+row) {
				path = append(path, spritePixel{x, open.top + row, pixel})
			}
		}
	}
	return path
}

func growthOrder(s sprite, startX, startY int) []spritePixel {
	if s.get(startX, startY) == '.' {
		return nil
	}
	type point struct{ x, y int }
	seen := map[point]bool{{startX, startY}: true}
	queue := []point{{startX, startY}}
	var path []spritePixel
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		path = append(path, spritePixel{current.x, current.y, s.get(current.x, current.y)})
		for _, step := range [...]point{{0, -1}, {-1, 0}, {1, 0}, {0, 1}, {-1, -1}, {1, -1}, {-1, 1}, {1, 1}} {
			next := point{current.x + step.x, current.y + step.y}
			if !seen[next] && s.get(next.x, next.y) != '.' {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return path
}

func finalFrame() Frame {
	return Frame{
		Split:        1,
		SproutPixels: len(sproutPath),
	}
}

func (s *Styles) renderPixelArt(frame Frame) string {
	canvas := newPixelCanvas(markWidth, markHeight)
	drawMark(canvas, frame)
	return strings.Join(s.renderPixelCanvas(canvas), "\n") + "\n"
}

func drawMark(canvas pixelCanvas, frame Frame) {
	drawSprite(canvas, soilSprite, 0)
	drawSeed(canvas, frame.DropOffset, frame.Split, frame.KernelGlow)
	drawPath(canvas, sproutPath, frame.SproutPixels)
}

func drawSprite(canvas pixelCanvas, s sprite, offset int) {
	for row, pixels := range s.rows {
		for x, pixel := range pixels {
			if pixel != '.' {
				canvas.set(x, s.top+row+offset, pixel)
			}
		}
	}
}

func drawPath(canvas pixelCanvas, path []spritePixel, count int) {
	count = clampInt(count, 0, len(path))
	for _, pixel := range path[:count] {
		canvas.set(pixel.x, pixel.y, pixel.color)
	}
}

func drawSeed(canvas pixelCanvas, offset int, split float64, glow bool) {
	drawSprite(canvas, closedSeedSprite, offset)
	opened := int(math.Round(clampFloat(split, 0, 1) * float64(len(kernelPath))))
	for _, pixel := range kernelPath[:opened] {
		color := pixel.color
		if glow {
			color = glowPixel(color)
		}
		canvas.set(pixel.x, pixel.y+offset, color)
	}
}

func glowPixel(pixel rune) rune {
	switch pixel {
	case 'y':
		return 'k'
	case 'k':
		return 'g'
	default:
		return pixel
	}
}

var wordmarkGlyphs = map[rune][]string{
	'T': {"######", "######", "..##..", "..##..", "..##..", "..##..", "..##..", "..##..", "..##..", "..##.."},
	'E': {"######", "######", "##....", "##....", "####..", "####..", "##....", "##....", "######", "######"},
	'S': {".#####", "######", "##....", "##....", "#####.", ".#####", "....##", "....##", "######", "#####."},
	'A': {"..##..", ".####.", "##..##", "##..##", "######", "######", "##..##", "##..##", "##..##", "##..##"},
}

func drawWordmark(canvas pixelCanvas) {
	for index, letter := range wordmarkText {
		pixel := 'w'
		if index < wordmarkAccent {
			pixel = 'a'
		}
		left := textOffset + index*(glyphWidth+glyphGap)
		for row, pixels := range wordmarkGlyphs[letter] {
			for x, lit := range pixels {
				if lit == '#' {
					canvas.set(left+x, wordmarkTop+row, pixel)
				}
			}
		}
	}
}

func isLetterPixel(pixel rune) bool {
	return pixel == 'w' || pixel == 'a'
}

func (s *Styles) renderPixelCanvas(canvas pixelCanvas) []string {
	lines := make([]string, (len(canvas)+1)/2)
	for y := 0; y < len(canvas); y += 2 {
		lines[y/2] = s.renderPixelRange(canvas, y, 0, len(canvas[y]))
	}
	return lines
}

func (s *Styles) renderPixelRange(canvas pixelCanvas, y, start, end int) string {
	var line strings.Builder
	for x := start; x < end; x++ {
		line.WriteString(s.renderPixelPair(canvas.get(x, y), canvas.get(x, y+1)))
	}
	return line.String()
}

func (s *Styles) renderPixelPair(top, bottom rune) string {
	if !s.unicode || !s.colorEnabled() {
		return string(asciiPixel(top, bottom))
	}
	switch {
	case top == '.' && bottom == '.':
		return " "
	case isLetterPixel(top) || isLetterPixel(bottom):
		return s.renderLetterPair(top, bottom)
	case top == bottom:
		return lipgloss.NewStyle().Background(s.profile.Convert(lipgloss.Color(s.colorFor(top)))).Render(" ")
	case top != '.' && bottom != '.':
		return lipgloss.NewStyle().
			Foreground(s.profile.Convert(lipgloss.Color(s.colorFor(top)))).
			Background(s.profile.Convert(lipgloss.Color(s.colorFor(bottom)))).
			Render("▀")
	case top != '.':
		return lipgloss.NewStyle().Foreground(s.profile.Convert(lipgloss.Color(s.colorFor(top)))).Render("▀")
	default:
		return lipgloss.NewStyle().Foreground(s.profile.Convert(lipgloss.Color(s.colorFor(bottom)))).Render("▄")
	}
}

func (s *Styles) renderLetterPair(top, bottom rune) string {
	block, pixel := "█", top
	switch {
	case !isLetterPixel(bottom):
		block = "▀"
	case !isLetterPixel(top):
		block, pixel = "▄", bottom
	}
	if pixel != 'a' {
		return block
	}
	return lipgloss.NewStyle().Foreground(s.profile.Convert(lipgloss.Color(s.colorFor(pixel)))).Render(block)
}

func asciiPixel(top, bottom rune) rune {
	if asciiRank(bottom) > asciiRank(top) {
		top = bottom
	}
	return asciiPixelColor(top)
}

func asciiRank(pixel rune) int {
	switch pixel {
	case 'w', 'a':
		return 8
	case 'y', 'k', 'g':
		return 7
	case 'c', 'n':
		return 6
	case 'v':
		return 5
	case 'f', 'l', 's':
		return 4
	case 'i', 't', 'e':
		return 2
	case 'h', 'm', 'd':
		return 1
	default:
		return 0
	}
}

func asciiPixelColor(pixel rune) rune {
	switch pixel {
	case 'a', 'i', 't', 'e':
		return '#'
	case 'w':
		return ':'
	case 'y', 'k', 'g':
		return 'o'
	case 'c', 'n':
		return '/'
	case 'v':
		return '|'
	case 'f', 'l', 's':
		return '*'
	case 'h', 'm':
		return ':'
	case 'd':
		return '.'
	default:
		return ' '
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
