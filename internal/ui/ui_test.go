package ui

import (
	"bytes"
	"image/color"
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/colorprofile"
	"github.com/charmbracelet/x/ansi"
)

func TestGrowthFramesKeepBannerDimensionsAndEndAtStaticBanner(t *testing.T) {
	styles := &Styles{profile: colorprofile.TrueColor, unicode: true}
	growth := NewGrowth()
	previousSproutPixels := 0
	for frame := 0; frame <= animationFrameLimit; frame++ {
		banner := growth.Banner(styles)
		lines := strings.Split(strings.TrimSuffix(banner, "\n"), "\n")
		if len(lines) != markHeight/2 {
			t.Fatalf("frame %d has %d lines, want %d", frame, len(lines), markHeight/2)
		}
		for row, line := range lines {
			if width := lipgloss.Width(line); width != bannerWidth {
				t.Fatalf("frame %d row %d has width %d, want %d", frame, row+1, width, bannerWidth)
			}
		}
		if pixels := growth.Scene().SproutPixels; pixels < previousSproutPixels {
			t.Fatalf("frame %d has %d sprout pixels, previous frame had %d", frame, pixels, previousSproutPixels)
		} else {
			previousSproutPixels = pixels
		}
		if frame < animationFrameLimit {
			growth.Step()
		}
	}
	if got, want := growth.Banner(styles), styles.Banner(); got != want {
		t.Fatal("animation's final frame differs from the static banner")
	}
}

func TestAnimationCompletesAtFrameLimitAndSkipFinishes(t *testing.T) {
	growth := NewGrowth()
	for frame := 1; frame < animationFrameLimit; frame++ {
		if growth.Step() {
			t.Fatalf("animation completed early at frame %d", frame)
		}
	}
	if !growth.Step() {
		t.Fatal("animation did not complete at its frame limit")
	}
	if growth.FrameNumber() != animationFrameLimit {
		t.Fatalf("final frame = %d, want %d", growth.FrameNumber(), animationFrameLimit)
	}

	growth = NewGrowth()
	growth.Finish()
	if growth.FrameNumber() != animationFrameLimit {
		t.Fatalf("skip stopped at frame %d, want %d", growth.FrameNumber(), animationFrameLimit)
	}
}

func TestKeyPressSkipsToFinalFrame(t *testing.T) {
	styles := &Styles{profile: colorprofile.NoTTY, unicode: false}
	model := &growthModel{growth: NewGrowth(), styles: styles}
	_, command := model.Update(tea.KeyPressMsg{})
	if command == nil {
		t.Fatal("key press did not request the animation to quit")
	}
	if got, want := model.growth.Banner(styles), styles.Banner(); got != want {
		t.Fatal("key press did not skip to the static banner")
	}
}

func TestASCIIAndMonochromeBannerAreSevenBitAndAligned(t *testing.T) {
	styles := &Styles{profile: colorprofile.NoTTY, unicode: false}
	banner := styles.Banner()
	lines := strings.Split(strings.TrimSuffix(banner, "\n"), "\n")
	for row, line := range lines {
		if width := lipgloss.Width(line); width != bannerWidth {
			t.Errorf("row %d has width %d, want %d", row+1, width, bannerWidth)
		}
		for _, character := range line {
			if character < 0x20 || character > 0x7e {
				t.Errorf("row %d contains non-ASCII character %q", row+1, character)
			}
		}
	}
	for _, character := range "#:.o*|/" {
		if !strings.ContainsRune(banner, character) {
			t.Errorf("monochrome banner does not use layer glyph %q", character)
		}
	}
}

func TestSpritesAreRectangularAndUseKnownPixels(t *testing.T) {
	truecolor := &Styles{profile: colorprofile.TrueColor, unicode: true}
	sixteen := &Styles{profile: colorprofile.ANSI, unicode: true}
	sprites := map[string]sprite{
		"soil":        soilSprite,
		"closed seed": closedSeedSprite,
		"open seed":   openSeedSprite,
		"sprout":      sproutSprite,
	}
	for name, s := range sprites {
		if s.top < 0 || s.top+len(s.rows) > markHeight {
			t.Errorf("%s occupies rows %d..%d, outside the %d-row mark", name, s.top, s.top+len(s.rows)-1, markHeight)
		}
		for row, pixels := range s.rows {
			if len(pixels) != markWidth {
				t.Errorf("%s row %d is %d pixels wide, want %d", name, row, len(pixels), markWidth)
			}
			for _, pixel := range pixels {
				if pixel == '.' {
					continue
				}
				if truecolor.colorFor(pixel) == "" || sixteen.colorFor(pixel) == "" {
					t.Errorf("%s row %d uses pixel %q, which has no color", name, row, pixel)
				}
				if asciiPixelColor(pixel) == ' ' {
					t.Errorf("%s row %d uses pixel %q, which has no ASCII glyph", name, row, pixel)
				}
			}
		}
	}
}

func TestMaterialsStayDistinctOnLimitedPalettes(t *testing.T) {
	materials := []string{"dmh", "ceti", "ykg", "slfvn"}
	for _, profile := range []colorprofile.Profile{colorprofile.ANSI256, colorprofile.ANSI} {
		styles := &Styles{profile: profile, unicode: true}
		owners := map[color.Color]int{}
		for material, pixels := range materials {
			for _, pixel := range pixels {
				converted := profile.Convert(lipgloss.Color(styles.colorFor(pixel)))
				if owner, taken := owners[converted]; taken && owner != material {
					t.Errorf("%v renders %q like a pixel of %q", profile, pixel, materials[owner])
				}
				owners[converted] = material
			}
		}
	}
}

func TestWordmarkUsesTerminalForeground(t *testing.T) {
	styles := &Styles{profile: colorprofile.TrueColor, unicode: true}
	for pair, want := range map[[2]rune]string{{'w', 'w'}: "█", {'w', '.'}: "▀", {'.', 'w'}: "▄"} {
		if got := styles.renderPixelPair(pair[0], pair[1]); got != want {
			t.Errorf("wordmark pixels %q over %q render as %q, want uncolored %q", pair[0], pair[1], got, want)
		}
	}
	for pair, block := range map[[2]rune]string{{'a', 'a'}: "█", {'a', '.'}: "▀", {'.', 'a'}: "▄"} {
		got := styles.renderPixelPair(pair[0], pair[1])
		if !strings.Contains(got, block) || !strings.Contains(got, "38;2;43;154;135") {
			t.Errorf("emphasized wordmark pixels %q over %q render as %q, want %q in the accent color", pair[0], pair[1], got, block)
		}
	}
	terminal := &Styles{terminal: true, profile: colorprofile.TrueColor, unicode: true}
	if got := terminal.Command("build"); strings.Contains(got, "38;2") {
		t.Errorf("command text sets a fixed foreground color: %q", got)
	}
}

func TestWordmarkSpellsTheFullNameWithEmphasis(t *testing.T) {
	styles := &Styles{profile: colorprofile.NoTTY, unicode: false}
	want := []string{
		"######  ######  ######  ::::::  ::::::   ::::",
		"  ##    ##      ##      ::        ::    ::  ::",
		"  ##    ####    ####    ::::::    ::    ::::::",
		"  ##    ##      ##          ::    ::    ::  ::",
		"  ##    ######  ######  ::::::    ::    ::  ::",
	}
	for name, banner := range map[string]string{"static banner": styles.Banner(), "first animation frame": NewGrowth().Banner(styles)} {
		lines := strings.Split(banner, "\n")
		for row, expected := range want {
			if got := strings.TrimRight(lines[wordmarkTop/2+row][textOffset:], " "); got != expected {
				t.Errorf("%s wordmark row %d = %q, want %q", name, row+1, got, expected)
			}
		}
		if got := strings.TrimRight(lines[taglineRow][textOffset:], " "); got != tagline {
			t.Errorf("%s tagline = %q, want %q", name, got, tagline)
		}
	}
}

func TestEveryWordmarkLetterIsDrawnInsideTheBanner(t *testing.T) {
	canvas := newPixelCanvas(artWidth, markHeight)
	drawWordmark(canvas)
	for index, letter := range wordmarkText {
		want := 0
		for _, row := range wordmarkGlyphs[letter] {
			want += strings.Count(row, "#")
		}
		pixel := 'w'
		if index < wordmarkAccent {
			pixel = 'a'
		}
		left := textOffset + index*(glyphWidth+glyphGap)
		got := 0
		for y := wordmarkTop; y < wordmarkTop+glyphHeight; y++ {
			for x := left; x < left+glyphWidth; x++ {
				if canvas.get(x, y) == pixel {
					got++
				}
			}
		}
		if want == 0 || got != want {
			t.Errorf("letter %d (%q) has %d of %d pixels on the canvas", index+1, letter, got, want)
		}
	}
	if wordmarkText[:wordmarkAccent] != "TEE" {
		t.Errorf("emphasized part of the wordmark is %q, want TEE", wordmarkText[:wordmarkAccent])
	}
	if bannerWidth > 80 {
		t.Errorf("banner is %d columns wide and does not fit a standard 80-column terminal", bannerWidth)
	}
	if wordmarkTop%2 != 0 || wordmarkTop+glyphHeight > taglineRow*2 {
		t.Errorf("wordmark rows %d..%d are not aligned to text rows above the tagline", wordmarkTop, wordmarkTop+glyphHeight-1)
	}
}

func TestWordmarkGlyphsHaveBoldStrokes(t *testing.T) {
	for _, letter := range wordmarkText {
		glyph := wordmarkGlyphs[letter]
		if len(glyph) != glyphHeight {
			t.Fatalf("glyph %q has %d rows, want %d", letter, len(glyph), glyphHeight)
		}
		for y, row := range glyph {
			if len(row) != glyphWidth {
				t.Fatalf("glyph %q row %d is %d pixels wide, want %d", letter, y, len(row), glyphWidth)
			}
			for _, stroke := range strings.Fields(strings.ReplaceAll(row, ".", " ")) {
				if len(stroke) < 2 {
					t.Errorf("glyph %q row %d has a horizontal stroke only %d pixel wide", letter, y, len(stroke))
				}
			}
		}
		for x := 0; x < glyphWidth; x++ {
			stroke := 0
			for y := 0; y <= glyphHeight; y++ {
				if y < glyphHeight && glyph[y][x] == '#' {
					stroke++
					continue
				}
				if stroke == 1 {
					t.Errorf("glyph %q column %d has a vertical stroke only 1 pixel tall above row %d", letter, x, y)
				}
				stroke = 0
			}
		}
	}
}

func TestSeedOpensWithinOneSilhouette(t *testing.T) {
	if closedSeedSprite.top != openSeedSprite.top || len(closedSeedSprite.rows) != len(openSeedSprite.rows) {
		t.Fatal("closed and open seed sprites cover different rows")
	}
	isKernel := func(pixel rune) bool { return pixel == 'y' || pixel == 'k' || pixel == 'g' }
	for row, pixels := range openSeedSprite.rows {
		for x, pixel := range pixels {
			closed := rune(closedSeedSprite.rows[row][x])
			if (pixel == '.') != (closed == '.') {
				t.Fatalf("seed silhouette changes at (%d,%d) when it opens", x, openSeedSprite.top+row)
			}
			if isKernel(closed) {
				t.Fatalf("closed seed shows its kernel at (%d,%d)", x, openSeedSprite.top+row)
			}
		}
	}
	count := func(split float64, glow bool, match func(rune) bool) int {
		canvas := newPixelCanvas(markWidth, markHeight)
		drawSeed(canvas, 0, split, glow)
		total := 0
		for _, row := range canvas {
			for _, pixel := range row {
				if match(pixel) {
					total++
				}
			}
		}
		return total
	}
	closedKernel, halfKernel, openKernel := count(0, false, isKernel), count(0.5, false, isKernel), count(1, false, isKernel)
	if closedKernel != 0 || halfKernel == 0 || halfKernel >= openKernel {
		t.Fatalf("kernel pixels at split 0, 0.5 and 1 = %d, %d, %d; want a gradual reveal", closedKernel, halfKernel, openKernel)
	}
	isLight := func(pixel rune) bool { return pixel == 'g' }
	if plain, glowing := count(1, false, isLight), count(1, true, isLight); glowing <= plain {
		t.Fatalf("glow shows %d light kernel pixels, the resting kernel has %d", glowing, plain)
	}
	if seedSoil := soilSprite.get(markWidth/2, openSeedSprite.top+len(openSeedSprite.rows)); seedSoil == '.' {
		t.Fatal("seed does not rest on the soil")
	}
}

func TestGrowthOrderCoversSproutFromTheKernel(t *testing.T) {
	pixels := 0
	for _, row := range sproutSprite.rows {
		pixels += len(row) - strings.Count(row, ".")
	}
	seen := map[[2]int]bool{}
	for _, pixel := range sproutPath {
		position := [2]int{pixel.x, pixel.y}
		if seen[position] {
			t.Errorf("sprout growth visits (%d,%d) twice", pixel.x, pixel.y)
		}
		seen[position] = true
		if sproutSprite.get(pixel.x, pixel.y) != pixel.color {
			t.Errorf("sprout growth draws %q at (%d,%d), the sprite has %q", pixel.color, pixel.x, pixel.y, sproutSprite.get(pixel.x, pixel.y))
		}
	}
	if len(sproutPath) != pixels {
		t.Errorf("sprout growth covers %d of %d pixels", len(sproutPath), pixels)
	}
	base := sproutPath[0]
	if base.color != 'v' {
		t.Fatalf("sprout starts with %q at (%d,%d), want the stem", base.color, base.x, base.y)
	}
	if pixel := openSeedSprite.get(base.x, base.y); pixel != 'y' && pixel != 'k' && pixel != 'g' {
		t.Fatalf("sprout starts at (%d,%d) on %q, want the kernel", base.x, base.y, pixel)
	}
}

func TestFinalMarkShowsSeedlingSeedAndSoil(t *testing.T) {
	canvas := newPixelCanvas(markWidth, markHeight)
	drawMark(canvas, finalFrame())
	counts := map[rune]int{}
	stemX := sproutPath[0].x
	leftLeaf, rightLeaf := 0, 0
	sproutMinX, sproutMaxX, sproutMinY := markWidth, -1, markHeight
	for y, row := range canvas {
		for x, pixel := range row {
			counts[pixel]++
			switch pixel {
			case 'f', 'l', 's', 'v':
				sproutMinX, sproutMaxX, sproutMinY = min(sproutMinX, x), max(sproutMaxX, x), min(sproutMinY, y)
				if x < stemX {
					leftLeaf++
				} else if x > stemX {
					rightLeaf++
				}
			}
		}
	}
	for name, pixels := range map[string]string{"soil": "dmh", "seed coat": "cet", "lining": "n", "kernel": "ykg", "stem": "v", "leaves": "fls"} {
		total := 0
		for _, pixel := range pixels {
			total += counts[pixel]
		}
		if total == 0 {
			t.Errorf("final mark has no %s pixels", name)
		}
	}
	if leftLeaf < 10 || rightLeaf < 10 {
		t.Fatalf("leaves have %d pixels left and %d right of the stem, want two filled leaves", leftLeaf, rightLeaf)
	}
	for y := openSeedSprite.top + len(openSeedSprite.rows); y < markHeight; y++ {
		for x, pixel := range canvas[y] {
			if pixel != '.' && !strings.ContainsRune("dmh", pixel) {
				t.Errorf("final mark draws %q at (%d,%d) below the seed, where only soil belongs", pixel, x, y)
			}
		}
	}
	seedWidth, seedPixels := 0, 0
	for _, row := range openSeedSprite.rows {
		width := len(row) - strings.Count(row, ".")
		seedWidth = max(seedWidth, width)
		seedPixels += width
	}
	if sproutMaxX-sproutMinX+1 <= seedWidth {
		t.Fatalf("seedling spans %d columns, the seed %d; the leaves should reach past the seed", sproutMaxX-sproutMinX+1, seedWidth)
	}
	if rise := openSeedSprite.top - sproutMinY; rise*2 < len(openSeedSprite.rows) {
		t.Fatalf("seedling rises %d rows above a %d-row seed, less than half its height", rise, len(openSeedSprite.rows))
	}
	if len(sproutPath)*2 < seedPixels {
		t.Fatalf("seedling has %d pixels, less than half the seed's %d", len(sproutPath), seedPixels)
	}
}

func TestASCIIColorProfileKeepsVisibleMonochromeMark(t *testing.T) {
	styles := &Styles{profile: colorprofile.Ascii, unicode: true}
	banner := styles.Banner()
	if strings.Contains(banner, "\x1b[") {
		t.Fatalf("ASCII profile banner contains ANSI escapes: %q", banner)
	}
	mark := strings.Join(strings.Split(strings.TrimSuffix(banner, "\n"), "\n")[:markHeight/2], "\n")
	if strings.TrimSpace(mark) == "" {
		t.Fatal("ASCII profile rendered an empty seed mark")
	}
	if !strings.ContainsAny(mark, "#+o*|") {
		t.Fatalf("ASCII profile did not use layer glyphs: %q", mark)
	}
}

func TestCompactBannerFitsNarrowTerminal(t *testing.T) {
	styles := &Styles{terminal: true, profile: colorprofile.NoTTY, unicode: false, width: 18}
	lines := strings.Split(strings.TrimSuffix(styles.Banner(), "\n"), "\n")
	for row, line := range lines {
		if width := lipgloss.Width(line); width > styles.width {
			t.Errorf("compact row %d has width %d, terminal width is %d", row+1, width, styles.width)
		}
	}
	if !strings.Contains(strings.Join(lines, "\n"), "TEESTA") {
		t.Fatal("compact banner does not include the wordmark")
	}
	colored := &Styles{terminal: true, profile: colorprofile.TrueColor, unicode: true}
	if got := colored.Wordmark(); !strings.Contains(got, "38;2;43;154;135") || ansi.Strip(got) != "TEESTA" {
		t.Fatalf("colored wordmark = %q, want TEESTA with TEE in the accent color", got)
	}
}

func TestUTF8LocaleDetectionAndASCIIOverride(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_CTYPE", "")
	t.Setenv("LANG", "C.UTF-8")
	t.Setenv("TEESTA_ASCII", "")
	if !supportsUTF8Locale() {
		t.Fatal("UTF-8 locale was not detected")
	}
	t.Setenv("LANG", "C")
	if supportsUTF8Locale() {
		t.Fatal("non-UTF-8 locale was detected as UTF-8")
	}
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("TEESTA_ASCII", "1")
	if New(&bytes.Buffer{}).unicode {
		t.Fatal("TEESTA_ASCII did not force ASCII rendering")
	}
}

func TestSeedBulletHasASCIIFallback(t *testing.T) {
	if got := (&Styles{unicode: true}).seedBullet(); got != "●" {
		t.Fatalf("Unicode seed bullet = %q, want ●", got)
	}
	if got := (&Styles{unicode: false}).seedBullet(); got != "*" {
		t.Fatalf("ASCII seed bullet = %q, want *", got)
	}
}

func TestKernelGlowPulsesAndResets(t *testing.T) {
	growth := NewGrowth()
	glowed := false
	for i := 0; i < 60; i++ {
		growth.Step()
		if growth.Scene().KernelGlow {
			glowed = true
		}
	}
	if !glowed {
		t.Fatal("kernel did not glow during growth")
	}
	growth.Finish()
	if growth.Scene().KernelGlow {
		t.Fatal("finished animation retained the kernel glow")
	}
}

func TestSeedDropBouncesAndSettlesBeforeGrowth(t *testing.T) {
	growth := NewGrowth()
	bounced := false
	for i := 0; i < 32; i++ {
		growth.Step()
		if growth.dropPosition > 0 {
			bounced = true
		}
	}
	if !bounced {
		t.Fatal("seed drop did not bounce past its resting position")
	}
	if offset := growth.Scene().DropOffset; offset < -1 || offset > 1 {
		t.Fatalf("seed had not settled by frame 32: offset %d", offset)
	}
}

func TestAnimationOptOutEnvironment(t *testing.T) {
	for _, key := range []string{"TERM", "CI", "TEESTA_NO_ANIMATION"} {
		t.Run(key, func(t *testing.T) {
			t.Setenv("TERM", "xterm-256color")
			t.Setenv("CI", "")
			t.Setenv("TEESTA_NO_ANIMATION", "")
			value := "disabled"
			if key == "TERM" {
				value = "dumb"
			}
			t.Setenv(key, value)
			if !animationDisabled() {
				t.Errorf("%s did not opt out of animation", key)
			}
		})
	}
}

func TestNonTerminalStylesStayPlain(t *testing.T) {
	styles := New(&bytes.Buffer{})
	if got := styles.Success("ready"); got != "ready" {
		t.Fatalf("non-terminal success output = %q", got)
	}
	if got := styles.Target("tdx"); got != "tdx" {
		t.Fatalf("non-terminal target output = %q", got)
	}
	if got := styles.Banner(); strings.Contains(got, "\x1b[") {
		t.Fatalf("non-terminal banner contains ANSI escapes: %q", got)
	}
}

func TestShowIntroWritesOnlyTheTextToNonTerminal(t *testing.T) {
	var output bytes.Buffer
	if err := ShowIntro(&output, strings.NewReader(""), "Usage: teesta\n"); err != nil {
		t.Fatal(err)
	}
	if output.String() != "Usage: teesta\n" {
		t.Fatalf("non-terminal intro wrote %q, want only the text", output.String())
	}
}

func TestAnimationViewShowsTextBelowTheBannerFromTheFirstFrame(t *testing.T) {
	styles := &Styles{profile: colorprofile.NoTTY, unicode: false}
	model := &growthModel{growth: NewGrowth(), styles: styles, text: "Usage: teesta\n"}
	if got, want := model.View().Content, NewGrowth().Banner(styles)+"Usage: teesta\n"; got != want {
		t.Fatalf("first animation view = %q, want the first banner frame followed by the text", got)
	}
	model.growth.Finish()
	if got, want := model.View().Content, styles.Banner()+"Usage: teesta\n"; got != want {
		t.Fatalf("final animation view = %q, want the static banner followed by the text", got)
	}
}

func TestIntroTextIsWrappedAndCappedToTheTerminal(t *testing.T) {
	text := "aaaaaaaaaabbbbb\nshort\ncccccccccccccccccccccccccc\n"
	for _, test := range []struct {
		rows          int
		visible, rest string
	}{
		{10, "aaaaaaaaaa\nbbbbb\nshort\ncccccccccc\ncccccccccc\ncccccc\n", ""},
		{3, "aaaaaaaaaa\nbbbbb\nshort\n", "cccccccccccccccccccccccccc\n"},
		{2, "aaaaaaaaaa\nbbbbb\n", "short\ncccccccccccccccccccccccccc\n"},
		{1, "", text},
		{0, "", text},
		{-3, "", text},
	} {
		visible, rest := splitIntroText(text, 10, test.rows)
		if visible != test.visible || rest != test.rest {
			t.Errorf("%d rows: visible %q and rest %q, want %q and %q", test.rows, visible, rest, test.visible, test.rest)
		}
		if rows := strings.Count(visible, "\n"); rows > max(test.rows, 0) {
			t.Errorf("%d rows: visible text occupies %d rows", test.rows, rows)
		}
		for _, row := range strings.Split(strings.TrimSuffix(visible, "\n"), "\n") {
			if width := lipgloss.Width(row); width > 10 {
				t.Errorf("%d rows: visible row %q is %d columns wide", test.rows, row, width)
			}
		}
		if got, want := strings.ReplaceAll(visible+rest, "\n", ""), strings.ReplaceAll(text, "\n", ""); got != want {
			t.Errorf("%d rows: text changed to %q", test.rows, got)
		}
	}
	styled := "\x1b[1mUsage:\x1b[m abcd\n"
	if visible, rest := splitIntroText(styled, 11, 1); visible != styled || rest != "" {
		t.Errorf("styled line of 11 columns split into %q and %q at width 11", visible, rest)
	}
	if visible, rest := splitIntroText(text, 0, 5); visible != "" || rest != text {
		t.Errorf("unknown terminal width kept %q in the animation view", visible)
	}
}

func TestAnimationNeedsRoomForTheWholeBanner(t *testing.T) {
	bannerRows := markHeight / 2
	for _, test := range []struct {
		width, height int
		want          bool
	}{
		{bannerWidth, bannerRows + 1, true},
		{120, 50, true},
		{bannerWidth - 1, 50, false},
		{120, bannerRows, false},
		{120, 10, false},
		{0, 0, false},
	} {
		if got := fitsAnimation(test.width, test.height); got != test.want {
			t.Errorf("animation in a %dx%d terminal = %v, want %v", test.width, test.height, got, test.want)
		}
	}
}

func TestCharacterDeviceWithoutTerminalIsNotTTY(t *testing.T) {
	device, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := device.Close(); err != nil {
			t.Errorf("close /dev/null: %v", err)
		}
	}()
	if IsTerminal(device) {
		t.Fatal("/dev/null was classified as a terminal")
	}
	if ShouldAnimate(device, device) {
		t.Fatal("animation was enabled for /dev/null")
	}
}

func TestIconNeedsATerminalThatDrawsEmoji(t *testing.T) {
	if got := Terminal().Icon("🔏"); got != "🔏 " {
		t.Errorf("Icon on a colour terminal = %q", got)
	}
	if got := Terminal().Icon("⌨"); got != "⌨  " {
		t.Errorf("Icon of a character that is one column wide = %q", got)
	}
	if got := Terminal().Icon(""); got != "" {
		t.Errorf("Icon without an emoji = %q", got)
	}
	if got := (&Styles{terminal: true, profile: colorprofile.TrueColor, unicode: true}).Icon("🔏"); got != "" {
		t.Errorf("Icon on a terminal without emoji = %q", got)
	}
	for name, styles := range map[string]*Styles{
		"not a terminal": {profile: colorprofile.NoTTY, unicode: true},
		"ASCII locale":   {terminal: true, profile: colorprofile.TrueColor},
		"no colour":      {terminal: true, profile: colorprofile.Ascii, unicode: true},
	} {
		if styles.drawsEmoji("xterm-256color") {
			t.Errorf("drawsEmoji with %s is true", name)
		}
	}
	terminal := &Styles{terminal: true, profile: colorprofile.ANSI256, unicode: true}
	for name, want := range map[string]bool{"xterm-256color": true, "linux": false, "dumb": false, "": false} {
		if got := terminal.drawsEmoji(name); got != want {
			t.Errorf("drawsEmoji(%q) = %v", name, got)
		}
	}
}
