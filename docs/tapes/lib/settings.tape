# Terminal settings that every scene shares. A scene sets its own size and
# then loads this file with `Source lib/settings.tape`. A scene that spans the
# content column of the site sets `Width 2160`; a smaller scene sets Columns.
#
# Font size 32 with letter spacing 1 and line height 0.95 gives a cell of
# 20 x 40 pixels. The pixel-art mark packs two pixels into each cell, so its
# pixels are exact 20 x 20 squares. The site shows the renders at half their
# pixel size, which keeps them sharp on high-density screens.

Set Shell bash
Set FontFamily "JetBrains Mono"
Set FontSize 32
Set LetterSpacing 1
Set LineHeight 0.95
Set Padding 48
Set CursorBlink false
Set TypingSpeed 70ms
Set Theme { "name": "TEESTA", "background": "#0f1716", "foreground": "#dde6e3", "cursor": "#58c2a9", "selection": "#17524f", "black": "#1c2826", "red": "#e5737d", "green": "#7fcf8a", "yellow": "#dfbc6a", "blue": "#6fa8dc", "magenta": "#c59bd6", "cyan": "#58c2a9", "white": "#c9d4d1", "brightBlack": "#5d706c", "brightRed": "#f0939b", "brightGreen": "#a3e0ab", "brightYellow": "#edd08f", "brightBlue": "#93c1ea", "brightMagenta": "#d9b8e6", "brightCyan": "#84d6c2", "brightWhite": "#f2f7f5" }

# The CLI draws the block-character mark in a UTF-8 locale only, and uses the
# colours of the logo when the terminal announces 24-bit colour.
Env LANG "C.UTF-8"
Env COLORTERM "truecolor"
