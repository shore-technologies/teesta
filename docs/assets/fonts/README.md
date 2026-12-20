# Fonts

`Inter-Regular.ttf` and `Inter-Bold.ttf` are the font of the pictures that the build draws for shared links, see `../../src/social/render.mjs`. The pages of the site use the fonts of the reader's system and load neither file.

Inter is copyright of The Inter Project Authors and licensed under the SIL Open Font License 1.1, see `OFL.txt`.

The files are the Latin subset of Inter 400 and 700 from the npm package `@fontsource/inter` 5.3.2, `files/inter-latin-400-normal.woff` and `files/inter-latin-700-normal.woff`, unpacked from WOFF to TrueType without a change to their tables. They hold the characters of Basic Latin and Latin-1, a few punctuation marks and symbols beyond them, and no other script. The build fails on a title or a description with a character that they do not hold.

| File | SHA-256 of the WOFF file |
| --- | --- |
| `Inter-Regular.ttf` | `e20fa0b4fd2dd26e4d14b3ac3cc922509c3a63fa5e910e90c614544aa042dd45` |
| `Inter-Bold.ttf` | `7c5ed5655730de337704d3fc94628515cd7e3d8d32368871709bf56ac0397e7a` |
