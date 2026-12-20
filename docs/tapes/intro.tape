# Scene: the startup intro.
#
# `teesta help` plays the seed animation next to the name, the tagline and the
# usage text. The terminal is sized to that output, which then fills about
# nine tenths of it in both directions: the mark and the name are 74 columns
# wide, and the command line, the mark, the usage text and the next prompt
# take 33 rows. The poster is the last frame.

Output renders/intro.mp4
Output renders/intro.webm

Require teesta

Set Columns 82
Set Rows 34
Source lib/settings.tape

Source lib/setup.tape

# The first frame, an empty terminal with its prompt. The site shows it, with
# a blinking cursor, in place of the recording until the recording plays.
Screenshot renders/intro-start.png

Sleep 600ms
Type "teesta help"
Sleep 500ms
Enter
Sleep 5s
Screenshot renders/intro.png
Sleep 500ms
