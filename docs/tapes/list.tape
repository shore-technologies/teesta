# Scene: the built-in targets.
#
# `teesta list` prints every target and, for a target that has them, its
# profiles. The terminal is sized to that output: the longest line has 82
# columns, and the command line, seven targets and the next prompt take nine
# rows.

Require teesta

Set Columns 86
Set Rows 10
Source lib/settings.tape
Set TypingSpeed 5ms

Source lib/setup.tape

Type "teesta list"
Enter
Sleep 1s
Screenshot renders/list.png
Sleep 200ms
