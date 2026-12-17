# Scene: the built-in targets.
#
# `teesta list` prints every target with its family.

Require teesta

Set Columns 46
Set Rows 10
Source lib/settings.tape
Set TypingSpeed 5ms

Source lib/setup.tape

Type "teesta list"
Enter
Sleep 1s
Screenshot renders/list.png
Sleep 200ms
