# Scene: the startup intro.
#
# `teesta help` plays the seed animation next to the name, the tagline and the
# usage text. The render is 2160 pixels wide, twice the width of the content
# column of the site, which gives 101 columns. With 50 rows, the whole usage
# text fits below the mark. The poster is the last frame.

Output renders/intro.mp4
Output renders/intro.webm

Require teesta

Set Width 2160
Set Rows 50
Source lib/settings.tape

Source lib/setup.tape

Sleep 600ms
Type "teesta help"
Sleep 500ms
Enter
Sleep 5s
Screenshot renders/intro.png
Sleep 500ms
