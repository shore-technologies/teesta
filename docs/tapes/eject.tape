# Scene: ejecting the pipeline.
#
# `teesta eject` writes the pipeline that is embedded in the binary to
# teesta-pipeline/. `ls` then shows the exported tree and its families.

Require teesta

Set Width 2160
Set Rows 10
Source lib/settings.tape
Set TypingSpeed 5ms

Source lib/setup.tape

Type "teesta eject"
Enter
Sleep 1500ms
Type "ls teesta-pipeline teesta-pipeline/extensions"
Enter
Sleep 1s
Screenshot renders/eject.png
Sleep 200ms
