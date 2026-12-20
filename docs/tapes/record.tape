# Scene: the record of a build.
#
# The scene reads the record files of a real `tdx` build with standard tools.
# The files are the fixture in fixtures/tdx/, which render.sh copies to
# output/tdx/ in the project directory; fixtures/README.md states where they
# come from. The scene does not run a build.

Set Width 2160
Set Rows 35
Source lib/settings.tape
Set TypingSpeed 5ms

Source lib/setup.tape

Type "cat output/tdx/SHA256SUMS"
Enter
Sleep 500ms
Type "head -n 12 output/tdx/measurements.json"
Enter
Sleep 500ms
Type `grep -B 3 -A 2 '"name": "kernel"' output/tdx/manifest.json`
Enter
Sleep 1s
Screenshot renders/record.png
Sleep 200ms
