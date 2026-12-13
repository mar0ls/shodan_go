# VHS tape for shodan_go demo GIF.
# Install vhs: https://github.com/charmbracelet/vhs
# Generate: vhs demo.tape  (produces demo.gif)
#
# Uses only the `internetdb` command, which needs no API key, so this
# tape can be re-recorded by anyone without exposing credentials.

Output demo.gif

Set Shell "bash"
Set FontSize 18
Set Width 1200
Set Height 650
Set Theme "Dracula"
Set Padding 20
Set TypingSpeed 40ms

Require shodan_go

Type "shodan_go --help"
Enter
Sleep 3s

Type "clear"
Enter
Sleep 500ms

Type "shodan_go internetdb 1.1.1.1"
Enter
Sleep 3s

Type "clear"
Enter
Sleep 500ms

Type "shodan_go internetdb 1.1.1.1 8.8.8.8 --format tsv --concurrency 2 | column -t"
Enter
Sleep 4s
