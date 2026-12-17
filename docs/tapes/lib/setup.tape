# Hidden setup that every scene runs before it starts to record: a short
# prompt, the project directory and a clear screen. Nothing that this file
# types appears in a render.

Hide
Type@1ms "PS1='\[\e[38;2;223;188;106m\]$\[\e[0m\] ' && cd ~/project && clear"
Enter
Sleep 500ms
Show
