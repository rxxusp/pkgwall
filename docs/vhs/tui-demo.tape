# VHS Tape: pkgwall live interactive ratatui dashboard (real binary)
# Render from the repository root (after `cargo build --release --bin pkgwall`):
#   PATH="$PWD/target/release:$PATH" vhs docs/vhs/tui-demo.tape
# Outputs: docs/assets/tui-demo.gif

Output docs/assets/tui-demo.gif

Require pkgwall
Require python3
Require curl

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 1280
Set Height 640
Set Padding 16
Set Theme "Catppuccin Mocha"
Set TypingSpeed 25ms
Set Framerate 20

Hide
Type `PS1='\[\e[38;5;111m\]pkgwall\[\e[0m\] \[\e[38;5;214m\]$\[\e[0m\] '`
Enter
Type `docs/vhs/setup-tui-demo.sh /tmp/pkgwall-vhs-tui >/dev/null && clear`
Enter
Sleep 2s
Show

# Launch live ratatui dashboard connected to running pkgwall server
Type "pkgwall tui --url http://127.0.0.1:18181 --refresh-ms 400"
Enter
Sleep 3.5s

# Switch to Firewall & Audit log tab and scroll through events
Type "2"
Sleep 1.8s
Type "j"
Sleep 700ms
Type "j"
Sleep 700ms
Type "j"
Sleep 1.2s

# Switch to Ecosystems breakdown tab
Type "3"
Sleep 2.2s

# Return to Overview, refresh, and quit
Type "1"
Sleep 1.5s
Type "r"
Sleep 1s
Type "q"
Sleep 400ms

Hide
Type `for f in /tmp/pkgwall-vhs-tui/*.pid; do kill "$(cat "$f")" 2>/dev/null || true; done`
Enter
Sleep 300ms
Show
