# VHS Tape: pkgwall supply-chain firewall & SARIF demo (real binary)
# Render from the repository root (after `cargo build --release --bin pkgwall`):
#   PATH="$PWD/target/release:$PATH" vhs docs/vhs/firewall-demo.tape
# Outputs: docs/assets/demo.gif

Output docs/assets/demo.gif

Require pkgwall
Require jq

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 14
Set Width 1280
Set Height 640
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 22ms
Set Framerate 20

Hide
Type `PS1='\[\e[38;5;111m\]pkgwall-demo\[\e[0m\] \[\e[38;5;214m\]$\[\e[0m\] '`
Enter
Type `DEMO_DIR="$(docs/vhs/setup-demo.sh)" && cd "$DEMO_DIR"`
Enter
Type `RECENT_TS="$(python3 -c 'import datetime; print((datetime.datetime.now(datetime.timezone.utc)-datetime.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"`
Enter
Type `clear`
Enter
Sleep 800ms
Show

# 1. Zero-config init + offline OpenSSF malicious-packages advisory sync
Type "pkgwall init --force && cp demo-policy.toml policy.toml"
Enter
Sleep 1.2s

Type "pkgwall feed sync --offline-bundle openssf-malicious.json"
Enter
Sleep 1.2s

# 2. Block known malicious npm package (OpenSSF MAL-2026-4201) + emit SARIF 2.1.0
Type "pkgwall policy check --ecosystem npm --package event-stream-evil --version 4.0.1 --sarif report.sarif"
Enter
Sleep 2s

# 3. Hold 2-hour-old PyPI release in 72h quarantine cooldown
Type `pkgwall policy check --ecosystem pypi --package urllib3 --version 2.5.0 --published-at "$RECENT_TS"`
Enter
Sleep 2s

# 4. Allow mature MIT-licensed Cargo crate
Type "pkgwall policy check --ecosystem cargo --package serde --version 1.0.219 --published-at 2025-01-15T00:00:00Z --license MIT"
Enter
Sleep 1.8s

# 5. Inspect generated SARIF 2.1.0 finding for CI code scanning
Type `jq '.runs[0].results[0] | {ruleId, level, message: .message.text}' report.sarif`
Enter
Sleep 3s
