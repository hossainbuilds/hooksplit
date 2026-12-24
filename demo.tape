# HookSplit 15-second terminal demo (VHS: https://github.com/charmbracelet/vhs)
# Run: vhs demo.tape

Output docs/screenshots/hooksplit-demo.gif

Require hooksplit

Set Shell "bash"
Set FontSize 15
Set Width 1200
Set Height 680
Set Theme "Catppuccin Mocha"
Set Padding 18
Set TypingSpeed 35ms

Type "# 1. Start HookSplit gateway (SQLite WAL) in background"
Enter
Type "hooksplit serve --db /tmp/hooksplit-demo.db >/tmp/hs.log 2>&1 & sleep 1"
Enter
Sleep 1.5s

Type "# 2. Register a verified Stripe endpoint (secret encrypted at rest)"
Enter
Type "export STRIPE_SEC='whsec_demo_secret_123'"
Enter
Type "hooksplit endpoint create --slug stripe-prod --provider stripe --target https://httpbin.org/status/500 --signing-secret-env STRIPE_SEC --db /tmp/hooksplit-demo.db"
Enter
Sleep 1.5s

Type "# 3. Simulate a signed Stripe webhook & inspect stored event"
Enter
Type "hooksplit trigger stripe:payment_intent.succeeded --to http://127.0.0.1:8787/in/stripe-prod --secret \"$STRIPE_SEC\" --override data.object.amount=14900"
Enter
Sleep 1.5s

Type "hooksplit events list --endpoint stripe-prod --db /tmp/hooksplit-demo.db"
Enter
Sleep 1.5s

Type "# 4. Replay safely to localhost without touching production state"
Enter
Type "EVT_ID=$(hooksplit events list --endpoint stripe-prod --limit 1 --db /tmp/hooksplit-demo.db | awk '{print $1}')"
Enter
Type "hooksplit replay \"$EVT_ID\" --to-local http://127.0.0.1:8787/healthz --db /tmp/hooksplit-demo.db"
Enter
Sleep 2s

Type "# 5. Live-tap & MCP server ready for Claude Desktop / Cursor / Codex"
Enter
Type "hooksplit tap --help | head -n 4"
Enter
Sleep 1.5s
Type "hooksplit mcp --help | head -n 4"
Enter
Sleep 2s
