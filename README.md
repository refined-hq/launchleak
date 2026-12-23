# Launch Leak Check — landing

Public landing page for **Launch Leak Check** (Refined HQ): a passive, non-destructive leak audit for AI-built apps.

- Live: https://refined-hq.github.io/launchleak/
- Free scanner (single file, Python 3.9+, standard library only, no account, no email): https://refined-hq.github.io/launchleak/scanner.py
  - Run: `python3 scanner.py https://your-app.com`
  - Offline self-test: `python3 scanner.py --self-test`
  - Source: https://github.com/refined-hq/launchleak/blob/main/scanner.py
- Note: the `#check` widget on the landing page is an illustrative static preview (fixed sample data, no network calls). The real check runs locally with `scanner.py`.
- Sample report: https://refined-hq.github.io/launchleak/sample_report.pdf
- Sample AI Bill Leak report: https://refined-hq.github.io/launchleak/sample_bill_report.pdf
- Checkout (Gumroad): https://refinedstudiokr.gumroad.com/l/launch-audit · https://refinedstudiokr.gumroad.com/l/audit-fix-pr · https://refinedstudiokr.gumroad.com/l/monitor · https://refinedstudiokr.gumroad.com/l/ai-bill-leak-audit · https://refinedstudiokr.gumroad.com/l/launch-safety-bundle
- Intake form (60-second, Google Forms): https://docs.google.com/forms/d/e/1FAIpQLSe2BoEzCmUtO0fmnjEe21ujFDM_jscGpLNO16aSi-znE1sinA/viewform
- Contact: refinedhq.official@gmail.com · https://refined-hq.github.io/contact/

Not a legal opinion or formal penetration test. Non-destructive passive check of publicly served headers & configuration only. Ownership verification required before any active Supabase/RLS check. AI Bill Leak Audit: not a legal opinion, financial guarantee, or formal penetration test. Non-destructive review of publicly served config or read-only files you explicitly provide.
