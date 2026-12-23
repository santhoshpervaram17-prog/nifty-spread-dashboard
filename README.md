# Nifty 50 Hedged Credit Spread & Delta-OI Dashboard (GitHub Pages)

Automated FYERS API v3 scanner + GitHub Actions 5-minute runner + mobile-first GitHub Pages dashboard.

## Quick Setup (5 Steps)

1. **Create a GitHub Repository** (public or private with Pages enabled) and upload all files in this folder, keeping `.github/workflows/nifty_scanner.yml` at that exact path.
2. **Add Repository Secrets** under **Settings -> Secrets and variables -> Actions**:
   - `FYERS_USER_ID` (e.g. `XY12345`)
   - `FYERS_TOTP_KEY` (Base32 TOTP secret from FYERS External 2FA)
   - `FYERS_PIN` (4-digit FYERS PIN)
   - `FYERS_CLIENT_ID` (e.g. `YOURAPPID-100`)
   - `FYERS_SECRET_KEY` (FYERS App Secret)
   - `FYERS_REDIRECT_URI` (e.g. `https://trade.fyers.in/api-login/redirect-uri/index.html`)
   - Optional: `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` for push alerts.
3. **Enable GitHub Pages**: Go to **Settings -> Pages**, set Source to **Deploy from a branch**, select `main` and `/ (root)`, and save.
4. **Test Immediately**: Go to **Actions -> Nifty 50 Spread & Delta-OI Scanner -> Run workflow** (you can test with `demo_mode = true` first, then `false` for live FYERS data).
5. **View Live**: Open `https://<your-username>.github.io/<your-repo>/` on desktop or mobile. The workflow refreshes `data.json` every 5 minutes during NSE hours (09:15–15:30 IST, Mon–Fri), and the page auto-polls every 60 seconds.
