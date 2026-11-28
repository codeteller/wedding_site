# Netlify password gate setup

The Edge Function protects every path on the site, including the invitation HTML, images, and video. Set the following values in Netlify before deploying:

1. Deploy this folder through a Git-connected Netlify site or the Netlify CLI so Netlify builds and publishes the Edge Function. A drag-and-drop static upload does not publish Edge Functions.
2. Open the site in Netlify and go to **Site configuration → Environment variables**.
3. Add `INVITE_PASSWORD` with the password you want to share with guests. Use a long, hard-to-guess passphrase.
4. Add `INVITE_SESSION_SECRET` with a random secret of at least 32 characters. Generate it with a password manager or a cryptographically secure generator.
5. Make both variables available to **Edge Functions** (if Netlify offers a scope selector), then trigger a new deploy.

Guests see the password screen first. A correct password opens the invitation and sets a signed, HttpOnly session cookie that expires after 12 hours. The password and signing secret stay in Netlify's environment settings and are never sent to the browser. Keep the password private and rotate it in Netlify when needed; redeploy after changing either value.

The gate continues to work when you connect your own domain to this Netlify site. Keep HTTPS enabled; the session cookie is marked Secure.
