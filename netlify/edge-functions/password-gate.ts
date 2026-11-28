declare const Netlify: {
  env: {
    get(name: string): string | undefined;
  };
};

const PASSWORD_ENV = "INVITE_PASSWORD";
const SESSION_SECRET_ENV = "INVITE_SESSION_SECRET";
const SESSION_COOKIE = "invite_session";
const SESSION_TTL_SECONDS = 12 * 60 * 60;
const UNLOCK_PATH = "/_invite/unlock";
const encoder = new TextEncoder();

const gatePage = (message = "") => new Response(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="color-scheme" content="light">
  <title>Invitation | Password required</title>
  <style>
    :root { color-scheme: light; font-family: Georgia, serif; color: #3c362b; background: #e9dfcd; }
    * { box-sizing: border-box; }
    body { min-height: 100vh; margin: 0; padding: 24px; display: grid; place-items: center;
      background: radial-gradient(130% 90% at 50% 10%, #f3ead8 0%, #e7dcc8 55%, #d8c9ad 100%); }
    main { width: min(100%, 390px); padding: 44px 32px; text-align: center; border: 1px solid #bf9f64;
      border-radius: 12px; background: rgba(243, 235, 218, .94); box-shadow: 0 24px 60px #5a462533; }
    .ornament { color: #bf9f64; font-size: 24px; }
    h1 { margin: 8px 0; font-weight: 400; font-size: clamp(27px, 7vw, 36px); }
    p { color: #6c6350; line-height: 1.5; }
    label { display: block; margin: 28px 0 8px; text-align: left; color: #6c6350; font-size: 14px; }
    input { width: 100%; min-height: 48px; padding: 10px 13px; border: 1px solid #b9a47f; border-radius: 6px;
      background: #fffdf8; color: #3c362b; font: inherit; }
    input:focus-visible, button:focus-visible { outline: 2px solid #8d7040; outline-offset: 3px; }
    button { width: 100%; min-height: 48px; margin-top: 16px; border: 0; border-radius: 6px;
      background: #6a5744; color: #fffaf0; font: inherit; cursor: pointer; }
    .error { min-height: 1.5em; margin: 14px 0 0; color: #8b342c; }
  </style>
</head>
<body>
  <main>
    <div class="ornament" aria-hidden="true">✧</div>
    <h1>You’re invited</h1>
    <p>Enter the password to open your invitation.</p>
    <form method="post" action="${UNLOCK_PATH}" autocomplete="on">
      <label for="password">Invitation password</label>
      <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
      <button type="submit">Open invitation</button>
      <p class="error" role="alert">${message}</p>
    </form>
  </main>
</body>
</html>`, {
  status: message ? 401 : 200,
  headers: {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store, private",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
  },
});

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(value: string): Uint8Array | null {
  try {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
    return Uint8Array.from(binary, (char) => char.charCodeAt(0));
  } catch {
    return null;
  }
}

async function importSigningKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

async function makeSession(expiresAt: number, secret: string): Promise<string> {
  const key = await importSigningKey(secret);
  const payload = `invite-session:${expiresAt}`;
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload)));
  return `${expiresAt}.${toBase64Url(signature)}`;
}

async function hasValidSession(request: Request, secret: string): Promise<boolean> {
  const cookieHeader = request.headers.get("cookie") ?? "";
  const cookie = cookieHeader.split(";").map((part) => part.trim()).find((part) => part.startsWith(`${SESSION_COOKIE}=`));
  if (!cookie) return false;

  const [expiryText, signatureText] = cookie.slice(SESSION_COOKIE.length + 1).split(".");
  const expiresAt = Number(expiryText);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt > now + SESSION_TTL_SECONDS + 60 || !signatureText) return false;

  const signature = fromBase64Url(signatureText);
  if (!signature) return false;
  const key = await importSigningKey(secret);
  return crypto.subtle.verify("HMAC", key, signature, encoder.encode(`invite-session:${expiresAt}`));
}

async function passwordsMatch(candidate: string, expected: string): Promise<boolean> {
  const [candidateHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(candidate)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  const a = new Uint8Array(candidateHash);
  const b = new Uint8Array(expectedHash);
  let difference = 0;
  for (let i = 0; i < a.length; i++) difference |= a[i] ^ b[i];
  return difference === 0;
}

function unavailable(): Response {
  return new Response("Invitation access is not configured. Please contact the host.", {
    status: 503,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
  });
}

export default async (request: Request, context: { next: () => Promise<Response> }): Promise<Response> => {
  const password = Netlify.env.get(PASSWORD_ENV);
  const sessionSecret = Netlify.env.get(SESSION_SECRET_ENV);
  if (!password || !sessionSecret || sessionSecret.length < 32) return unavailable();

  const url = new URL(request.url);
  if (url.pathname === UNLOCK_PATH && request.method === "POST") {
    const contentLength = Number(request.headers.get("content-length") ?? "0");
    if (contentLength > 4096) return new Response("Request too large", { status: 413 });
    const formBody = await request.text();
    if (encoder.encode(formBody).byteLength > 4096) return new Response("Request too large", { status: 413 });
    const candidate = new URLSearchParams(formBody).get("password") ?? "";

    if (!(await passwordsMatch(candidate, password))) return gatePage("That password didn’t match. Please try again.");

    const expiresAt = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS;
    const session = await makeSession(expiresAt, sessionSecret);
    return new Response(null, {
      status: 303,
      headers: {
        "Location": "/",
        "Cache-Control": "no-store, private",
        "Set-Cookie": `${SESSION_COOKIE}=${session}; Path=/; Max-Age=${SESSION_TTL_SECONDS}; HttpOnly; Secure; SameSite=Strict`,
        "Referrer-Policy": "no-referrer",
      },
    });
  }

  if (await hasValidSession(request, sessionSecret)) {
    const response = await context.next();
    const headers = new Headers(response.headers);
    headers.set("Cache-Control", "private, no-store");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  }
  return gatePage();
};
