
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
  });
}

async function hmacSignature(timestamp, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(timestamp)
  );

  return Array.from(new Uint8Array(signature))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getAdminCookie(request) {
  const cookie = request.headers.get("Cookie") || "";

  const item = cookie
    .split(";")
    .map(part => part.trim())
    .find(part => part.startsWith("quizcash_admin="));

  if (!item) return null;

  try {
    return decodeURIComponent(
      item.substring("quizcash_admin=".length)
    );
  } catch {
    return null;
  }
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return difference === 0;
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.ADMIN_PASSWORD) {
      return json({ error: "Admin password is not configured." }, 500);
    }

    const cookie = getAdminCookie(request);

    if (!cookie) {
      return json({ authenticated: false }, 401);
    }

    const parts = cookie.split(".");

    if (parts.length !== 2) {
      return json({ authenticated: false }, 401);
    }

    const [timestamp, suppliedSignature] = parts;

    if (!/^\d{13}$/.test(timestamp)) {
      return json({ authenticated: false }, 401);
    }

    const loginTime = Number(timestamp);
    const now = Date.now();
    const eightHours = 8 * 60 * 60 * 1000;

    if (
      !Number.isSafeInteger(loginTime) ||
      loginTime > now ||
      now - loginTime > eightHours
    ) {
      return json({ authenticated: false }, 401);
    }

    const expectedSignature = await hmacSignature(
      timestamp,
      env.ADMIN_PASSWORD
    );

    if (!safeEqual(suppliedSignature, expectedSignature)) {
      return json({ authenticated: false }, 401);
    }

    return json({
      authenticated: true,
      message: "Admin session is valid."
    });

  } catch (error) {
    return json({ error: "Could not verify admin session." }, 500);
  }
}
