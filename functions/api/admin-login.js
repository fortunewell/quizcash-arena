
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...headers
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

async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest));
}

async function safeCompare(a, b) {
  const hashA = await sha256(a);
  const hashB = await sha256(b);

  let difference = 0;

  for (let i = 0; i < hashA.length; i++) {
    difference |= hashA[i] ^ hashB[i];
  }

  return difference === 0;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.ADMIN_PASSWORD) {
      return json({ error: "Admin password is not configured." }, 500);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    const password = String(body.password || "");

    if (
      password.length < 1 ||
      password.length > 256 ||
      !(await safeCompare(password, env.ADMIN_PASSWORD))
    ) {
      return json({ error: "Incorrect admin password." }, 401);
    }

    const timestamp = String(Date.now());
    const signature = await hmacSignature(
      timestamp,
      env.ADMIN_PASSWORD
    );

    const cookieValue = `${timestamp}.${signature}`;

    return json(
      {
        success: true,
        message: "Admin login successful."
      },
      200,
      {
        "Set-Cookie":
          `quizcash_admin=${cookieValue}; HttpOnly; Secure; SameSite=Strict; Path=/api/; Max-Age=28800`
      }
    );

  } catch (error) {
    return json({ error: "Admin login failed." }, 500);
  }
}
