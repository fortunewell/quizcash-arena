
async function sha256(value) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getSessionToken(request) {
  const cookie = request.headers.get("Cookie") || "";

  const item = cookie.split(";")
    .map(part => part.trim())
    .find(part => part.startsWith("quizcash_session="));

  return item
    ? item.substring("quizcash_session=".length)
    : null;
}

export async function onRequestPost({ request, env }) {
  try {
    const token = getSessionToken(request);

    if (token && env.DB) {
      const tokenHash = await sha256(token);

      await env.DB.prepare(
        "DELETE FROM sessions WHERE token_hash = ?"
      ).bind(tokenHash).run();
    }

    return new Response(JSON.stringify({
      success: true,
      message: "You have been logged out."
    }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Set-Cookie": "quizcash_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0"
      }
    });

  } catch (error) {
    return new Response(JSON.stringify({
      error: "Logout failed. Please try again."
    }), {
      status: 500,
      headers: { "Content-Type": "application/json" }
    });
  }
}
