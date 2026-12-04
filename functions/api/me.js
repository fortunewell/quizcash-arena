
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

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

  const sessionCookie = cookie
    .split(";")
    .map(part => part.trim())
    .find(part => part.startsWith("quizcash_session="));

  return sessionCookie
    ? decodeURIComponent(sessionCookie.substring("quizcash_session=".length))
    : null;
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection is not configured." }, 500);
    }

    const token = getSessionToken(request);

    if (!token) {
      return json({ error: "Please log in." }, 401);
    }

    const tokenHash = await sha256(token);

    const player = await env.DB.prepare(`
      SELECT p.id, p.username, p.email, p.referral_code,
             p.points_balance, p.account_status
      FROM sessions s
      JOIN players p ON p.id = s.player_id
      WHERE s.token_hash = ?
        AND s.expires_at > ?
        AND p.account_status = 'active'
      LIMIT 1
    `).bind(tokenHash, new Date().toISOString()).first();

    if (!player) {
      return json({ error: "Session expired. Please log in again." }, 401);
    }

    return json({
      success: true,
      player: {
        id: player.id,
        username: player.username,
        email: player.email,
        referralCode: player.referral_code,
        points: player.points_balance,
        accountStatus: player.account_status
      }
    });

  } catch (error) {
    return json({ error: "Could not retrieve account details." }, 500);
  }
}
