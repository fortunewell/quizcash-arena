
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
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

  if (!sessionCookie) return null;

  try {
    return decodeURIComponent(
      sessionCookie.substring("quizcash_session=".length)
    );
  } catch {
    return null;
  }
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database is not configured." }, 500);
    }

    const token = getSessionToken(request);

    if (!token) {
      return json({ error: "Please log in." }, 401);
    }

    const tokenHash = await sha256(token);

    const player = await env.DB.prepare(`
      SELECT p.id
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

    const result = await env.DB.prepare(`
      SELECT
        id,
        points_requested,
        amount_usd,
        paypal_email,
        status,
        transaction_reference,
        admin_note,
        created_at,
        updated_at,
        paid_at
      FROM withdrawals
      WHERE player_id = ?
      ORDER BY created_at DESC
      LIMIT 50
    `).bind(player.id).all();

    return json({
      success: true,
      withdrawals: result.results || []
    });

  } catch (error) {
    return json({
      error: "Could not retrieve withdrawal history."
    }, 500);
  }
}
