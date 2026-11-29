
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

  const item = cookie.split(";")
    .map(part => part.trim())
    .find(part => part.startsWith("quizcash_session="));

  return item
    ? item.substring("quizcash_session=".length)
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
      SELECT p.id, p.referral_code
      FROM sessions s
      JOIN players p ON p.id = s.player_id
      WHERE s.token_hash = ?
        AND s.expires_at > ?
        AND p.account_status = 'active'
      LIMIT 1
    `).bind(tokenHash, new Date().toISOString()).first();

    if (!player) {
      return json({ error: "Please log in again." }, 401);
    }

    const summary = await env.DB.prepare(`
      SELECT
        COUNT(*) AS total_referrals,
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending_referrals,
        SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved_referrals,
        SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected_referrals
      FROM referrals
      WHERE referrer_player_id = ?
    `).bind(player.id).first();

    const referrals = await env.DB.prepare(`
      SELECT r.status, r.reward_points, r.created_at,
             p.username
      FROM referrals r
      JOIN players p ON p.id = r.referred_player_id
      WHERE r.referrer_player_id = ?
      ORDER BY r.created_at DESC
      LIMIT 50
    `).bind(player.id).all();

    return json({
      success: true,
      referralCode: player.referral_code,
      summary: {
        total: summary.total_referrals || 0,
        pending: summary.pending_referrals || 0,
        approved: summary.approved_referrals || 0,
        rejected: summary.rejected_referrals || 0
      },
      referrals: referrals.results || []
    });

  } catch (error) {
    return json({ error: "Could not retrieve referral information." }, 500);
  }
}
