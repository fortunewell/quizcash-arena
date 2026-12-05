
async function hashToken(token) {
  const data = new TextEncoder().encode(token);
  const hash = await crypto.subtle.digest("SHA-256", data);

  return Array.from(new Uint8Array(hash))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";

  const item = cookie
    .split(";")
    .map(part => part.trim())
    .find(part => part.startsWith(name + "="));

  return item ? decodeURIComponent(item.substring(name.length + 1)) : null;
}

function getNairobiDate() {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Africa/Nairobi",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).format(new Date());
}

export async function onRequestGet({ request, env }) {
  try {
    const token = getCookie(request, "quizcash_session");

    if (!token) {
      return Response.json(
        { error: "Please log in." },
        { status: 401 }
      );
    }

    const tokenHash = await hashToken(token);

    const session = await env.DB.prepare(`
      SELECT player_id
      FROM sessions
      WHERE token_hash = ?
        AND expires_at > ?
    `).bind(tokenHash, new Date().toISOString()).first();

    if (!session) {
      return Response.json(
        { error: "Your session has expired. Please log in again." },
        { status: 401 }
      );
    }

    const today = getNairobiDate();

    const totals = await env.DB.prepare(`
      SELECT COALESCE(SUM(earned_points), 0) AS earned_points
      FROM quiz_daily_usage
      WHERE player_id = ? AND usage_date = ?
    `).bind(session.player_id, today).first();

    const rows = await env.DB.prepare(`
      SELECT category, attempts
      FROM quiz_daily_usage
      WHERE player_id = ? AND usage_date = ?
    `).bind(session.player_id, today).all();

    const attempts = {
      general: 0,
      science: 0,
      math: 0,
      tech: 0,
      sports: 0
    };

    for (const row of rows.results || []) {
      attempts[row.category] = Number(row.attempts);
    }

    return Response.json({
      success: true,
      date: today,
      earnedPoints: Number(totals?.earned_points || 0),
      dailyLimit: 1000,
      attempts
    });

  } catch (error) {
    return Response.json(
      { error: "Could not load quiz progress." },
      { status: 500 }
    );
  }
}
