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
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function getToken(request) {
  const cookie = request.headers.get("Cookie") || "";
  const item = cookie.split(";")
    .map(x => x.trim())
    .find(x => x.startsWith("quizcash_session="));

  return item
    ? decodeURIComponent(item.substring("quizcash_session=".length))
    : null;
}

function nairobiDate() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Africa/Nairobi",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());

  const values = {};
  for (const part of parts) {
    values[part.type] = part.value;
  }

  return `${values.year}-${values.month}-${values.day}`;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection is not configured." }, 500);
    }

    const token = getToken(request);
    if (!token) {
      return json({ error: "Please log in first." }, 401);
    }

    const player = await env.DB.prepare(`
      SELECT p.id
      FROM sessions s
      JOIN players p ON p.id = s.player_id
      WHERE s.token_hash = ?
        AND s.expires_at > ?
        AND p.account_status = 'active'
      LIMIT 1
    `).bind(
      await sha256(token),
      new Date().toISOString()
    ).first();

    if (!player) {
      return json({ error: "Please log in again." }, 401);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    const roundId = String(body.roundId || "");

    if (!roundId || roundId.length > 100) {
      return json({ error: "Invalid quiz round." }, 400);
    }

    const round = await env.DB.prepare(`
      SELECT
  id,
  score,
  category,
  status,
  points_credited,
  date(created_at, '+3 hours') AS usage_date
FROM quiz_rounds
WHERE id = ? AND player_id = ?
LIMIT 1
    `).bind(roundId, player.id).first();

    if (!round) {
      return json({ error: "Quiz round not found." }, 404);
    }

    if (round.status !== "completed") {
      return json({ error: "Finish all 10 questions first." }, 400);
    }

    if (round.points_credited) {
      const balance = await env.DB.prepare(`
        SELECT points_balance
        FROM players
        WHERE id = ?
      `).bind(player.id).first();

      return json({
        success: true,
        alreadyCredited: true,
        pointsAwarded: 0,
        balance: balance?.points_balance ?? 0
      });
    }

    const usageDate = round.usage_date;

    await env.DB.batch([
      env.DB.prepare(`
        INSERT OR IGNORE INTO quiz_round_credits
          (round_id, player_id, points_awarded, credited)
        VALUES (?, ?, 0, 0)
      `).bind(roundId, player.id),

      env.DB.prepare(`
        UPDATE quiz_round_credits
        SET
          points_awarded = MIN(
            (SELECT score FROM quiz_rounds WHERE id = ?),
            MAX(
              0,
              1000 - COALESCE((
                SELECT SUM(earned_points)
                FROM quiz_daily_usage
                WHERE player_id = ? AND usage_date = ?
              ), 0)
            )
          ),
          credited = 1
        WHERE round_id = ?
          AND player_id = ?
          AND credited = 0
          AND EXISTS (
            SELECT 1 FROM quiz_rounds
            WHERE id = ?
              AND player_id = ?
              AND status = 'completed'
              AND points_credited = 0
          )
      `).bind(
        roundId, player.id, usageDate,
        roundId, player.id,
        roundId, player.id
      ),

      env.DB.prepare(`
        UPDATE players
        SET points_balance = points_balance + (
          SELECT points_awarded
          FROM quiz_round_credits
          WHERE round_id = ? AND credited = 1
        )
        WHERE id = ?
          AND EXISTS (
            SELECT 1 FROM quiz_round_credits
            WHERE round_id = ? AND credited = 1
          )
          AND EXISTS (
            SELECT 1 FROM quiz_rounds
            WHERE id = ? AND points_credited = 0
          )
      `).bind(roundId, player.id, roundId, roundId),

      env.DB.prepare(`
        UPDATE quiz_daily_usage
        SET earned_points = earned_points + (
          SELECT points_awarded
          FROM quiz_round_credits
          WHERE round_id = ? AND credited = 1
        )
        WHERE player_id = ?
          AND usage_date = ?
          AND category = ?
          AND EXISTS (
            SELECT 1 FROM quiz_rounds
            WHERE id = ? AND points_credited = 0
          )
      `).bind(roundId, player.id, usageDate, round.category, roundId),

      env.DB.prepare(`
        UPDATE quiz_rounds
        SET points_credited = 1
        WHERE id = ?
          AND player_id = ?
          AND status = 'completed'
          AND points_credited = 0
          AND EXISTS (
            SELECT 1 FROM quiz_round_credits
            WHERE round_id = ? AND credited = 1
          )
      `).bind(roundId, player.id, roundId),

      env.DB.prepare(`
        UPDATE quiz_round_credits
        SET credited = 2
        WHERE round_id = ?
          AND credited = 1
          AND EXISTS (
            SELECT 1 FROM quiz_rounds
            WHERE id = ? AND points_credited = 1
          )
      `).bind(roundId, roundId)
    ]);

    const credit = await env.DB.prepare(`
      SELECT points_awarded, credited
      FROM quiz_round_credits
      WHERE round_id = ? AND player_id = ?
    `).bind(roundId, player.id).first();

    const balance = await env.DB.prepare(`
      SELECT points_balance
      FROM players
      WHERE id = ?
    `).bind(player.id).first();

    if (!credit || credit.credited !== 2) {
      return json({ error: "Could not confirm point credit." }, 500);
    }

    return json({
      success: true,
      pointsAwarded: credit.points_awarded,
      balance: balance.points_balance,
      dailyLimit: 1000
    });

  } catch (error) {
    return json({
      error: "Could not complete the quiz. Please try again."
    }, 500);
  }
}
