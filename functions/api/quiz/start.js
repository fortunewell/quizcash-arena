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

  return sessionCookie
    ? decodeURIComponent(
        sessionCookie.substring("quizcash_session=".length)
      )
    : null;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection is not configured." }, 500);
    }

    const token = getSessionToken(request);

    if (!token) {
      return json({ error: "Please log in first." }, 401);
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
      return json({ error: "Your session has expired. Please log in again." }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    const category = String(body.category || "").toLowerCase();

    const allowedCategories = [
      "general",
      "science",
      "math",
      "tech",
      "sports"
    ];

    if (!allowedCategories.includes(category)) {
      return json({ error: "Invalid question category." }, 400);
    }

    const rows = await env.DB.prepare(`
      SELECT id, question, answers_json
      FROM questions
      WHERE category = ?
        AND is_active = 1
      ORDER BY RANDOM()
      LIMIT 10
    `).bind(category).all();

    const questions = (rows.results || []).map(row => {
      const answers = JSON.parse(row.answers_json);

      if (!Array.isArray(answers) || answers.length !== 4) {
        throw new Error("Invalid question options.");
      }

      return {
        id: row.id,
        question: row.question,
        answers
      };
    });

    if (questions.length !== 10) {
      return json({
        error: "This category does not have enough active questions."
      }, 500);
    }

    const now = new Date();

const dateParts = new Intl.DateTimeFormat("en-CA", {
  timeZone: "Africa/Nairobi",
  year: "numeric",
  month: "2-digit",
  day: "2-digit"
}).formatToParts(now);

const dateValues = {};
for (const part of dateParts) {
  dateValues[part.type] = part.value;
}

const today = `${dateValues.year}-${dateValues.month}-${dateValues.day}`;
    const expiresAt = new Date(
      now.getTime() + 15 * 60 * 1000
    ).toISOString();

    const usage = await env.DB.prepare(`
      INSERT INTO quiz_daily_usage
        (player_id, usage_date, category, attempts, earned_points)
      VALUES (?, ?, ?, 1, 0)
      ON CONFLICT(player_id, usage_date, category)
      DO UPDATE SET attempts = attempts + 1
      WHERE attempts < 3
      RETURNING attempts
    `).bind(player.id, today, category).first();

    if (!usage) {
      return json({
        error: "You have used all 3 attempts for this category today."
      }, 429);
    }

    const roundId = crypto.randomUUID();

    await env.DB.prepare(`
      INSERT INTO quiz_rounds (
        id,
        player_id,
        category,
        question_ids_json,
        current_index,
        score,
        status,
        current_question_started_at,
        expires_at
      )
      VALUES (?, ?, ?, ?, 0, 0, 'active', ?, ?)
    `).bind(
      roundId,
      player.id,
      category,
      JSON.stringify(questions.map(q => q.id)),
      now.toISOString(),
      expiresAt
    ).run();

    return json({
      success: true,
      roundId,
      category,
      attemptsUsed: usage.attempts,
      attemptsRemaining: 3 - usage.attempts,
      expiresAt,
      questions
    });

  } catch (error) {
    return json({
      error: "Could not start the quiz. Please try again."
    }, 500);
  }
}
