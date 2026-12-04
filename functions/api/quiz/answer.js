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

  const item = cookie.split(";")
    .map(part => part.trim())
    .find(part => part.startsWith("quizcash_session="));

  return item
    ? decodeURIComponent(item.substring("quizcash_session=".length))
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
      return json({ error: "Please log in again." }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request." }, 400);
    }

    const roundId = String(body.roundId || "");
    const answerIndex = body.answerIndex;

    if (
      !roundId ||
      !Number.isInteger(answerIndex) ||
      answerIndex < 0 ||
      answerIndex > 3
    ) {
      return json({ error: "Invalid answer submission." }, 400);
    }

    const round = await env.DB.prepare(`
      SELECT *
      FROM quiz_rounds
      WHERE id = ?
        AND player_id = ?
        AND status = 'active'
      LIMIT 1
    `).bind(roundId, player.id).first();

    if (!round) {
      return json({ error: "Quiz round not found or already completed." }, 404);
    }

    const now = new Date();
    const nowText = now.toISOString();

    if (nowText >= round.expires_at) {
      await env.DB.prepare(`
        UPDATE quiz_rounds
        SET status = 'expired'
        WHERE id = ?
          AND status = 'active'
      `).bind(roundId).run();

      return json({ error: "Quiz round expired. Please start again." }, 410);
    }

    const questionIds = JSON.parse(round.question_ids_json);
    const index = round.current_index;

    if (
      !Array.isArray(questionIds) ||
      questionIds.length !== 10 ||
      index < 0 ||
      index >= 10
    ) {
      return json({ error: "Invalid quiz round." }, 400);
    }

    const question = await env.DB.prepare(`
      SELECT correct_index
      FROM questions
      WHERE id = ?
        AND is_active = 1
      LIMIT 1
    `).bind(questionIds[index]).first();

    if (!question) {
      return json({ error: "Question not found." }, 404);
    }

    const startedAt = new Date(
      round.current_question_started_at
    ).getTime();

    const elapsedSeconds = (now.getTime() - startedAt) / 1000;
    const timedOut = elapsedSeconds > 40;

    const isCorrect =
      !timedOut && answerIndex === question.correct_index;

    const pointsEarned = isCorrect ? 10 : 0;
    const nextIndex = index + 1;
    const completed = nextIndex >= 10;

    const update = await env.DB.prepare(`
      UPDATE quiz_rounds
      SET
        current_index = current_index + 1,
        score = score + ?,
        status = ?,
        current_question_started_at = ?
      WHERE id = ?
        AND player_id = ?
        AND status = 'active'
        AND current_index = ?
        AND current_question_started_at = ?
    `).bind(
      pointsEarned,
      completed ? "completed" : "active",
      nowText,
      roundId,
      player.id,
      index,
      round.current_question_started_at
    ).run();

    if (!update.meta || update.meta.changes !== 1) {
      return json({
        error: "This answer was already submitted. Please continue."
      }, 409);
    }

    return json({
      success: true,
      isCorrect,
      timedOut,
      pointsEarned,
      currentIndex: nextIndex,
      completed,
      score: round.score + pointsEarned,
      message: timedOut
        ? "Time expired."
        : isCorrect
          ? "Correct answer!"
          : "Incorrect answer."
    });

  } catch (error) {
    return json({
      error: "Could not check your answer. Please try again."
    }, 500);
  }
}
