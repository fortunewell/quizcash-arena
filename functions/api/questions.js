function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
  });
}

export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection is not configured." }, 500);
    }

    const url = new URL(request.url);
    const category = (url.searchParams.get("category") || "").toLowerCase();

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
      let answers;

      try {
        answers = JSON.parse(row.answers_json);
      } catch {
        throw new Error("Invalid answer data.");
      }

      if (!Array.isArray(answers) || answers.length !== 4) {
        throw new Error("Invalid question options.");
      }

      return {
        id: row.id,
        question: row.question,
        answers
      };
    });

    if (questions.length < 10) {
      return json({
        error: "Not enough active questions in this category."
      }, 500);
    }

    return json({
      success: true,
      category,
      questions
    });

  } catch (error) {
    return json({
      error: "Could not load questions. Please try again."
    }, 500);
  }
}
