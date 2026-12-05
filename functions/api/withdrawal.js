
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

export async function onRequestPost({ request, env }) {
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
      SELECT p.id, p.points_balance
      FROM sessions s
      JOIN players p ON p.id = s.player_id
      WHERE s.token_hash = ?
        AND s.expires_at > ?
        AND p.account_status = 'active'
      LIMIT 1
    `).bind(tokenHash, new Date().toISOString()).first();

    if (!player) {
      return json({
        error: "Your session has expired. Please log in again."
      }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request data." }, 400);
    }

    const points = Number(body.points);
    const paypalEmail = String(body.paypalEmail || "").trim();

    if (
      !Number.isSafeInteger(points) ||
      points < 50000 ||
      points > 250000 ||
      points % 5000 !== 0
    ) {
      return json({
        error: "Withdrawals must be between 50,000 and 250,000 points, in multiples of 5,000."
      }, 400);
    }

    if (
      paypalEmail.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(paypalEmail)
    ) {
      return json({ error: "Enter a valid PayPal email address." }, 400);
    }

    const amountUsd = points / 5000;
    const withdrawalId = crypto.randomUUID();

    // Create the request only if the player's balance is sufficient.
    // The following batch runs atomically in D1.
    const results = await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO withdrawals (
          id,
          player_id,
          points_requested,
          amount_usd,
          paypal_email,
          status
        )
        SELECT ?, id, ?, ?, ?, 'pending'
        FROM players
        WHERE id = ?
          AND account_status = 'active'
          AND points_balance >= ?
      `).bind(
        withdrawalId,
        points,
        amountUsd,
        paypalEmail,
        player.id,
        points
      ),

      env.DB.prepare(`
        UPDATE players
        SET points_balance = points_balance - ?
        WHERE id = ?
          AND points_balance >= ?
          AND EXISTS (
            SELECT 1
            FROM withdrawals
            WHERE id = ?
              AND player_id = ?
              AND status = 'pending'
          )
      `).bind(
        points,
        player.id,
        points,
        withdrawalId,
        player.id
      )
    ]);

    if (!results[0] || results[0].meta.changes !== 1) {
      return json({
        error: "You do not have enough points for this withdrawal."
      }, 400);
    }

    if (!results[1] || results[1].meta.changes !== 1) {
      return json({
        error: "Withdrawal could not be completed. Please contact support."
      }, 500);
    }

    return json({
      success: true,
      message: "Your withdrawal request has been submitted for review.",
      withdrawal: {
        id: withdrawalId,
        points: points,
        amountUsd: amountUsd,
        paypalEmail: paypalEmail,
        status: "pending"
      }
    }, 201);

  } catch (error) {
    return json({
      error: "Could not process your withdrawal request."
    }, 500);
  }
}
