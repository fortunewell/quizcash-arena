
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
  });
}

async function hmacSignature(timestamp, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(timestamp)
  );

  return Array.from(new Uint8Array(signature))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function getAdminCookie(request) {
  const cookie = request.headers.get("Cookie") || "";

  const item = cookie
    .split(";")
    .map(part => part.trim())
    .find(part => part.startsWith("quizcash_admin="));

  if (!item) return null;

  try {
    return decodeURIComponent(
      item.substring("quizcash_admin=".length)
    );
  } catch {
    return null;
  }
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;

  let difference = 0;

  for (let i = 0; i < a.length; i++) {
    difference |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return difference === 0;
}

async function verifyAdmin(request, env) {
  if (!env.ADMIN_PASSWORD) return false;

  const cookie = getAdminCookie(request);
  if (!cookie) return false;

  const parts = cookie.split(".");
  if (parts.length !== 2) return false;

  const [timestamp, suppliedSignature] = parts;

  if (!/^\d{13}$/.test(timestamp)) return false;

  const loginTime = Number(timestamp);
  const now = Date.now();
  const eightHours = 8 * 60 * 60 * 1000;

  if (
    !Number.isSafeInteger(loginTime) ||
    loginTime > now ||
    now - loginTime > eightHours
  ) {
    return false;
  }

  const expectedSignature = await hmacSignature(
    timestamp,
    env.ADMIN_PASSWORD
  );

  return safeEqual(suppliedSignature, expectedSignature);
}

// View recent withdrawal requests
export async function onRequestGet({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database is not configured." }, 500);
    }

    if (!(await verifyAdmin(request, env))) {
      return json({ error: "Admin authentication required." }, 401);
    }

    const result = await env.DB.prepare(`
      SELECT
        w.id,
        w.player_id,
        p.username,
        p.email,
        w.points_requested,
        w.amount_usd,
        w.paypal_email,
        w.status,
        w.transaction_reference,
        w.admin_note,
        w.created_at,
        w.updated_at,
        w.paid_at
      FROM withdrawals w
      JOIN players p ON p.id = w.player_id
      ORDER BY w.created_at DESC
      LIMIT 100
    `).all();

    return json({
      success: true,
      withdrawals: result.results || []
    });

  } catch (error) {
    return json({ error: "Could not load withdrawal requests." }, 500);
  }
}

// Approve, reject, or mark a withdrawal as paid
export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database is not configured." }, 500);
    }

    if (!(await verifyAdmin(request, env))) {
      return json({ error: "Admin authentication required." }, 401);
    }

    let body;

    try {
      body = await request.json();
    } catch {
      return json({ error: "Invalid request data." }, 400);
    }

    const id = String(body.id || "").trim();
    const action = String(body.action || "").trim();
    const note = String(body.note || "").trim();

    if (!id || id.length > 100) {
      return json({ error: "Invalid withdrawal ID." }, 400);
    }

    if (note.length > 500) {
      return json({ error: "Admin note is too long." }, 400);
    }

    const now = new Date().toISOString();

    if (action === "approve") {
      const result = await env.DB.prepare(`
        UPDATE withdrawals
        SET status = 'approved',
            admin_note = ?,
            updated_at = ?
        WHERE id = ?
          AND status = 'pending'
      `).bind(note || null, now, id).run();

      if (result.meta.changes !== 1) {
        return json({
          error: "Request not found or is no longer pending."
        }, 409);
      }

      return json({
        success: true,
        message: "Withdrawal approved."
      });
    }

    if (action === "reject") {
      const results = await env.DB.batch([
        env.DB.prepare(`
          UPDATE players
          SET points_balance = points_balance + (
            SELECT points_requested
            FROM withdrawals
            WHERE id = ?
              AND status IN ('pending', 'approved')
          )
          WHERE id = (
            SELECT player_id
            FROM withdrawals
            WHERE id = ?
              AND status IN ('pending', 'approved')
          )
        `).bind(id, id),

        env.DB.prepare(`
          UPDATE withdrawals
          SET status = 'rejected',
              admin_note = ?,
              updated_at = ?
          WHERE id = ?
            AND status IN ('pending', 'approved')
        `).bind(note || null, now, id)
      ]);

      if (results[1].meta.changes !== 1) {
        return json({
          error: "Request not found or already processed."
        }, 409);
      }

      if (results[0].meta.changes !== 1) {
        return json({
          error: "Refund could not be confirmed. Please inspect the account before taking further action."
        }, 500);
      }

      return json({
        success: true,
        message: "Withdrawal rejected and points refunded."
      });
    }

    if (action === "paid") {
      const reference = String(
        body.transactionReference || ""
      ).trim();

      if (!reference || reference.length > 150) {
        return json({
          error: "Enter a valid PayPal transaction reference."
        }, 400);
      }

      const result = await env.DB.prepare(`
        UPDATE withdrawals
        SET status = 'paid',
            transaction_reference = ?,
            admin_note = ?,
            updated_at = ?,
            paid_at = ?
        WHERE id = ?
          AND status = 'approved'
      `).bind(
        reference,
        note || null,
        now,
        now,
        id
      ).run();

      if (result.meta.changes !== 1) {
        return json({
          error: "Request not found or must be approved before marking it paid."
        }, 409);
      }

      return json({
        success: true,
        message: "Withdrawal marked as paid."
      });
    }

    return json({
      error: "Action must be approve, reject, or paid."
    }, 400);

  } catch (error) {
    return json({
      error: "Could not process the admin action. Check the request and transaction reference."
    }, 500);
  }
}
