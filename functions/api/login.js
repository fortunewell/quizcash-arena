
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

async function verifyPassword(password, storedHash) {
  const parts = storedHash.split("$");

  if (
    parts.length !== 4 ||
    parts[0] !== "pbkdf2-sha256" ||
    parts[1] !== "310000"
  ) {
    return false;
  }

  try {
    const salt = Uint8Array.from(
      atob(parts[2]),
      character => character.charCodeAt(0)
    );

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations: 310000,
        hash: "SHA-256"
      },
      key,
      256
    );

    const calculated = btoa(
      String.fromCharCode(...new Uint8Array(bits))
    );

    return calculated === parts[3];
  } catch {
    return false;
  }
}

function randomToken(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));

  return btoa(String.fromCharCode(...data))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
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

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection is not configured." }, 500);
    }

    const body = await request.json();
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (!email || !password || password.length > 128) {
      return json({ error: "Enter your email and password." }, 400);
    }

    const player = await env.DB.prepare(`
      SELECT id, username, email, password_hash,
             referral_code, points_balance, account_status
      FROM players
      WHERE lower(email) = ?
      LIMIT 1
    `).bind(email).first();

    if (
      !player ||
      player.account_status !== "active" ||
      !(await verifyPassword(password, player.password_hash))
    ) {
      return json({ error: "Incorrect email or password." }, 401);
    }

    const token = randomToken();
    const tokenHash = await sha256(token);

    const expiresAt = new Date(
      Date.now() + 7 * 24 * 60 * 60 * 1000
    ).toISOString();

    await env.DB.prepare(`
      INSERT INTO sessions (id, player_id, token_hash, expires_at)
      VALUES (?, ?, ?, ?)
    `).bind(
      crypto.randomUUID(),
      player.id,
      tokenHash,
      expiresAt
    ).run();

    return new Response(JSON.stringify({
      success: true,
      message: "Login successful.",
      player: {
        id: player.id,
        username: player.username,
        email: player.email,
        referralCode: player.referral_code,
        points: player.points_balance
      }
    }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Set-Cookie": `quizcash_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
      }
    });

  } catch (error) {
    return json({ error: "Login failed. Please try again." }, 500);
  }
}
