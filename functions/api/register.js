
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" }
  });
}

async function hashPassword(password, salt) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return btoa(String.fromCharCode(...new Uint8Array(bits)));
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

function randomToken(bytes = 32) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return btoa(String.fromCharCode(...data))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) {
      return json({ error: "Database connection is not configured." }, 500);
    }

    const body = await request.json();
    const username = String(body.username || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const referralCode = String(body.referralCode || "").trim();

    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      return json({ error: "Username must be 3–20 letters, numbers or underscores." }, 400);
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254) {
      return json({ error: "Enter a valid email address." }, 400);
    }

    if (password.length < 10 || password.length > 128) {
      return json({ error: "Password must be 10–128 characters." }, 400);
    }

    const existing = await env.DB.prepare(
      "SELECT id FROM players WHERE lower(email) = ? OR lower(username) = ? LIMIT 1"
    ).bind(email, username.toLowerCase()).first();

    if (existing) {
      return json({ error: "That email or username is already registered." }, 409);
    }

    let referrer = null;

    if (referralCode) {
      referrer = await env.DB.prepare(
        "SELECT id FROM players WHERE referral_code = ? AND account_status = 'active' LIMIT 1"
      ).bind(referralCode).first();

      if (!referrer) {
        return json({ error: "Referral code is invalid." }, 400);
      }
    }

    const playerId = crypto.randomUUID();
    const ownReferralCode = randomToken(8);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const saltText = btoa(String.fromCharCode(...salt));
    const passwordHash = await hashPassword(password, salt);
    const storedHash = `pbkdf2-sha256$100000$${saltText}$${passwordHash}`;

    await env.DB.prepare(`
      INSERT INTO players
      (id, username, email, password_hash, referral_code, referred_by)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(
      playerId,
      username,
      email,
      storedHash,
      ownReferralCode,
      referrer ? referrer.id : null
    ).run();

    if (referrer) {
      await env.DB.prepare(`
        INSERT INTO referrals
        (id, referrer_player_id, referred_player_id, status, reward_points)
        VALUES (?, ?, ?, 'pending', 0)
      `).bind(
        crypto.randomUUID(),
        referrer.id,
        playerId
      ).run();
    }

    const token = randomToken(32);
    const tokenHash = await sha256(token);
    const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000)
      .toISOString();

    await env.DB.prepare(`
      INSERT INTO sessions (id, player_id, token_hash, expires_at)
      VALUES (?, ?, ?, ?)
    `).bind(
      crypto.randomUUID(),
      playerId,
      tokenHash,
      expiresAt
    ).run();

    return new Response(JSON.stringify({
      success: true,
      message: "Account created successfully.",
      player: {
        id: playerId,
        username,
        email,
        referralCode: ownReferralCode,
        points: 0
      }
    }), {
      status: 201,
      headers: {
        "Content-Type": "application/json",
        "Set-Cookie": `quizcash_session=${token}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=604800`
      }
    });

    } catch (error) {
    console.error("Registration error:", error);

    return json({
      error: error.message || "Unknown registration error."
    }, 500);
  }
}
