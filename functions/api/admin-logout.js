
export async function onRequestPost() {
  return new Response(
    JSON.stringify({
      success: true,
      message: "Admin logged out successfully."
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Set-Cookie":
          "quizcash_admin=; HttpOnly; Secure; SameSite=Strict; Path=/api/; Max-Age=0"
      }
    }
  );
}
