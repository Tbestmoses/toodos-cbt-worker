
const ALLOWED_ORIGIN = "https://tbestmoses.github.io";

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin");

    if (origin && origin !== ALLOWED_ORIGIN) {
      return new Response("Not allowed", { status: 403 });
    }

    const headers = {
      "Content-Type": "application/json",
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization"
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      try {
        await env.STUDENT_DB.prepare(
          "SELECT name FROM sqlite_master WHERE type='table' AND name='student_credentials'"
        ).first();

        return new Response(JSON.stringify({
          status: "ok",
          database: "connected",
          authentication: "not_configured"
        }), { status: 200, headers });

      } catch {
        return new Response(JSON.stringify({
          status: "error",
          database: "not_connected"
        }), { status: 503, headers });
      }
    }

    return new Response(JSON.stringify({
      error: "Endpoint not found"
    }), { status: 404, headers });
  }
};
