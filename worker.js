
const ALLOWED_ORIGIN = "https://tbestmoses.github.io";
const PROJECT_ID = "toodos-cbt-school-portal-3205e";
const ITERATIONS = 310000;
const MAX_FAILURES = 5;
const LOCK_SECONDS = 900;

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...headers }
  });
}

function enc(value) {
  let s = "";
  for (const b of new Uint8Array(value)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function dec(value) {
  const v = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(
    atob(v + "=".repeat((4 - v.length % 4) % 4)),
    c => c.charCodeAt(0)
  );
}

const bytes = value => new TextEncoder().encode(value);

function makeSalt() {
  const value = new Uint8Array(16);
  crypto.getRandomValues(value);
  return value;
}

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw", bytes(password), "PBKDF2", false, ["deriveBits"]
  );
  const result = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    hash: "SHA-256",
    salt,
    iterations: ITERATIONS
  }, key, 256);
  return enc(result);
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function firebaseUser(token, env) {
  const response = await fetch(
    "https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=" +
    encodeURIComponent(env.FIREBASE_WEB_API_KEY),
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken: token })
    }
  );

  if (!response.ok) throw Error("Invalid or expired Firebase sign-in token");

  const data = await response.json();
  if (!data.users?.[0]?.localId) throw Error("Firebase user not found");
  return data.users[0];
}

function getServiceAccount(env) {
  const account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT_JSON || "{}");
  if (!account.client_email || !account.private_key) {
    throw Error("Firebase service-account secret is missing or invalid");
  }
  return account;
}

async function createCustomToken(uid, account) {
  const now = Math.floor(Date.now() / 1000);

  const header = enc(bytes(JSON.stringify({
    alg: "RS256",
    typ: "JWT"
  })));

  const payload = enc(bytes(JSON.stringify({
    iss: account.client_email,
    sub: account.client_email,
    aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
    iat: now,
    exp: now + 3600,
    uid,
    claims: { role: "student" }
  })));

  const unsigned = header + "." + payload;
  const pem = account.private_key.replace(
    /-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,
    ""
  );

  const key = await crypto.subtle.importKey(
    "pkcs8",
    dec(pem),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5", key, bytes(unsigned)
  );

  return unsigned + "." + enc(signature);
}

async function verifyAdmin(request, env) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) {
    throw Error("Administrator sign-in is required");
  }

  const token = auth.slice(7);
  const user = await firebaseUser(token, env);

  const path =
    "https://firestore.googleapis.com/v1/projects/" +
    PROJECT_ID +
    "/databases/(default)/documents/users/" +
    encodeURIComponent(user.localId);

  const response = await fetch(path, {
    headers: { Authorization: "Bearer " + token }
  });

  if (!response.ok) throw Error("Administrator profile could not be verified");

  const fields = (await response.json()).fields || {};

  if (
    fields.role?.stringValue !== "admin" ||
    fields.active?.booleanValue !== true
  ) {
    throw Error("Active administrator permission is required");
  }

  return token;
}

async function findStudent(admission, token) {
  const endpoint =
    "https://firestore.googleapis.com/v1/projects/" +
    PROJECT_ID +
    "/databases/(default)/documents:runQuery";

  const query = {
    structuredQuery: {
      from: [{ collectionId: "students" }],
      where: {
        fieldFilter: {
          field: { fieldPath: "admissionNumber" },
          op: "EQUAL",
          value: { stringValue: admission }
        }
      },
      limit: 2
    }
  };

  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token
    },
    body: JSON.stringify(query)
  });

  if (!response.ok) throw Error("Could not verify student record in Firestore");

  const docs = (await response.json())
    .map(item => item.document)
    .filter(Boolean);

  if (
    docs.length !== 1 ||
    docs[0].fields?.active?.booleanValue === false
  ) {
    throw Error("Exactly one active student record must match this admission number");
  }

  return docs[0];
}

async function handle(request, env) {
  const url = new URL(request.url);

  if (url.pathname === "/health" && request.method === "GET") {
    await env.STUDENT_DB.prepare("SELECT 1").first();
    return json({
      status: "ok",
      database: "connected",
      authentication: "configured"
    });
  }

  if (url.pathname === "/admin/provision" && request.method === "POST") {
    const token = await verifyAdmin(request, env);
    const input = await request.json();

    const admission = String(input.admissionNumber || "").trim().toUpperCase();
    const temporaryPassword = String(input.temporaryPassword || "");

    if (!/^TSS\/\d{4}\/\d{3,}$/.test(admission)) {
      return json({ error: "Invalid admission number format" }, 400);
    }

    if (temporaryPassword.length < 10 || temporaryPassword.length > 128) {
      return json({ error: "Temporary password must contain 10 to 128 characters" }, 400);
    }

    const doc = await findStudent(admission, token);
    const uid = "tss_" + enc(
      await crypto.subtle.digest("SHA-256", bytes(admission))
    ).slice(0, 32);

    const salt = makeSalt();
    const digest = await hashPassword(temporaryPassword, salt);
    const fields = doc.fields || {};

    await env.STUDENT_DB.prepare(
      "INSERT INTO student_credentials " +
      "(admission_number,firebase_uid,password_salt,password_hash,hash_algorithm,hash_iterations,active,must_change_password,failed_attempts,locked_until) " +
      "VALUES (?1,?2,?3,?4,?5,?6,1,1,0,NULL) " +
      "ON CONFLICT(admission_number) DO UPDATE SET " +
      "firebase_uid=excluded.firebase_uid,password_salt=excluded.password_salt," +
      "password_hash=excluded.password_hash,hash_algorithm=excluded.hash_algorithm," +
      "hash_iterations=excluded.hash_iterations,active=1,must_change_password=1," +
      "failed_attempts=0,locked_until=NULL,updated_at=CURRENT_TIMESTAMP"
    ).bind(
      admission, uid, enc(salt), digest, "PBKDF2-SHA256", ITERATIONS
    ).run();

    await env.STUDENT_DB.prepare(
      "INSERT INTO student_profiles " +
      "(admission_number,full_name,class_name,session) VALUES (?1,?2,?3,?4) " +
      "ON CONFLICT(admission_number) DO UPDATE SET " +
      "full_name=excluded.full_name,class_name=excluded.class_name," +
      "session=excluded.session,updated_at=CURRENT_TIMESTAMP"
    ).bind(
      admission,
      fields.fullName?.stringValue || "Student",
      fields.className?.stringValue || "",
      fields.session?.stringValue || ""
    ).run();

    return json({
      status: "provisioned",
      admissionNumber: admission,
      mustChangePassword: true
    });
  }

  if (url.pathname === "/student/login" && request.method === "POST") {
    const input = await request.json();
    const admission = String(input.admissionNumber || "").trim().toUpperCase();
    const password = String(input.password || "");

    if (!admission || !password) {
      return json({ error: "Admission number and password are required" }, 400);
    }

    const row = await env.STUDENT_DB.prepare(
      "SELECT * FROM student_credentials WHERE admission_number=?1 AND active=1"
    ).bind(admission).first();

    if (!row) return json({ error: "Invalid admission number or password" }, 401);

    const now = Math.floor(Date.now() / 1000);

    if (row.locked_until && row.locked_until > now) {
      return json({ error: "Account temporarily locked. Contact the school administrator." }, 423);
    }

    const actual = await hashPassword(password, dec(row.password_salt));

    if (!safeEqual(actual, row.password_hash)) {
      const failures = (row.failed_attempts || 0) + 1;

      await env.STUDENT_DB.prepare(
        "UPDATE student_credentials SET failed_attempts=?1,locked_until=?2 WHERE admission_number=?3"
      ).bind(
        failures,
        failures >= MAX_FAILURES ? now + LOCK_SECONDS : null,
        admission
      ).run();

      return json({ error: "Invalid admission number or password" }, 401);
    }

    await env.STUDENT_DB.prepare(
      "UPDATE student_credentials SET failed_attempts=0,locked_until=NULL WHERE admission_number=?1"
    ).bind(admission).run();

    return json({const profile = await env.STUDENT_DB.prepare(
  "SELECT full_name,class_name,session FROM student_profiles WHERE admission_number=?1"
).bind(admission).first();

if (!profile) {
  return json({ error: "Student profile is unavailable" }, 404);
}

return json({
  customToken: await createCustomToken(row.firebase_uid, getServiceAccount(env)),
  admissionNumber: admission,
  fullName: profile.full_name,
  className: profile.class_name,
  session: profile.session,
  mustChangePassword: !!row.must_change_password
});
      customToken: await createCustomToken(row.firebase_uid, getServiceAccount(env)),
      admissionNumber: admission,
      mustChangePassword: !!row.must_change_password
    });
  }

  if (url.pathname === "/student/change-password" && request.method === "POST") {
    const auth = request.headers.get("Authorization") || "";

    if (!auth.startsWith("Bearer ")) {
      return json({ error: "Student sign-in is required" }, 401);
    }

    const user = await firebaseUser(auth.slice(7), env);
    const input = await request.json();
    const newPassword = String(input.newPassword || "");

    if (newPassword.length < 10 || newPassword.length > 128) {
      return json({ error: "New password must contain 10 to 128 characters" }, 400);
    }

    const row = await env.STUDENT_DB.prepare(
      "SELECT admission_number FROM student_credentials WHERE firebase_uid=?1 AND active=1"
    ).bind(user.localId).first();

    if (!row) return json({ error: "Student account not found" }, 403);

    const salt = makeSalt();

    await env.STUDENT_DB.prepare(
      "UPDATE student_credentials SET password_salt=?1,password_hash=?2," +
      "hash_iterations=?3,must_change_password=0,failed_attempts=0," +
      "locked_until=NULL,updated_at=CURRENT_TIMESTAMP WHERE firebase_uid=?4"
    ).bind(
      enc(salt),
      await hashPassword(newPassword, salt),
      ITERATIONS,
      user.localId
    ).run();

    return json({
      status: "password_changed",
      mustChangePassword: false
    });
  }

  return json({ error: "Endpoint not found" }, 404);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");

    const headers = {
      "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      "Vary": "Origin"
    };

    if (origin && origin !== ALLOWED_ORIGIN) {
      return json({ error: "Origin not allowed" }, 403, headers);
    }

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    try {
      const response = await handle(request, env);
      const outputHeaders = new Headers(response.headers);

      Object.entries(headers).forEach(([key, value]) => {
        outputHeaders.set(key, value);
      });

      return new Response(response.body, {
        status: response.status,
        headers: outputHeaders
      });
    } catch (error) {
      return json({
        error: error?.message || "Request failed"
      }, 400, headers);
    }
  }
};
