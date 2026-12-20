const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
};

const AVATAR_CATALOG = {
  bacon_boy: {
    id: "bacon_boy",
    name: "Bacon Boy",
    hair: "bacon",
    shirt: "blue",
    jacket: "black",
  },
  noob: {
    id: "noob",
    name: "Noob",
    hair: "none",
    head: "#f5cd30",
    torso: "#0d69ac",
    legs: "#a4bd47",
  },
  bacon_girl: {
    id: "bacon_girl",
    name: "Bacon Girl",
    hair: "acorn",
    shirt: "striped",
    jacket: "denim",
  },
};

function toHex(buffer) {
  return [...new Uint8Array(buffer)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function generateSalt(bytes = 16) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return toHex(arr);
}

async function hashPasswordHMACSHA512(password, salt) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(salt),
    { name: "HMAC", hash: "SHA-512" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(password));
  return toHex(sig);
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...CORS_HEADERS },
  });
}

function safeParseAvatar(raw) {
  try {
    return JSON.parse(raw || "{}");
  } catch (_) {
    return AVATAR_CATALOG.bacon_boy;
  }
}

async function getAuthUser(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.replace(/^Bearer\s+/i, "").trim();
  if (!token) return null;

  return await env.DB.prepare(
    `SELECT u.id, u.username, u.tix, u.avatar_json
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token = ?`
  )
    .bind(token)
    .first();
}

async function censorWithQwen(env, text) {
  const cleanText = String(text).slice(0, 140).trim();
  if (!cleanText) return "";

  try {
    const result = await env.AI.run("@cf/qwen/qwen3.8-27b", {
      messages: [
        {
          role: "system",
          content:
            "Você é um filtro de chat infantil para o jogo Robox (estilo Roblox). " +
            "Analise a mensagem do jogador. Se houver palavrão, ofensa, bullying, conteúdo sexual, violência grave ou dados pessoais (telefone, senha, endereço), " +
            "substitua APENAS as palavras ou trechos proibidos por '#' com o mesmo número de caracteres. " +
            "Se a mensagem for segura, devolva exatamente o texto original. " +
            "Responda SOMENTE com o texto final, sem explicações e sem aspas.",
        },
        {
          role: "user",
          content: cleanText,
        },
      ],
      max_tokens: 160,
      temperature: 0,
    });

    const filtered =
      result?.response ||
      result?.choices?.[0]?.message?.content ||
      cleanText;

    return String(filtered).trim().slice(0, 140);
  } catch (_) {
    return "#".repeat(cleanText.length);
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path.startsWith("/ws/")) {
      const roomId = decodeURIComponent(path.replace("/ws/", "") || "lobby");
      const id = env.ROBOX_ROOM.idFromName(roomId);
      const stub = env.ROBOX_ROOM.get(id);
      return stub.fetch(request);
    }

    if (path === "/api/register" && request.method === "POST") {
      try {
        const { username, password } = await request.json();
        const cleanUsername = String(username || "").trim();
        const cleanPassword = String(password || "");

        if (cleanUsername.length < 3 || cleanPassword.length < 4) {
          return json({ error: "Username (min 3) e senha (min 4) obrigatórios." }, 400);
        }

        const salt = generateSalt(16);
        const passwordHash = await hashPasswordHMACSHA512(cleanPassword, salt);
        const defaultAvatar = JSON.stringify(AVATAR_CATALOG.bacon_boy);

        const res = await env.DB.prepare(
          `INSERT INTO users (username, password_hash, salt, tix, avatar_json)
           VALUES (?, ?, ?, 100, ?)`
        )
          .bind(cleanUsername, passwordHash, salt, defaultAvatar)
          .run();

        const token = `${crypto.randomUUID()}-${generateSalt(8)}`;
        await env.DB.prepare(`INSERT INTO sessions (token, user_id) VALUES (?, ?)`)
          .bind(token, res.meta.last_row_id)
          .run();

        return json({
          ok: true,
          token,
          user: {
            username: cleanUsername,
            tix: 100,
            avatar: AVATAR_CATALOG.bacon_boy,
          },
        });
      } catch (_) {
        return json({ error: "Username já existe ou erro ao registrar." }, 409);
      }
    }

    if (path === "/api/login" && request.method === "POST") {
      const { username, password } = await request.json();
      const cleanUsername = String(username || "").trim();

      const user = await env.DB.prepare(
        `SELECT id, username, password_hash, salt, tix, avatar_json
         FROM users WHERE username = ?`
      )
        .bind(cleanUsername)
        .first();

      if (!user) return json({ error: "Usuário não encontrado." }, 401);

      const candidateHash = await hashPasswordHMACSHA512(String(password || ""), user.salt);
      if (candidateHash !== user.password_hash) {
        return json({ error: "Senha incorreta." }, 401);
      }

      const token = `${crypto.randomUUID()}-${generateSalt(8)}`;
      await env.DB.prepare(`INSERT INTO sessions (token, user_id) VALUES (?, ?)`)
        .bind(token, user.id)
        .run();

      return json({
        ok: true,
        token,
        user: {
          username: user.username,
          tix: user.tix,
          avatar: safeParseAvatar(user.avatar_json),
        },
      });
    }

    if (path === "/api/me" && request.method === "GET") {
      const user = await getAuthUser(request, env);
      if (!user) return json({ error: "Não autenticado." }, 401);

      return json({
        username: user.username,
        tix: user.tix,
        avatar: safeParseAvatar(user.avatar_json),
      });
    }

    if (path === "/api/avatar" && request.method === "POST") {
      const user = await getAuthUser(request, env);
      if (!user) return json({ error: "Não autenticado." }, 401);

      const { avatarId } = await request.json();
      const chosen = AVATAR_CATALOG[avatarId];
      if (!chosen) return json({ error: "Avatar inválido." }, 400);

      await env.DB.prepare(`UPDATE users SET avatar_json = ? WHERE id = ?`)
        .bind(JSON.stringify(chosen), user.id)
        .run();

      return json({ ok: true, avatar: chosen });
    }

    if (path === "/api/tix/claim" && request.method === "POST") {
      const user = await getAuthUser(request, env);
      if (!user) return json({ error: "Não autenticado." }, 401);

      const { amount = 10 } = await request.json().catch(() => ({}));
      const safeAmount = Math.max(1, Math.min(100, Number(amount) || 10));

      const updated = await env.DB.prepare(
        `UPDATE users SET tix = tix + ? WHERE id = ? RETURNING tix`
      )
        .bind(safeAmount, user.id)
        .first();

      return json({
        ok: true,
        added: safeAmount,
        tix: updated ? updated.tix : user.tix + safeAmount,
      });
    }

    if (path === "/api/games" && request.method === "GET") {
      const { results } = await env.DB.prepare(
        `SELECT id, title, description, creator_username, mode, scene_json, plays, created_at
         FROM games ORDER BY id DESC LIMIT 50`
      ).all();
      return json({ games: results });
    }

    if (path === "/api/studio/publish" && request.method === "POST") {
      const user = await getAuthUser(request, env);
      if (!user) return json({ error: "Faça login na sua Robox Account para publicar." }, 401);

      const { title, description = "", mode = "custom", scene_json } = await request.json();
      if (!title || !scene_json) {
        return json({ error: "Título e scene_json são obrigatórios." }, 400);
      }

      const sceneStr =
        typeof scene_json === "string" ? scene_json : JSON.stringify(scene_json);

      const res = await env.DB.prepare(
        `INSERT INTO games (title, description, creator_username, mode, scene_json)
         VALUES (?, ?, ?, ?, ?)`
      )
        .bind(String(title).trim(), String(description).trim(), user.username, String(mode), sceneStr)
        .run();

      return json({ ok: true, gameId: res.meta.last_row_id });
    }

    return json({
      service: "Robox Cloud",
      status: "online",
      endpoints: [
        "POST /api/register",
        "POST /api/login",
        "GET  /api/me",
        "POST /api/avatar",
        "POST /api/tix/claim",
        "GET  /api/games",
        "POST /api/studio/publish",
        "WS   /ws/:roomId",
      ],
    });
  },
};

export class RoboxRoom {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.sessions = new Map();
  }

  async fetch(request) {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();

    const url = new URL(request.url);
    const username =
      (url.searchParams.get("username") || `Guest_${Math.floor(Math.random() * 9999)}`).slice(0, 24);
    const avatar = (url.searchParams.get("avatar") || "bacon_boy").slice(0, 24);

    this.sessions.set(server, { username, avatar, x: 0, y: 1, z: 0, rotY: 0 });

    server.send(
      JSON.stringify({
        type: "welcome",
        you: username,
        players: [...this.sessions.values()],
      })
    );

    this.broadcast({ type: "join", username, avatar }, server);

    server.addEventListener("message", async (event) => {
      try {
        const msg = JSON.parse(event.data);
        const me = this.sessions.get(server);
        if (!me) return;

        if (msg.type === "move") {
          me.x = Number(msg.x) || 0;
          me.y = Number(msg.y) || 0;
          me.z = Number(msg.z) || 0;
          me.rotY = Number(msg.rotY) || 0;
          this.broadcast(
            {
              type: "move",
              username: me.username,
              avatar: me.avatar,
              x: me.x,
              y: me.y,
              z: me.z,
              rotY: me.rotY,
            },
            server
          );
        } else if (msg.type === "avatar" && msg.avatar) {
          me.avatar = String(msg.avatar).slice(0, 24);
          this.broadcast({ type: "avatar", username: me.username, avatar: me.avatar });
        } else if (msg.type === "chat" && msg.text) {
          const censoredText = await censorWithQwen(this.env, msg.text);
          if (censoredText) {
            this.broadcast({
              type: "chat",
              username: me.username,
              text: censoredText,
            });
          }
        }
      } catch (_) {}
    });

    const cleanup = () => {
      const me = this.sessions.get(server);
      this.sessions.delete(server);
      if (me) this.broadcast({ type: "leave", username: me.username });
    };

    server.addEventListener("close", cleanup);
    server.addEventListener("error", cleanup);

    return new Response(null, { status: 101, webSocket: client });
  }

  broadcast(payload, excludeWs = null) {
    const data = JSON.stringify(payload);
    for (const ws of this.sessions.keys()) {
      if (ws === excludeWs) continue;
      try {
        ws.send(data);
      } catch (_) {}
    }
  }
}
