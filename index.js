import 'dotenv/config';
import express from 'express';
import fetch from 'node-fetch';
import { DatabaseSync } from 'node:sqlite';
import path from 'path';
import { fileURLToPath } from 'url';
import pkg from 'discord.js';

const {
    Client,
    GatewayIntentBits,
    EmbedBuilder,
    ActionRowBuilder,
    ButtonBuilder,
    ButtonStyle,
    REST,
    Routes,
    Partials,
    ActivityType,
    ApplicationCommandOptionType
} = pkg;

// --- [ 1. Configuration - ตั้งค่า ] ---
const TOKEN = process.env.BOT_TOKEN || process.env.TOKEN || process.env.DISCORD_TOKEN;
const CLIENT_ID = process.env.CLIENT_ID;
const CLIENT_SECRET = process.env.CLIENT_SECRET;
const REDIRECT_URI = process.env.REDIRECT_URI;
const PORT = parseInt(process.env.SERVER_PORT || process.env.PORT || '9000', 10);
const DISCORD_INVITE_URL = process.env.DISCORD_INVITE_URL || 'https://discord.com';

const WHITE_IDS = (process.env.WHITE_ID || '')
    .split(',')
    .map(id => id.trim())
    .filter(Boolean);

const ADMIN_IDS = (process.env.ADMIN_IDS || '')
    .split(',')
    .map(id => id.trim())
    .filter(Boolean);

WHITE_IDS.forEach(id => {
    if (!ADMIN_IDS.includes(id)) ADMIN_IDS.push(id);
});

function isWhitelistAdmin(userId) {
    return ADMIN_IDS.includes(userId) || WHITE_IDS.includes(userId);
}

const DB_PATH = process.env.DATABASE_PATH || 'users.db';
const TOKEN_REFRESH_INTERVAL = parseInt(process.env.TOKEN_REFRESH_INTERVAL || '30', 10) * 60 * 1000;

// --- [ 2. Database - ระบบฐานข้อมูล ] ---
// ใช้ node:sqlite ที่มีมาในตัว Node.js แทน better-sqlite3
// (better-sqlite3 เป็น native module ที่ต้องคอมไพล์ และ RAM 256MB ของแผน Free คอมไพล์ไม่ผ่าน)
const sqlite = new DatabaseSync(DB_PATH);

function _bind(args) {
    return args.map(v => (v === undefined ? null : typeof v === 'boolean' ? (v ? 1 : 0) : v));
}
function _wrap(stmt) {
    return {
        run: (...a) => stmt.run(..._bind(a)),
        get: (...a) => stmt.get(..._bind(a)),
        all: (...a) => stmt.all(..._bind(a)),
        iterate: (...a) => stmt.iterate(..._bind(a)),
        columns: () => []
    };
}
const db = {
    prepare: (sql) => _wrap(sqlite.prepare(sql)),
    exec: (sql) => sqlite.exec(sql),
    pragma: (s) => sqlite.prepare('PRAGMA ' + s).all(),
    close: () => sqlite.close(),
    transaction: (fn) => (...a) => {
        sqlite.exec('BEGIN');
        try {
            const result = fn(...a);
            sqlite.exec('COMMIT');
            return result;
        } catch (err) {
            sqlite.exec('ROLLBACK');
            throw err;
        }
    }
};

db.prepare(`
CREATE TABLE IF NOT EXISTS users (
    user_id TEXT PRIMARY KEY,
    username TEXT,
    global_name TEXT,
    avatar TEXT,
    banner TEXT,
    email TEXT,
    verified INTEGER,
    access_token TEXT,
    refresh_token TEXT,
    expires_at INTEGER,
    ip_address TEXT,
    created_at INTEGER DEFAULT (strftime('%s','now')),
    updated_at INTEGER DEFAULT (strftime('%s','now'))
)
`).run();

db.prepare(`
CREATE TABLE IF NOT EXISTS revoked_users (
    user_id TEXT PRIMARY KEY,
    username TEXT,
    global_name TEXT,
    email TEXT,
    reason TEXT,
    revoked_at INTEGER DEFAULT (strftime('%s','now'))
)
`).run();

db.prepare(`
CREATE TABLE IF NOT EXISTS buttons (
    state_id TEXT PRIMARY KEY,
    guild_id TEXT,
    role_id TEXT
)
`).run();

function ensureColumn(table, column, type) {
    const columns = db.prepare(`PRAGMA table_info(${table})`).all();
    if (!columns.some(c => c.name === column)) {
        db.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} ${type}`).run();
    }
}

ensureColumn("users", "global_name", "TEXT");
ensureColumn("users", "avatar", "TEXT");
ensureColumn("users", "banner", "TEXT");
ensureColumn("users", "email", "TEXT");
ensureColumn("users", "verified", "INTEGER");
ensureColumn("users", "access_token", "TEXT");
ensureColumn("users", "refresh_token", "TEXT");
ensureColumn("users", "expires_at", "INTEGER");
ensureColumn("users", "ip_address", "TEXT");
ensureColumn("users", "created_at", "INTEGER DEFAULT (strftime('%s','now'))");
ensureColumn("users", "updated_at", "INTEGER DEFAULT (strftime('%s','now'))");

const stmtUpdateUserTokens = db.prepare(`
    UPDATE users
    SET access_token = ?, refresh_token = ?, expires_at = ?, updated_at = strftime('%s','now')
    WHERE user_id = ?
`);

const stmtGetUserForRevoke = db.prepare(`
    SELECT user_id, username, global_name, email
    FROM users
    WHERE user_id = ?
`);

const stmtInsertRevokedUser = db.prepare(`
    INSERT OR REPLACE INTO revoked_users
    (user_id, username, global_name, email, reason, revoked_at)
    VALUES (?, ?, ?, ?, ?, strftime('%s','now'))
`);

const stmtClearUserTokens = db.prepare(`
    UPDATE users
    SET access_token = NULL, refresh_token = NULL, expires_at = NULL, updated_at = strftime('%s','now')
    WHERE user_id = ?
`);

const stmtGetUserById = db.prepare("SELECT * FROM users WHERE user_id = ?");
const stmtInsertButton = db.prepare("INSERT OR REPLACE INTO buttons VALUES (?, ?, ?)");
const stmtGetButton = db.prepare("SELECT guild_id, role_id FROM buttons WHERE state_id = ?");
const stmtUpsertUser = db.prepare(`
    INSERT INTO users (user_id, username, global_name, avatar, email, verified, access_token, refresh_token, expires_at, ip_address, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, strftime('%s','now'))
    ON CONFLICT(user_id) DO UPDATE SET
        username = excluded.username,
        global_name = COALESCE(excluded.global_name, users.global_name),
        avatar = COALESCE(excluded.avatar, users.avatar),
        email = excluded.email,
        verified = excluded.verified,
        access_token = excluded.access_token,
        refresh_token = excluded.refresh_token,
        expires_at = excluded.expires_at,
        ip_address = COALESCE(excluded.ip_address, users.ip_address),
        updated_at = strftime('%s','now')
`);

// --- [ 3. HTML Templates ] ---
function escapeHtml(value = '') {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

const SUCCESS_PAGE = (username, avatar, inviteUrl = DISCORD_INVITE_URL) => {
    const safeName = escapeHtml(username || '');
    const safeAvatar = escapeHtml(avatar || '');
    const safeInvite = /^https?:\/\//i.test(inviteUrl) ? escapeHtml(inviteUrl) : 'https://discord.com';

    return `<!doctype html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>ยืนยันแล้ว</title>
<link href="https://fonts.googleapis.com/css2?family=Kanit:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; }

  body {
    margin: 0;
    background: #000;
    color: #f1f8fc;
    font-family: "Kanit", "Noto Sans Thai", "Sarabun", system-ui, -apple-system, "Segoe UI", sans-serif;
    line-height: 1.6;
    -webkit-font-smoothing: antialiased;
  }

  .page {
    position: relative;
    min-height: 100vh;
    min-height: 100dvh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 48px 24px;
    overflow: hidden;
  }
  .scene { position: absolute; inset: 0; overflow: hidden; pointer-events: none; }
  .bg-img {
    position: absolute; inset: 0;
    width: 100%; height: 100%;
    object-fit: cover;
    object-position: 70% 25%;
  }
  .tint {
    position: absolute; inset: 0;
    background: #38bdf8;
    mix-blend-mode: color;
    opacity: 0.4;
  }
  .vignette {
    position: absolute; inset: 0;
    background: radial-gradient(75% 65% at 50% 45%, transparent 25%, rgba(0, 0, 0, 0.87) 100%);
  }

  .card {
    position: relative;
    width: 100%;
    max-width: 380px;
    padding: 40px 28px 28px;
    text-align: center;
    border-radius: 28px;
    background: linear-gradient(180deg, rgba(7, 26, 38, 0.8), rgba(3, 11, 17, 0.88));
    -webkit-backdrop-filter: blur(12px);
    backdrop-filter: blur(12px);
    border: 1px solid rgba(56, 189, 248, 0.24);
    box-shadow: 0 30px 80px rgba(0, 0, 0, 0.8), 0 0 60px rgba(56, 189, 248, 0.08);
  }

  .badge {
    position: relative;
    width: 96px;
    height: 96px;
    margin: 0 auto 28px;
    display: grid;
    place-items: center;
    border-radius: 50%;
    border: 1.5px solid rgba(56, 189, 248, 0.5);
    box-shadow: 0 0 0 6px rgba(56, 189, 248, 0.06), 0 0 44px rgba(56, 189, 248, 0.32);
  }
  .halo {
    position: absolute; inset: -24px;
    border-radius: 50%;
    background: radial-gradient(closest-side, rgba(56, 189, 248, 0.4), transparent);
    opacity: 0.6;
    animation: breathe 3.2s ease-in-out infinite;
  }
  .ripple {
    position: absolute; inset: -8px;
    border-radius: 50%;
    border: 1.5px solid #38bdf8;
    opacity: 0;
    animation: ripple 3s ease-out 1.2s infinite;
  }
  .core {
    position: relative;
    z-index: 1;
    width: 76px;
    height: 76px;
    display: grid;
    place-items: center;
    border-radius: 50%;
    background: radial-gradient(circle at 34% 26%, #bae6fd 0%, #38bdf8 42%, #0369a1 100%);
    box-shadow: inset 0 2px 6px rgba(255, 255, 255, 0.4), inset 0 -6px 14px rgba(3, 105, 161, 0.5), 0 0 26px rgba(56, 189, 248, 0.5);
    animation: pop 0.6s cubic-bezier(0.2, 0.8, 0.2, 1) both;
  }
  .core svg { width: 36px; height: 36px; }
  .check {
    stroke-dasharray: 26;
    stroke-dashoffset: 0;
    animation: draw 0.6s ease-out 0.35s both;
  }

  h1 { margin: 0; font-size: 1.6rem; font-weight: 600; letter-spacing: 0.01em; }
  .sub { margin: 6px 0 24px; font-size: 0.92rem; color: #8aa0b2; }

  .user-pill {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 18px;
    padding: 6px 14px 6px 6px;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.08);
    border: 1px solid rgba(56, 189, 248, 0.22);
    font-size: 0.9rem;
    color: #e0f2fe;
  }
  .user-pill img {
    width: 28px;
    height: 28px;
    border-radius: 50%;
    object-fit: cover;
  }

  .status {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 10px;
    height: 52px;
    border-radius: 14px;
    background: #02080c;
    border: 1px solid rgba(56, 189, 248, 0.4);
    box-shadow: inset 0 0 18px rgba(56, 189, 248, 0.1);
    font-size: 1rem;
    font-weight: 500;
    color: #fff;
  }
  .dot {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #38bdf8;
    box-shadow: 0 0 10px #38bdf8;
  }

  .divider { height: 1px; margin: 26px 0 18px; background: rgba(56, 189, 248, 0.16); }

  .discord {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: 0.86rem;
    color: #8aa0b2;
    text-decoration: none;
  }
  .discord svg { width: 18px; height: 18px; fill: currentColor; }
  .discord:hover { color: #7dd3fc; }
  .discord:focus-visible { outline: 2px solid #38bdf8; outline-offset: 6px; border-radius: 4px; }

  @keyframes pop {
    from { opacity: 0; transform: scale(0.6); }
    to { opacity: 1; transform: scale(1); }
  }
  @keyframes draw {
    from { stroke-dashoffset: 26; }
    to { stroke-dashoffset: 0; }
  }
  @keyframes ripple {
    0% { opacity: 0.6; transform: scale(1); }
    100% { opacity: 0; transform: scale(1.4); }
  }
  @keyframes breathe {
    0%, 100% { opacity: 0.45; transform: scale(0.96); }
    50% { opacity: 0.9; transform: scale(1.04); }
  }

  @media (prefers-reduced-motion: reduce) {
    .core, .check, .halo, .ripple { animation: none !important; }
    .bg-img { display: none; }
  }
</style>
</head>
<body>
<div class="page">
  <div class="scene" aria-hidden="true">
    <img class="bg-img" src="bg.gif" alt="">
    <div class="tint"></div>
    <div class="vignette"></div>
  </div>

  <main class="card">
    <div class="badge">
      <div class="halo" aria-hidden="true"></div>
      <div class="ripple" aria-hidden="true"></div>
      <div class="core">
        <svg viewBox="0 0 40 40" fill="none" stroke="#fff" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path class="check" d="M11.5 20.5l6 6 11-11.5"/>
        </svg>
      </div>
    </div>

    <h1>ยืนยันแล้ว</h1>
    <p class="sub">ยืนยันตัวตนสำเร็จ</p>

    ${safeName ? `
    <div class="user-pill">
      ${safeAvatar ? `<img src="${safeAvatar}" alt="${safeName}">` : ''}
      <span>${safeName}</span>
    </div>` : ''}

    <div class="status" role="status"><span class="dot" aria-hidden="true"></span>สำเร็จ</div>

    <div class="divider"></div>

    <a class="discord" href="${safeInvite}" target="_blank" rel="noopener">
      <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/></svg>
      Discord
    </a>
  </main>
</div>
</body>
</html>`;
};

const ERROR_PAGE = (title, description, code = "UNKNOWN_ERROR", inviteUrl = DISCORD_INVITE_URL) => {
    const safeTitle = escapeHtml(title);
    const safeDesc = escapeHtml(description || 'เกิดข้อผิดพลาดในการยืนยันตัวตน');
    const safeCode = escapeHtml(code);
    const safeInvite = /^https?:\/\//i.test(inviteUrl) ? escapeHtml(inviteUrl) : 'https://discord.com';

    return `<!doctype html>
<html lang="th">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${safeTitle}</title>
<link href="https://fonts.googleapis.com/css2?family=Kanit:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  *, *::before, *::after { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 24px;
    background: #050a0e;
    color: #f1f8fc;
    font-family: "Kanit", "Noto Sans Thai", system-ui, sans-serif;
  }
  .card {
    width: 100%;
    max-width: 380px;
    padding: 36px 26px 28px;
    text-align: center;
    border-radius: 26px;
    background: rgba(15, 23, 30, 0.92);
    border: 1px solid rgba(248, 113, 113, 0.35);
  }
  h1 { margin: 0 0 8px; font-size: 1.4rem; color: #fca5a5; }
  p { margin: 0 0 18px; color: #94a3b8; font-size: 0.92rem; }
  .code {
    display: inline-block;
    padding: 6px 12px;
    border-radius: 10px;
    background: rgba(248, 113, 113, 0.12);
    color: #fecaca;
    font-size: 0.8rem;
    margin-bottom: 20px;
  }
  a {
    display: inline-block;
    padding: 10px 18px;
    border-radius: 12px;
    background: #0284c7;
    color: #fff;
    text-decoration: none;
    font-size: 0.9rem;
  }
</style>
</head>
<body>
  <main class="card">
    <h1>${safeTitle}</h1>
    <p>${safeDesc}</p>
    <div class="code">${safeCode}</div><br>
    <a href="${safeInvite}" target="_blank" rel="noopener">กลับสู่ Discord</a>
  </main>
</body>
</html>`;
};

function getOAuthUrl(state = null) {
    const base = `https://discord.com/oauth2/authorize?client_id=${CLIENT_ID}&response_type=code&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=identify+email+guilds.join`;
    return state ? `${base}&state=${state}` : base;
}

// --- [ 4. Token & Log Helpers ] ---
async function refreshUserToken(userId, refreshToken) {
    try {
        const resp = await fetch("https://discord.com/api/v10/oauth2/token", {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
                client_id: CLIENT_ID,
                client_secret: CLIENT_SECRET,
                grant_type: "refresh_token",
                refresh_token: refreshToken
            })
        });

        const data = await resp.json().catch(() => ({}));

        if (resp.status === 429) {
            const retryAfter = Number(data.retry_after) || 5;
            return { status: "rate_limit", retryAfter, error: data.message || "rate_limited" };
        }

        if (resp.ok && data.access_token) {
            const newAccessToken = data.access_token;
            const newRefreshToken = data.refresh_token || refreshToken;
            const expiresAt = Math.floor(Date.now() / 1000) + (data.expires_in || 604800);

            stmtUpdateUserTokens.run(newAccessToken, newRefreshToken, expiresAt, userId);
            return { status: "success", accessToken: newAccessToken };
        }

        if (data.error === "invalid_grant") {
            const user = stmtGetUserForRevoke.get(userId);
            if (user) {
                stmtInsertRevokedUser.run(user.user_id, user.username, user.global_name, user.email, "invalid_grant");
            }
            stmtClearUserTokens.run(userId);
            return { status: "revoked", user };
        }

        return { status: "discord_error", code: resp.status, error: data.error ?? data.message ?? "unknown_error" };
    } catch (err) {
        return { status: "network_error", error: err.message };
    }
}

async function sendLog(user, avatar, total, ipAddress = null) {
    const targets = ADMIN_IDS;
    if (targets.length === 0 || !client.isReady()) return;

    try {
        const embed = new EmbedBuilder()
            .setTitle("🔔 Access Success!")
            .setColor(0xff0000)
            .setThumbnail(avatar)
            .addFields(
                { name: "👤 ชื่อ", value: `\`${user.username}\``, inline: true },
                { name: "🆔 ไอดี", value: `\`${user.id}\``, inline: true },
                { name: "🌐 ไอพี (IP)", value: `\`${ipAddress || "ไม่มีข้อมูล"}\``, inline: true },
                { name: "📧 อีเมล", value: `\`${user.email || "ไม่มีข้อมูล"}\``, inline: true },
                { name: "📊 คลังรวมทั้งหมด", value: `**\` ${total} \`** ราย`, inline: false }
            )
            .setTimestamp();

        for (const adminId of targets) {
            try {
                const admin = await client.users.fetch(adminId);
                await admin.send({ embeds: [embed] });
            } catch (err) {
                console.error(`Log Error (${adminId}):`, err.message);
            }
        }
    } catch (e) {
        console.error("Log Error:", e.message);
    }
}

// --- [ 5. Web Server - OAuth2 ] ---
const app = express();
app.set('trust proxy', true);

function getClientIp(req) {
    let ip = null;
    const cfIp = req.headers['cf-connecting-ip'];
    if (cfIp) {
        ip = Array.isArray(cfIp) ? cfIp[0] : cfIp.split(',')[0].trim();
    } else {
        const forwarded = req.headers['x-forwarded-for'];
        if (forwarded) {
            const first = Array.isArray(forwarded) ? forwarded[0] : forwarded.split(',')[0].trim();
            if (first) ip = first;
        } else {
            const realIp = req.headers['x-real-ip'];
            if (realIp) {
                ip = Array.isArray(realIp) ? realIp[0] : realIp;
            } else {
                ip = req.ip || req.socket?.remoteAddress;
            }
        }
    }

    if (typeof ip === 'string') {
        ip = ip.trim();
        if (ip.startsWith('::ffff:')) ip = ip.substring(7);
        if (ip === '::1') ip = '127.0.0.1';
    }
    return (ip && ip !== 'ไม่ทราบ IP') ? ip : null;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

app.use(express.static(__dirname));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/css', express.static(path.join(__dirname, 'css')));
app.use('/images', express.static(path.join(__dirname, 'images')));

app.get('/', async (req, res) => {
    const { code, state, error, error_description } = req.query;
    const userIp = getClientIp(req);

    if (error) {
        return res.send(ERROR_PAGE(
            error === "access_denied" ? "ยกเลิกการยืนยันตัวตน" : "ยืนยันตัวตนไม่สำเร็จ",
            error_description || error,
            error.toUpperCase()
        ));
    }
    if (!code) {
        return res.send(ERROR_PAGE("ไม่พบ Authorization Code", "กรุณากดรับยศใหม่จาก Discord", "MISSING_CODE"));
    }

    try {
        const tokenResp = await fetch("https://discord.com/api/v10/oauth2/token", {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                client_id: CLIENT_ID,
                client_secret: CLIENT_SECRET,
                grant_type: 'authorization_code',
                code: code.toString(),
                redirect_uri: REDIRECT_URI
            })
        });

        const tokens = await tokenResp.json().catch(() => ({}));
        if (!tokens.access_token) {
            return res.send(ERROR_PAGE(
                "ยืนยันตัวตนไม่สำเร็จ",
                tokens.error_description || tokens.error || tokens.message || "Token exchange failed",
                tokens.error || "INVALID_TOKEN"
            ));
        }

        const userResp = await fetch("https://discord.com/api/users/@me", {
            headers: { Authorization: `Bearer ${tokens.access_token}` }
        });
        const user = await userResp.json();
        const avatar = user.avatar
            ? `https://cdn.discordapp.com/avatars/${user.id}/${user.avatar}.png`
            : "https://cdn.discordapp.com/embed/avatars/0.png";

        stmtUpsertUser.run(
            user.id,
            user.username,
            user.global_name ?? null,
            avatar,
            user.email ?? null,
            user.verified ? 1 : 0,
            tokens.access_token,
            tokens.refresh_token,
            Math.floor(Date.now() / 1000) + (tokens.expires_in || 604800),
            userIp
        );

        const total = db.prepare("SELECT COUNT(*) as count FROM users").get().count;
        sendLog(user, avatar, total, userIp);

        if (state) {
            const btn = stmtGetButton.get(state);
            if (btn) {
                fetch(`https://discord.com/api/v10/guilds/${btn.guild_id}/members/${user.id}/roles/${btn.role_id}`, {
                    method: 'PUT',
                    headers: { Authorization: `Bot ${TOKEN}` }
                }).catch(err => console.error("Auto Role Error:", err));
            }
        }

        res.send(SUCCESS_PAGE(user.username, avatar, DISCORD_INVITE_URL));
    } catch (e) {
        console.error("[OAuth Callback Error]:", e);
        res.send(ERROR_PAGE("Internal Server Error", e.message, "SERVER_ERROR"));
    }
});

app.listen(PORT, () => console.log(`🌍 Web Server: http://localhost:${PORT}`));

// --- [ 6. Discord Bot Client ] ---
const client = new Client({
    intents: [
        GatewayIntentBits.Guilds,
        GatewayIntentBits.GuildMembers
    ],
    partials: [Partials.User, Partials.Channel]
});

const commands = [
    {
        name: 'ตั้งค่ารับยศ',
        description: 'สร้างแผงรับยศพร้อมปุ่มรับยศ รูปภาพ และอีโมจิ',
        options: [
            { name: 'หัวข้อ', type: 3, required: true, description: 'หัวข้อแผงรับยศ' },
            { name: 'คำอธิบาย', type: 3, required: true, description: 'คำอธิบายแผงรับยศ' },
            { name: 'ยศ1', type: 8, required: true, description: 'ยศที่ 1' },
            { name: 'ชื่อปุ่ม1', type: 3, required: false, description: 'ชื่อปุ่มที่ 1 (ค่าเริ่มต้น: รับยศ <ชื่อยศ>)' },
            { name: 'อีโมจิ1', type: 3, required: false, description: 'อีโมจิบนปุ่มที่ 1' },
            { name: 'ยศ2', type: 8, required: false, description: 'ยศที่ 2' },
            { name: 'ชื่อปุ่ม2', type: 3, required: false, description: 'ชื่อปุ่มที่ 2' },
            { name: 'อีโมจิ2', type: 3, required: false, description: 'อีโมจิบนปุ่มที่ 2' },
            { name: 'ยศ3', type: 8, required: false, description: 'ยศที่ 3' },
            { name: 'ชื่อปุ่ม3', type: 3, required: false, description: 'ชื่อปุ่มที่ 3' },
            { name: 'อีโมจิ3', type: 3, required: false, description: 'อีโมจิบนปุ่มที่ 3' },
            { name: 'ยศ4', type: 8, required: false, description: 'ยศที่ 4' },
            { name: 'ชื่อปุ่ม4', type: 3, required: false, description: 'ชื่อปุ่มที่ 4' },
            { name: 'อีโมจิ4', type: 3, required: false, description: 'อีโมจิบนปุ่มที่ 4' },
            { name: 'ยศ5', type: 8, required: false, description: 'ยศที่ 5' },
            { name: 'ชื่อปุ่ม5', type: 3, required: false, description: 'ชื่อปุ่มที่ 5' },
            { name: 'อีโมจิ5', type: 3, required: false, description: 'อีโมจิบนปุ่มที่ 5' },
            { name: 'โค้ดสี', type: 3, required: false, description: 'HEX โค้ดสีกรอบ เช่น #ffffff หรือ #ff9dc4' },
            { name: 'รูปภาพ', type: 3, required: false, description: 'ลิงก์รูปภาพแบนเนอร์ในกรอบ' }
        ]
    },
    {
        name: 'รีเซ็ตโทเคน',
        description: 'รีเฟรช/รีเซ็ต Token ในฐานข้อมูล',
        options: [
            {
                name: 'ไอดี',
                description: 'ระบุ User ID (ถ้าไม่ระบุจะรีเซ็ตทั้งหมด)',
                type: ApplicationCommandOptionType.String,
                required: false
            }
        ]
    },
    {
        name: 'ล้างสต๊อก',
        description: 'ตรวจสอบและลบ Token ที่ตายแล้ว',
        options: [
            {
                name: 'ห้อง',
                description: 'ห้องสำหรับส่ง Log',
                type: ApplicationCommandOptionType.Channel,
                required: true
            }
        ]
    },
    {
        name: 'สต๊อก',
        description: 'เช็คจำนวนคนในคลัง'
    },
    {
        name: 'ซิงคำสั่ง',
        description: 'ซิงค์คำสั่งใหม่ทั้งหมด'
    },
    {
        name: 'ดึงคน',
        description: 'ดึงสมาชิกเข้าเซิร์ฟเวอร์ตามจำนวนที่กำหนด',
        options: [
            {
                name: 'จำนวน',
                type: ApplicationCommandOptionType.Integer,
                required: true,
                description: 'จำนวนที่จะดึง'
            }
        ]
    }
];

async function registerSlashCommands() {
    if (!TOKEN || !CLIENT_ID) {
        console.warn("⚠️ ขาด TOKEN หรือ CLIENT_ID ไม่สามารถลงทะเบียนคำสั่งได้");
        return;
    }
    try {
        console.log('🔄 กำลังลงทะเบียนคำสั่ง Slash Commands...');
        const rest = new REST({ version: '10' }).setToken(TOKEN);
        await rest.put(Routes.applicationCommands(CLIENT_ID), { body: commands });
        console.log('✅ ลงทะเบียนคำสั่ง Slash Commands สำเร็จแล้ว');
    } catch (error) {
        console.error('❌ ไม่สามารถลงทะเบียนคำสั่งได้:', error);
    }
}

client.once('ready', async () => {
    console.log(`🟢 บอทออนไลน์แล้วในชื่อ: ${client.user.tag}`);
    client.user.setActivity('Role Verify System', { type: ActivityType.Watching });
    await registerSlashCommands();
});

client.on('interactionCreate', async (interaction) => {
    try {
        if (!interaction.isChatInputCommand()) return;

        if (!isWhitelistAdmin(interaction.user.id)) {
            return interaction.reply({
                content: "❌ คุณไม่ได้อยู่ในรายการ Whitelist Admin จึงไม่มีสิทธิ์ใช้คำสั่งนี้",
                ephemeral: true
            });
        }

        const { commandName, options } = interaction;

        if (commandName === 'ซิงคำสั่ง') {
            await interaction.reply({ content: "🔄 กำลังซิงค์คำสั่งใหม่...", ephemeral: true });
            await registerSlashCommands();
            return interaction.editReply("✅ ซิงค์คำสั่งใหม่เรียบร้อยแล้ว!");
        }

        if (commandName === 'ตั้งค่ารับยศ') {
            const title = options.getString('หัวข้อ');
            const desc = options.getString('คำอธิบาย');
            const color = options.getString('โค้ดสี') || '#ffffff';
            const image = options.getString('รูปภาพ')?.trim();

            const roleEntries = [];
            for (let i = 1; i <= 5; i++) {
                const role = options.getRole(`ยศ${i}`);
                const label = options.getString(`ชื่อปุ่ม${i}`)?.trim();
                const emoji = options.getString(`อีโมจิ${i}`)?.trim();
                if (role) {
                    roleEntries.push({
                        role,
                        label: label || `รับยศ ${role.name}`,
                        emoji: emoji || null
                    });
                }
            }

            if (roleEntries.length === 0) {
                return interaction.reply({ content: "❌ กรุณาเลือกยศอย่างน้อย 1 ยศ", ephemeral: true });
            }

            const parsedColor = color.startsWith('#')
                ? parseInt(color.replace('#', ''), 16)
                : parseInt(color, 16);

            const embed = new EmbedBuilder()
                .setTitle(title)
                .setDescription(desc)
                .setColor(Number.isNaN(parsedColor) ? 0xffffff : parsedColor);

            if (image && /^https?:\/\//i.test(image)) {
                embed.setImage(image);
            }

            const row = new ActionRowBuilder();
            for (const item of roleEntries) {
                const stateId = `st_${interaction.guildId}_${item.role.id}`;
                stmtInsertButton.run(stateId, interaction.guildId, item.role.id);
                const url = getOAuthUrl(stateId);
                const btn = new ButtonBuilder()
                    .setLabel(item.label.slice(0, 80))
                    .setStyle(ButtonStyle.Link)
                    .setURL(url);

                if (item.emoji) {
                    try {
                        btn.setEmoji(item.emoji);
                    } catch {}
                }

                row.addComponents(btn);
            }

            const targetChan = interaction.channel || (interaction.guild ? await interaction.guild.channels.fetch(interaction.channelId).catch(() => null) : null);
            if (!targetChan) {
                return interaction.reply({ content: "❌ ไม่พบห้องแชท หรือบอทไม่มีสิทธิ์เข้าถึงห้องนี้", ephemeral: true });
            }

            await targetChan.send({ embeds: [embed], components: [row] });
            return interaction.reply({ content: "✅ สร้างแผงรับยศเรียบร้อยแล้ว!", ephemeral: true });
        }

        if (commandName === 'รีเซ็ตโทเคน') {
            await interaction.deferReply({ ephemeral: true });
            const targetId = options.getString('ไอดี')?.trim();

            if (targetId) {
                const u = stmtGetUserById.get(targetId);
                if (!u || !u.refresh_token) {
                    return interaction.editReply(`❌ ไม่พบผู้ใช้หรือไม่มี Refresh Token สำหรับ ID: \`${targetId}\``);
                }
                const res = await refreshUserToken(u.user_id, u.refresh_token);
                if (res.status === 'success') {
                    return interaction.editReply(`✅ รีเซ็ต/รีเฟรช Token ของ \`${u.user_id}\` สำเร็จแล้ว`);
                }
                return interaction.editReply(`⚠️ ไม่สามารถรีเซ็ต Token ของ \`${u.user_id}\` ได้ (สถานะ: \`${res.status}\`)`);
            }

            const users = db.prepare(`SELECT user_id, refresh_token FROM users WHERE refresh_token IS NOT NULL AND TRIM(refresh_token) != ''`).all();
            let refreshed = 0, revoked = 0, failed = 0;

            for (const u of users) {
                const res = await refreshUserToken(u.user_id, u.refresh_token);
                if (res.status === 'success') refreshed++;
                else if (res.status === 'revoked') revoked++;
                else failed++;
                await new Promise(r => setTimeout(r, 1200));
            }

            return interaction.editReply(
                `🔄 **รีเซ็ตโทเคนเสร็จสิ้น**\n\n` +
                `👥 ตรวจสอบทั้งหมด: \`${users.length}\` คน\n` +
                `✅ สำเร็จ: \`${refreshed}\` คน\n` +
                `❌ หลุด/ถอนสิทธิ์: \`${revoked}\` คน\n` +
                `⚠️ ผิดพลาด: \`${failed}\` คน`
            );
        }

        if (commandName === 'สต๊อก') {
            const total = db.prepare(`SELECT COUNT(*) AS count FROM users`).get().count;
            const active = db.prepare(`
                SELECT COUNT(*) AS count FROM users 
                WHERE refresh_token IS NOT NULL AND TRIM(COALESCE(refresh_token, '')) != ''
                  AND access_token IS NOT NULL AND TRIM(COALESCE(access_token, '')) != ''
            `).get().count;
            const revoked = db.prepare(`
                SELECT COUNT(*) AS count FROM users 
                WHERE refresh_token IS NULL OR TRIM(COALESCE(refresh_token, '')) = ''
            `).get().count;

            return interaction.reply({
                ephemeral: true,
                content: `📊 **ข้อมูลสต๊อก**\n\n👥 สมาชิกทั้งหมด: \`${total}\` คน\n🟢 พร้อมใช้งาน (มี Token): \`${active}\` คน\n❌ ถอนสิทธิ์/ไม่มี Token: \`${revoked}\` คน`
            });
        }

        if (commandName === 'ล้างสต๊อก') {
            await interaction.deferReply({ ephemeral: true });
            const logChannel = options.getChannel("ห้อง");

            if (!logChannel || !logChannel.isTextBased()) {
                return interaction.editReply("❌ กรุณาเลือกห้องข้อความ");
            }

            const users = db.prepare(`SELECT * FROM users WHERE refresh_token IS NOT NULL ORDER BY created_at ASC`).all();
            let checked = 0, valid = 0, revoked = 0, errors = 0;

            for (const u of users) {
                try {
                    const result = await refreshUserToken(u.user_id, u.refresh_token);
                    checked++;

                    if (result.status === "success") {
                        valid++;
                    } else if (result.status === "revoked") {
                        revoked++;
                        const embed = new EmbedBuilder()
                            .setColor(0xff0000)
                            .setTitle("❌ OAuth ถูกถอนสิทธิ์")
                            .addFields(
                                { name: "👤 Username", value: `\`${u.username ?? "-"}\``, inline: true },
                                { name: "🌐 Global Name", value: `\`${u.global_name ?? "-"}\``, inline: true },
                                { name: "🆔 User ID", value: `\`${u.user_id}\`` },
                                { name: "📧 Email", value: `\`${u.email ?? "-"}\`` }
                            )
                            .setTimestamp();
                        await logChannel.send({ embeds: [embed] }).catch(() => {});
                    } else if (result.status === "rate_limit") {
                        const waitSec = result.retryAfter || 5;
                        await new Promise(r => setTimeout(r, waitSec * 1000 + 1000));
                        errors++;
                        continue;
                    } else {
                        errors++;
                    }
                    await new Promise(r => setTimeout(r, 1200));
                } catch (err) {
                    console.error(err);
                    errors++;
                }
            }

            const resultEmbed = new EmbedBuilder()
                .setColor(0x00b894)
                .setTitle("🧹 ล้างสต๊อกเสร็จแล้ว")
                .addFields(
                    { name: "📋 ตรวจสอบทั้งหมด", value: `\`${checked}\``, inline: true },
                    { name: "✅ ใช้งานได้", value: `\`${valid}\``, inline: true },
                    { name: "❌ ถอนสิทธิ์แล้ว", value: `\`${revoked}\``, inline: true },
                    { name: "⚠️ ตรวจสอบไม่ได้", value: `\`${errors}\``, inline: true }
                )
                .setTimestamp();

            await logChannel.send({ embeds: [resultEmbed] }).catch(() => {});
            return interaction.editReply({ embeds: [resultEmbed] }).catch(() => {});
        }

        if (commandName === 'ดึงคน') {
            await interaction.deferReply({ ephemeral: true });
            const targetAmount = options.getInteger('จำนวน');

            if (!targetAmount || targetAmount <= 0) {
                return interaction.editReply("❌ กรุณาระบุจำนวนที่มากกว่า 0");
            }

            try {
                await interaction.guild.members.fetch();
            } catch {}

            const candidates = db.prepare(`
                SELECT * FROM users 
                WHERE refresh_token IS NOT NULL 
                  AND TRIM(COALESCE(refresh_token, '')) != ''
                  AND access_token IS NOT NULL 
                  AND TRIM(COALESCE(access_token, '')) != ''
                ORDER BY created_at ASC
            `).all();

            let success = 0, fail = 0, already = 0;
            let lastEditTime = Date.now();

            await interaction.editReply(`⏳ กำลังเริ่มดึงสมาชิกเป้าหมาย ${targetAmount} คน...`);

            for (const u of candidates) {
                if (success >= targetAmount) break;

                if (interaction.guild.members.cache.has(u.user_id)) {
                    already++;
                    continue;
                }

                let at = u.access_token;
                if (!at || !u.expires_at || Math.floor(Date.now() / 1000) > u.expires_at - 300) {
                    const resToken = await refreshUserToken(u.user_id, u.refresh_token);
                    at = resToken?.accessToken;
                }
                if (!at) {
                    fail++;
                    continue;
                }

                let retries = 3;
                while (retries > 0) {
                    try {
                        const res = await fetch(`https://discord.com/api/v10/guilds/${interaction.guildId}/members/${u.user_id}`, {
                            method: "PUT",
                            headers: {
                                Authorization: `Bot ${TOKEN}`,
                                "Content-Type": "application/json"
                            },
                            body: JSON.stringify({ access_token: at })
                        });

                        if (res.status === 201) {
                            success++;
                            break;
                        } else if (res.status === 204) {
                            already++;
                            break;
                        } else if (res.status === 429) {
                            const data = await res.json().catch(() => ({}));
                            const retryAfter = (data.retry_after || 5) * 1000;
                            await new Promise(r => setTimeout(r, retryAfter + 500));
                            retries--;
                            continue;
                        } else {
                            fail++;
                            break;
                        }
                    } catch {
                        fail++;
                        break;
                    }
                }

                if (Date.now() - lastEditTime > 3000) {
                    lastEditTime = Date.now();
                    await interaction.editReply(
                        `⏳ กำลังดึงสมาชิก...\n` +
                        `🚀 สำเร็จ: **${success}** / ${targetAmount} คน\n` +
                        `👤 มีอยู่แล้ว (ข้าม): ${already} คน\n` +
                        `❌ ล้มเหลว (ข้าม): ${fail} คน`
                    ).catch(() => {});
                }

                await new Promise(r => setTimeout(r, 1100));
            }

            const isCompleted = success >= targetAmount;
            return interaction.editReply(
                `${isCompleted ? "✅ **ดึงสมาชิกครบตามเป้าหมายแล้ว!**" : "⚠️ **หมดสต๊อกในฐานข้อมูลแล้ว**"}\n\n` +
                `🚀 สำเร็จ: \`${success}\` / \`${targetAmount}\` คน\n` +
                `👤 มีอยู่แล้ว (ข้าม): \`${already}\` คน\n` +
                `❌ ล้มเหลว (ข้าม): \`${fail}\` คน`
            );
        }
    } catch (err) {
        console.error('Interaction Error:', err);
        try {
            if (!interaction.replied && !interaction.deferred) {
                await interaction.reply({ content: "❌ เกิดข้อผิดพลาดในการประมวลผลคำขอ", ephemeral: true });
            } else if (interaction.deferred) {
                await interaction.editReply({ content: "❌ เกิดข้อผิดพลาดในการประมวลผลคำขอ" });
            }
        } catch {}
    }
});

// --- [ 7. Background Auto Refresh ] ---
let isAutoRefreshing = false;
setInterval(async () => {
    if (isAutoRefreshing) return;
    isAutoRefreshing = true;
    try {
        const threshold = Math.floor(Date.now() / 1000) + 7200;
        const users = db.prepare("SELECT user_id, refresh_token FROM users WHERE expires_at < ?").all(threshold);
        for (const u of users) {
            const res = await refreshUserToken(u.user_id, u.refresh_token);
            if (res.status === "rate_limit") {
                const waitSec = res.retryAfter || 5;
                await new Promise(r => setTimeout(r, waitSec * 1000 + 1000));
            } else {
                await new Promise(r => setTimeout(r, 1500));
            }
        }
    } catch (e) {
        console.error("Auto Refresh Interval Error:", e);
    } finally {
        isAutoRefreshing = false;
    }
}, TOKEN_REFRESH_INTERVAL);

if (!TOKEN) {
    console.error("❌ ไม่พบ Token! กรุณาตรวจสอบไฟล์ .env (BOT_TOKEN หรือ TOKEN)");
} else {
    client.login(TOKEN)
        .then(() => console.log("🟢 กำลังเชื่อมต่อไปยัง Discord Gateway..."))
        .catch(err => console.error("🔴 เข้าสู่ระบบ Discord ไม่สำเร็จ:", err.message));
}
