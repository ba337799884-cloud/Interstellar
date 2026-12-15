import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { server as wisp } from "@mercuryworkshop/wisp-js/server";
import chalk from "chalk";
import cookieParser from "cookie-parser";
import express from "express";
import basicAuth from "express-basic-auth";
import config from "../config.js";
// import { mountAnalytics } from "./analytics.js";
import { mountGhGames } from "./games.js";
import { createBlockVerdict, setupFiltering } from "./filtering/index.js";
import { mountMasqr } from "./Masqr.js";
import { injectVersionInfo, resolveVersionInfo } from "./version.js";

console.log(chalk.yellow("🚀 Starting server..."));

const NETLIFY = process.argv.includes("--netlify");

const require = createRequire(import.meta.url);
const __dirname = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

const DIST_DIR = path.join(__dirname, "dist");
const STATIC_DIR = path.join(__dirname, "static");

const VENDOR_MAP_PATH = path.join(DIST_DIR, ".runtime", "vendor-map.cjs");
const vendorMap = existsSync(VENDOR_MAP_PATH) ? require(VENDOR_MAP_PATH) : null;

if (!vendorMap && process.env.VERCEL) {
  throw new Error("dist/.runtime/vendor-map.cjs is missing on Vercel. The build did not run before the function was packaged.");
}

if (NETLIFY && !vendorMap?.netlify) {
  console.log(chalk.red("--netlify needs a Netlify build in dist/. Run `pnpm build:netlify` first."));
  process.exit(1);
}
if (!NETLIFY && vendorMap?.netlify) {
  console.log(chalk.red("dist/ is a Netlify build (no server-side Wisp). Run `pnpm start:netlify` to preview it, or `pnpm build` for the normal server build."));
  process.exit(1);
}

const SERVE_DIR = vendorMap ? DIST_DIR : STATIC_DIR;
console.log(chalk.blue(`Serving from ${path.relative(__dirname, SERVE_DIR)}/`));
if (vendorMap) {
  console.log(chalk.blue(`Build ${vendorMap.build}, proxy scope ${vendorMap.scopes.uv}, scramjet ${vendorMap.scopes.scramjet}`));
} else if (existsSync(DIST_DIR)) {
  console.log(chalk.yellow("dist/ exists but has no .runtime/vendor-map.cjs, run `pnpm build`. Falling back to static/."));
}

const server = http.createServer();
const app = express();

function resolvePort() {
  const args = process.argv.slice(2);
  let flag = null;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--port" || arg === "-p") flag = args[i + 1];
    else if (arg.startsWith("--port=")) flag = arg.slice("--port=".length);
    else continue;

    if (!/^\d+$/.test(flag ?? "") || Number(flag) < 1 || Number(flag) > 65535) {
      console.log(chalk.red(`Invalid port ${JSON.stringify(flag ?? null)}, expected 1-65535.`));
      process.exit(1);
    }
    break;
  }

  return flag ? Number(flag) : process.env.PORT || 8080;
}

const PORT = resolvePort();

wisp.options.allow_loopback_ips = false;
wisp.options.allow_private_ips = false;

const escapeRegExp = text => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const blockedSiteMatchers = config.blockedSites.map(host => new RegExp(`(^|\\.)${escapeRegExp(host.trim().toLowerCase())}$`, "i"));
wisp.options.hostname_blacklist = blockedSiteMatchers.length ? blockedSiteMatchers : null;

const filteringState = await setupFiltering({ wisp, filtering: config.filtering });
const blockVerdict = createBlockVerdict({ blocklist: blockedSiteMatchers, policy: filteringState.policy });

if (NETLIFY) console.log(chalk.yellow("Netlify preview: static files only (plus the /gh-games proxy, which Netlify does with _redirects). No Wisp, password protection or Masqr, as on a static host."));

if (!NETLIFY && config.challenge !== false) {
  console.log(chalk.green("🔒 Password protection is enabled."));
  app.use(basicAuth({ users: config.users, challenge: true }));
}

let masqr = null;
if (!NETLIFY && config.masqr?.enabled) {
  masqr = mountMasqr(app, {
    decoyBase: path.join(STATIC_DIR, "decoy"),
    decoySet: config.masqr.decoy ?? "default",
    searchTrigger: process.env.MASQR_SEARCH_TRIGGER ?? config.masqr.searchTrigger ?? null,
    sites: config.masqr.sites ?? [],
    decoyOnly: config.masqr.decoyOnly === true,
    secureCookie: config.masqr.secureCookie !== false,
    sessionMs: (config.masqr.sessionDays ?? 30) * 24 * 60 * 60 * 1000,
  });
  console.log(chalk.green("🔑 Masqr gate is enabled"));
}

mountGhGames(app);

app.use(cookieParser());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Google OAuth is independent of the proxy routes and Wisp upgrade handler.
const AUTH_COOKIE_SECURE = req => req.secure || req.get("x-forwarded-proto") === "https";
const AUTH_COOKIE_OPTIONS = req => ({
  httpOnly: true,
  secure: AUTH_COOKIE_SECURE(req),
  sameSite: "lax",
  path: "/",
});
const signAuthValue = value =>
  createHmac("sha256", process.env.GOOGLE_SESSION_SECRET).update(value).digest("base64url");

function readAuthSession(value) {
  if (!value || !process.env.GOOGLE_SESSION_SECRET) return null;
  const separator = value.lastIndexOf(".");
  if (separator < 1) return null;
  const payload = value.slice(0, separator);
  const signature = value.slice(separator + 1);
  const expected = signAuthValue(payload);
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length || !timingSafeEqual(actualBuffer, expectedBuffer)) return null;
  try {
    const session = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return session.expiresAt > Date.now() ? session.user : null;
  } catch {
    return null;
  }
}

app.get("/auth/google", (req, res) => {
  const { GOOGLE_CLIENT_ID, GOOGLE_REDIRECT_URI, GOOGLE_SESSION_SECRET } = process.env;
  if (!GOOGLE_CLIENT_ID || !GOOGLE_REDIRECT_URI || !GOOGLE_SESSION_SECRET) {
    return res.status(503).send("Google sign-in is not configured. Set GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, and GOOGLE_SESSION_SECRET.");
  }
  const state = randomBytes(32).toString("base64url");
  res.cookie("google_oauth_state", state, {
    ...AUTH_COOKIE_OPTIONS(req),
    maxAge: 10 * 60 * 1000,
  });
  const googleUrl = new URL("https://accounts.google.com/o/oauth2/v2/auth");
  googleUrl.search = new URLSearchParams({
    client_id: GOOGLE_CLIENT_ID,
    redirect_uri: GOOGLE_REDIRECT_URI,
    response_type: "code",
    scope: "openid email profile",
    state,
    prompt: "select_account",
  }).toString();
  return res.redirect(302, googleUrl.toString());
});

app.get("/auth/google/callback", async (req, res) => {
  const { GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, GOOGLE_SESSION_SECRET } = process.env;
  const stateCookie = req.cookies.google_oauth_state;
  res.clearCookie("google_oauth_state", AUTH_COOKIE_OPTIONS(req));
  if (!GOOGLE_CLIENT_ID || !GOOGLE_CLIENT_SECRET || !GOOGLE_REDIRECT_URI || !GOOGLE_SESSION_SECRET) {
    return res.status(503).send("Google sign-in is not configured on the server.");
  }
  if (req.query.error) return res.status(400).send("Google sign-in was cancelled or denied.");
  if (!req.query.code || typeof req.query.code !== "string" || !stateCookie || typeof req.query.state !== "string" || req.query.state !== stateCookie) {
    return res.status(400).send("Google sign-in could not be verified. Please try again.");
  }

  try {
    const tokenResponse = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        code: req.query.code,
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        redirect_uri: GOOGLE_REDIRECT_URI,
        grant_type: "authorization_code",
      }),
    });
    if (!tokenResponse.ok) throw new Error("Google token exchange failed.");
    const tokenData = await tokenResponse.json();
    if (!tokenData.access_token) throw new Error("Google did not return an access token.");

    const profileResponse = await fetch("https://www.googleapis.com/oauth2/v2/userinfo", {
      headers: { Authorization: `Bearer ${tokenData.access_token}` },
    });
    if (!profileResponse.ok) throw new Error("Google profile lookup failed.");
    const profile = await profileResponse.json();
    if (!profile.id || !profile.email || profile.verified_email !== true) {
      throw new Error("Google did not return a verified account.");
    }

    const payload = Buffer.from(JSON.stringify({
      user: { id: String(profile.id), email: String(profile.email), name: String(profile.name ?? ""), picture: String(profile.picture ?? "") },
      expiresAt: Date.now() + 7 * 24 * 60 * 60 * 1000,
    })).toString("base64url");
    const sessionCookie = `${payload}.${signAuthValue(payload)}`;
    res.cookie("interstellar_session", sessionCookie, {
      ...AUTH_COOKIE_OPTIONS(req),
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });
    return res.redirect(302, "/");
  } catch (error) {
    console.error("Google sign-in failed:", error.message);
    return res.status(502).send("Google sign-in failed. Please try again.");
  }
});

app.get("/auth/me", (req, res) => {
  const user = readAuthSession(req.cookies.interstellar_session);
  if (!user) {
    res.clearCookie("interstellar_session", AUTH_COOKIE_OPTIONS(req));
    return res.status(401).json({ authenticated: false });
  }
  return res.set("Cache-Control", "no-store").json({ authenticated: true, user });
});

app.post("/auth/logout", (_req, res) => {
  res.clearCookie("interstellar_session", {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    path: "/",
  });
  return res.sendStatus(204);
});


const cacheEnabled = config.cache?.enabled === true;
const useAssetCache = cacheEnabled && Boolean(vendorMap?.build);
if (cacheEnabled) {
  console.log(useAssetCache ? chalk.green("📦 Asset caching is enabled (assets cached until the HTML changes)") : chalk.yellow("config.cache.enabled is set but this is not a dist build, so caching is off. Run `pnpm build`."));
}
const REVALIDATE = "no-cache";
const IMMUTABLE = "public, max-age=31536000, immutable";
const buildMarker = useAssetCache ? `.${vendorMap.build}` : null;

function cacheControlFor(filePath) {
  return filePath.includes(buildMarker) ? IMMUTABLE : REVALIDATE;
}

const jsStaticOptions = {
  setHeaders: (res, filePath) => {
    if (useAssetCache && filePath.startsWith(SERVE_DIR)) res.setHeader("Cache-Control", cacheControlFor(filePath));
    const ext = path.extname(filePath);
    if (ext === ".js" || ext === ".mjs") {
      res.type("text/javascript");
      res.setHeader("Service-Worker-Allowed", "/");
    } else if (ext === ".wasm") {
      res.type("application/wasm");
    }
  },
};

app.use("/.runtime", (_req, res) => {
  res.sendStatus(404);
});

if (!NETLIFY) app.post("/filter/verdict", async (req, res) => {
  const host = typeof req.body?.host === "string" ? req.body.host.slice(0, 254) : "";
  res.set("Cache-Control", "no-store").json(await blockVerdict(host));
});

// if (vendorMap?.analytics) mountAnalytics(app, vendorMap.analytics);

if (!vendorMap) {
  try {
    const info = await resolveVersionInfo();
    const settingsHtml = injectVersionInfo(readFileSync(path.join(SERVE_DIR, "settings.html"), "utf8"), info).html;
    const sendSettings = (_req, res) => res.type("html").send(settingsHtml);
    app.get("/settings", sendSettings);
    app.get("/settings.html", sendSettings);
  } catch (err) {
    console.warn(chalk.yellow(`Settings version injection skipped, serving placeholders: ${err.message}`));
  }
}

app.use(express.static(SERVE_DIR, { ...jsStaticOptions, dotfiles: "ignore" }));

if (!vendorMap) {
  const { epoxyPath } = require("@mercuryworkshop/epoxy-transport");
  const { baremuxPath } = require("@mercuryworkshop/bare-mux/node");
  const { libcurlPath } = require("@mercuryworkshop/libcurl-transport");
  const { uvPath } = require("@titaniumnetwork-dev/ultraviolet");
  const { scramjetPath } = require("@useinterstellar/scramjet/path");

  app.use("/epoxy/", express.static(epoxyPath));
  app.use("/libcurl/", express.static(libcurlPath));
  app.use("/baremux/", express.static(baremuxPath));
  app.use("/assets/ultraviolet/", express.static(uvPath, jsStaticOptions));
  app.use("/assets/scramjet/", express.static(scramjetPath, jsStaticOptions));
}

const routes = [
  { path: "/apps", file: "apps.html" },
  { path: "/games", file: "games.html" },
  { path: "/play.html", file: "games.html" },
  { path: "/settings", file: "settings.html" },
  { path: "/tabs", file: "tabs.html" },
  { path: "/home", file: "home.html" },
  { path: "/", file: "index.html" },
];

// In dist the build randomizes the page routes and records them in the vendor map, so serve each
// page at its opaque path (build id vendorMap.routes). "/" and "/play.html" have no entry and stay
// clean. In static/dev vendorMap is null, so the clean routes are used as-is.
routes.forEach(route => {
  const servePath = vendorMap?.routes?.[route.path] || route.path;
  app.get(servePath, (_req, res) => {
    if (useAssetCache) res.setHeader("Cache-Control", REVALIDATE);
    res.sendFile(path.join(SERVE_DIR, route.file));
  });
});

app.use((_req, res) => {
  res.status(404).sendFile(path.join(SERVE_DIR, "404.html"));
});

app.use((err, _req, res, _next) => {
  console.error(err.stack);
  res.status(500).sendFile(path.join(SERVE_DIR, "404.html"));
});

server.on("request", (req, res) => {
  app(req, res);
});

const WISP_PATH = vendorMap?.wisp ?? "/wisp/";

server.on("upgrade", (req, socket, head) => {
  if (NETLIFY) return socket.destroy();
  if (masqr && masqr.isGated(req) && !masqr.isAuthorized(req)) return socket.destroy();
  if (new URL(req.url, "http://localhost").pathname !== WISP_PATH) return socket.destroy();
  wisp.routeRequest(req, socket, head);
});

server.on("listening", () => {
  console.log(chalk.green(`🌍 Server is running on http://localhost:${PORT}`));
});

server.listen({ port: PORT });
