import crypto from "node:crypto";

/**
 * Same-origin bridge for the static PWA -> Google Apps Script JSON API.
 * Manages encrypted HttpOnly session cookies, server-to-server API secret,
 * CSRF origin checks, timeouts, and safe error handling.
 */
const ALLOWED_METHODS = new Set([
  "createCRMLoginSession",
  "restoreCRMSession",
  "logoutCRMSession",
  "verifyAndGetCRMData",
  "updateLeadFollowupStatusCRM",
  "updateLeadCRM",
  "createNewLeadCRM",
  "createCRMEditRequest",
  "getCRMEditRequests",
  "reviewCRMEditRequest",
  "uploadLeadFileCRM",
  "initResumableUploadCRM",
  "uploadFileChunkCRM",
  "assignServiceUsersCRM",
  "addServiceLogCRM",
  "getServiceLogsCRM",
  "updateAMCSettingsCRM",
  "adminUpdateUserCRM",
  "getQuotationInitCRM",
  "adminSaveCatalogProductCRM",
  "adminUpdateQuotationCounterCRM",
  "generateQuotationCRM",
  "getPendingQuotationApprovalsCRM",
  "reviewQuotationApprovalCRM",
  "getApprovedQuotationPrintCRM",
  "extractPurchaseProductsCRM",
  "addPurchaseCustomItemCRM",
  "dispatchPurchaseItemCRM",
  "createPurchaseEditRequestCRM",
  "markProjectItemArrivedCRM",
  "createProjectEditRequestCRM",
  "addProjectDailyUpdateCRM",
  "getProjectDailyUpdatesCRM",
  "markProjectDailyUpdatesSeenCRM",
  "submitSlaDelayReasonCRM",
  "extendSlaDeadlineCRM",
  "handoverProjectToServiceCRM",
  "sendDepartmentChatCRM",
  "getDepartmentChatCRM",
  "markDepartmentChatSeenCRM",
  "getDriveCatalogsCRM",
]);

const POSITIONAL_AUTH_METHODS = new Set([
  "verifyAndGetCRMData",
  "getCRMEditRequests",
]);

const OBJECT_AUTH_METHODS = new Set([
  "updateLeadFollowupStatusCRM",
  "updateLeadCRM",
  "createNewLeadCRM",
  "createCRMEditRequest",
  "uploadLeadFileCRM",
  "initResumableUploadCRM",
  "uploadFileChunkCRM",
  "assignServiceUsersCRM",
  "addServiceLogCRM",
  "getServiceLogsCRM",
  "updateAMCSettingsCRM",
  "adminUpdateUserCRM",
  "getQuotationInitCRM",
  "adminSaveCatalogProductCRM",
  "adminUpdateQuotationCounterCRM",
  "generateQuotationCRM",
  "getPendingQuotationApprovalsCRM",
  "reviewQuotationApprovalCRM",
  "getApprovedQuotationPrintCRM",
  "extractPurchaseProductsCRM",
  "addPurchaseCustomItemCRM",
  "dispatchPurchaseItemCRM",
  "createPurchaseEditRequestCRM",
  "markProjectItemArrivedCRM",
  "createProjectEditRequestCRM",
  "addProjectDailyUpdateCRM",
  "getProjectDailyUpdatesCRM",
  "markProjectDailyUpdatesSeenCRM",
  "submitSlaDelayReasonCRM",
  "extendSlaDeadlineCRM",
  "handoverProjectToServiceCRM",
  "sendDepartmentChatCRM",
  "getDepartmentChatCRM",
  "markDepartmentChatSeenCRM",
  "getDriveCatalogsCRM",
]);

const COOKIE_NAME = "medgenz_crm_session";
const SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;
const MAX_REQUEST_BYTES = 5.9 * 1024 * 1024;
const UPSTREAM_TIMEOUT_MS = 25000;

function getCookieKey(env) {
  const seed = env.CRM_COOKIE_SECRET || env.CRM_API_SECRET || env.GAS_WEB_APP_URL || "medgenz-fallback-dev-key";
  return crypto.createHash("sha256").update(String(seed)).digest();
}

function encryptSessionCookie(sessionObj, env) {
  const key = getCookieKey(env);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(sessionObj), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return [
    iv.toString("base64url"),
    tag.toString("base64url"),
    encrypted.toString("base64url"),
  ].join(".");
}

function decryptSessionCookie(rawValue, env) {
  if (!rawValue || typeof rawValue !== "string") return null;
  const parts = rawValue.split(".");
  if (parts.length !== 3) return null;
  try {
    const key = getCookieKey(env);
    const iv = Buffer.from(parts[0], "base64url");
    const tag = Buffer.from(parts[1], "base64url");
    const encrypted = Buffer.from(parts[2], "base64url");
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    const parsed = JSON.parse(decrypted.toString("utf8"));
    if (!parsed || !parsed.email || !parsed.token || String(parsed.token).indexOf("mzc_") !== 0) {
      return null;
    }
    if (parsed.expiresAt && Number(parsed.expiresAt) <= Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of String(cookieHeader).split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    cookies[name] = val;
  }
  return cookies;
}

function isHttpsRequest(request) {
  const xfProto = (request.headers.get("x-forwarded-proto") || "").toLowerCase();
  if (xfProto === "https") return true;
  try {
    return new URL(request.url).protocol === "https:";
  } catch {
    return false;
  }
}

function buildSetCookieHeader(value, maxAgeSeconds, request) {
  const secure = isHttpsRequest(request) ? "; Secure" : "";
  return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`;
}

function checkSameOrigin(request) {
  const origin = request.headers.get("origin");
  if (!origin) return true;
  try {
    const originHost = new URL(origin).host.toLowerCase();
    const expectedHost = (
      request.headers.get("x-forwarded-host") ||
      request.headers.get("host") ||
      new URL(request.url).host
    ).toLowerCase();
    return originHost === expectedHost;
  } catch {
    return false;
  }
}

function hashClientIp(request) {
  const ip =
    request.headers.get("x-nf-client-connection-ip") ||
    (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() ||
    "";
  if (!ip) return "";
  return crypto.createHash("sha256").update(ip).digest("base64url").slice(0, 24);
}

async function callAppsScript(gasUrl, apiSecret, method, args, fetchImpl = fetch) {
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  try {
    const upstream = await fetchImpl(gasUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json; charset=utf-8" },
      body: JSON.stringify({
        apiSecret: apiSecret || "",
        method,
        args,
      }),
      redirect: "follow",
      signal: controller.signal,
    });

    const text = await upstream.text();
    let result;
    try {
      result = JSON.parse(text);
    } catch {
      const looksLikeHtml = /^\s*</.test(text);
      throw new Error(
        looksLikeHtml
          ? "Google Apps Script returned HTML instead of JSON. Confirm the Web App is deployed for anonymous access ('Anyone') and GAS_WEB_APP_URL ends in /exec."
          : "Google Apps Script returned an unreadable non-JSON response."
      );
    }
    return { ok: upstream.ok, status: upstream.status, result };
  } catch (error) {
    if (error && error.name === "AbortError") {
      const timeoutErr = new Error("CRM backend timed out while processing the request. Please retry.");
      timeoutErr.statusCode = 504;
      throw timeoutErr;
    }
    throw error;
  } finally {
    clearTimeout(timeoutId);
  }
}

export function createCrmHandler({ env = process.env, fetchImpl = fetch } = {}) {
  return async (request) => {
    if (request.method !== "POST") {
      return Response.json({ ok: false, error: "Method not allowed." }, { status: 405 });
    }

    if (!checkSameOrigin(request)) {
      return Response.json({ ok: false, error: "Cross-origin request blocked." }, { status: 403 });
    }

    const gasUrl = (env.GAS_WEB_APP_URL || "").trim();
    if (!gasUrl || gasUrl.indexOf("REPLACE_WITH_DEPLOYMENT_ID") !== -1) {
      return Response.json({
        ok: false,
        error: "CRM backend is not configured. Add GAS_WEB_APP_URL to Netlify environment variables and redeploy.",
      }, { status: 503 });
    }

    const apiSecret = (env.CRM_API_SECRET || "").trim();
    if (!apiSecret) {
      return Response.json({
        ok: false,
        error: "CRM API bridge secret is not configured. Add CRM_API_SECRET to Netlify environment variables and Apps Script Script Properties.",
      }, { status: 503 });
    }

    let payload;
    try {
      const raw = await request.text();
      if (raw.length > MAX_REQUEST_BYTES) {
        return Response.json({ ok: false, error: "Request payload exceeds 4 MB single-upload limit." }, { status: 413 });
      }
      payload = JSON.parse(raw || "{}");
    } catch {
      return Response.json({ ok: false, error: "Invalid JSON request body." }, { status: 400 });
    }

    const method = String((payload && payload.method) || "");
    if (!payload || !ALLOWED_METHODS.has(method) || !Array.isArray(payload.args)) {
      return Response.json({ ok: false, error: "Unsupported CRM operation." }, { status: 400 });
    }

    const cookies = parseCookies(request.headers.get("cookie"));
    const cookieSession = decryptSessionCookie(cookies[COOKIE_NAME], env);
    let args = payload.args.slice();
    const responseHeaders = new Headers({
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      "Pragma": "no-cache",
    });

    try {
      if (method === "createCRMLoginSession") {
        const ipHash = hashClientIp(request);
        const loginArgs = [args[0], args[1], ipHash ? { ipHash } : {}];
        const { ok, result } = await callAppsScript(gasUrl, apiSecret, "createCRMLoginSession", loginArgs, fetchImpl);
        if (!ok || !result || !result.ok || !result.data || !result.data.token) {
          return Response.json(result || { ok: false, error: "Login failed." }, { status: ok ? 401 : 502 });
        }
        const sessionPayload = {
          email: result.data.userEmail,
          token: result.data.token,
          expiresAt: result.data.expiresAt || (Date.now() + SESSION_MAX_AGE_SECONDS * 1000),
        };
        const sealedCookie = encryptSessionCookie(sessionPayload, env);
        responseHeaders.set("Set-Cookie", buildSetCookieHeader(sealedCookie, SESSION_MAX_AGE_SECONDS, request));
        // Strip raw session token from browser-visible JSON.
        const safeData = {
          authenticated: true,
          userEmail: result.data.userEmail,
          expiresAt: sessionPayload.expiresAt,
          data: result.data.data,
        };
        return Response.json({ ok: true, data: safeData }, { status: 200, headers: responseHeaders });
      }

      if (method === "restoreCRMSession") {
        if (!cookieSession) {
          return Response.json({ ok: false, error: "No active session.", code: "NO_SESSION" }, { status: 401, headers: responseHeaders });
        }
        const { ok, result } = await callAppsScript(
          gasUrl,
          apiSecret,
          "verifyAndGetCRMData",
          [cookieSession.email, cookieSession.token],
          fetchImpl
        );
        if (!ok || !result) {
          return Response.json({ ok: false, error: "Could not restore session from CRM backend." }, { status: 502, headers: responseHeaders });
        }
        if (!result.ok) {
          const msg = String(result.error || "Session expired.");
          if (/session has expired|invalid email/i.test(msg)) {
            responseHeaders.set("Set-Cookie", buildSetCookieHeader("", 0, request));
            return Response.json({ ok: false, error: msg, code: "SESSION_EXPIRED" }, { status: 401, headers: responseHeaders });
          }
          return Response.json(result, { status: 502, headers: responseHeaders });
        }
        const refreshed = encryptSessionCookie({
          email: cookieSession.email,
          token: cookieSession.token,
          expiresAt: Date.now() + SESSION_MAX_AGE_SECONDS * 1000,
        }, env);
        responseHeaders.set("Set-Cookie", buildSetCookieHeader(refreshed, SESSION_MAX_AGE_SECONDS, request));
        return Response.json({
          ok: true,
          data: {
            authenticated: true,
            userEmail: cookieSession.email,
            data: result.data,
          },
        }, { status: 200, headers: responseHeaders });
      }

      if (method === "logoutCRMSession") {
        const logoutEmail = cookieSession ? cookieSession.email : (args[0] || "");
        const logoutToken = cookieSession ? cookieSession.token : (args[1] || "");
        responseHeaders.set("Set-Cookie", buildSetCookieHeader("", 0, request));
        if (logoutEmail && logoutToken) {
          try {
            await callAppsScript(gasUrl, apiSecret, "logoutCRMSession", [logoutEmail, logoutToken], fetchImpl);
          } catch {
            // Cookie is already cleared; ignore upstream failure on logout.
          }
        }
        return Response.json({ ok: true, data: { success: true } }, { status: 200, headers: responseHeaders });
      }

      // Inject authenticated HttpOnly cookie credentials for protected CRM operations.
      if (POSITIONAL_AUTH_METHODS.has(method)) {
        if (cookieSession) {
          args = [cookieSession.email, cookieSession.token];
        } else if (!args[0] || !args[1] || String(args[1]).indexOf("mzc_") !== 0) {
          return Response.json({ ok: false, error: "Your session has expired. Please log in again.", code: "NO_SESSION" }, { status: 401, headers: responseHeaders });
        }
      } else if (method === "reviewCRMEditRequest") {
        if (cookieSession) {
          if (args.length <= 3) {
            args = [cookieSession.email, cookieSession.token, args[0], args[1], args[2]];
          } else {
            args[0] = cookieSession.email;
            args[1] = cookieSession.token;
          }
        } else if (!args[0] || !args[1] || String(args[1]).indexOf("mzc_") !== 0) {
          return Response.json({ ok: false, error: "Your session has expired. Please log in again.", code: "NO_SESSION" }, { status: 401, headers: responseHeaders });
        }
      } else if (OBJECT_AUTH_METHODS.has(method)) {
        const obj = args[0] && typeof args[0] === "object" && !Array.isArray(args[0]) ? Object.assign({}, args[0]) : null;
        if (!obj) {
          return Response.json({ ok: false, error: "Invalid request payload." }, { status: 400, headers: responseHeaders });
        }
        if (cookieSession) {
          obj.userEmail = cookieSession.email;
          obj.userPin = cookieSession.token;
        } else if (!obj.userEmail || !obj.userPin || String(obj.userPin).indexOf("mzc_") !== 0) {
          return Response.json({ ok: false, error: "Your session has expired. Please log in again.", code: "NO_SESSION" }, { status: 401, headers: responseHeaders });
        }
        args[0] = obj;
      }

      const { ok, result } = await callAppsScript(gasUrl, apiSecret, method, args, fetchImpl);
      if (result && !result.ok && /session has expired/i.test(String(result.error || ""))) {
        responseHeaders.set("Set-Cookie", buildSetCookieHeader("", 0, request));
        return Response.json({ ok: false, error: result.error, code: "SESSION_EXPIRED" }, { status: 401, headers: responseHeaders });
      }
      return Response.json(result, { status: ok ? 200 : 502, headers: responseHeaders });
    } catch (error) {
      const status = error && error.statusCode ? error.statusCode : 502;
      return Response.json({
        ok: false,
        error: error && error.message ? error.message : "Could not reach the Google Apps Script backend.",
      }, { status, headers: responseHeaders });
    }
  };
}

export default createCrmHandler();
