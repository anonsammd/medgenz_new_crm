import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const outDir = path.join(root, "netlify", "public");
const appsScriptDir = path.join(root, "apps-script");
export async function buildPwa({
  outDir = path.join(root, "netlify", "public"),
  apiEndpoint = "/.netlify/functions/crm",
} = {}) {
  const read = (name) => fs.readFile(path.join(appsScriptDir, name), "utf8");

  const bridge = `
<script>
window.__MEDGENZ_NETLIFY_PWA__ = true;
window.__MEDGENZ_API_ENDPOINT__ = ${JSON.stringify(apiEndpoint)};
(function installAppsScriptTransportBridge() {
  if (window.google && window.google.script && window.google.script.run) return;
  window.google = window.google || {};
  window.google.script = window.google.script || {};

  var LONG_METHODS = {
    uploadLeadFileCRM: 65000,
    initResumableUploadCRM: 35000,
    uploadFileChunkCRM: 65000,
    updateLeadCRM: 45000,
    addServiceLogCRM: 45000,
    generateQuotationCRM: 45000
  };

  function createRunner() {
    var onSuccess = function () {};
    var onFailure = function () {};
    var proxy;
    var chain = {
      withSuccessHandler: function (callback) { onSuccess = typeof callback === "function" ? callback : function () {}; return proxy; },
      withFailureHandler: function (callback) { onFailure = typeof callback === "function" ? callback : function () {}; return proxy; }
    };
    proxy = new Proxy(chain, {
      get: function (target, property) {
        if (Object.prototype.hasOwnProperty.call(target, property)) return target[property];
        if (typeof property !== "string") return undefined;
        return function () {
          var args = Array.prototype.slice.call(arguments);
          var timeoutMs = LONG_METHODS[property] || 30000;
          var controller = typeof AbortController === "function" ? new AbortController() : null;
          var timer = controller ? setTimeout(function () { controller.abort(); }, timeoutMs) : null;

          fetch(window.__MEDGENZ_API_ENDPOINT__ || "/.netlify/functions/crm", {
            method: "POST",
            credentials: "same-origin",
            headers: {
              "Content-Type": "application/json",
              "X-Requested-With": "MedGenz-CRM"
            },
            body: JSON.stringify({ method: property, args: args }),
            signal: controller ? controller.signal : undefined
          }).then(function (response) {
            return response.text().then(function (text) {
              var payload;
              try { payload = JSON.parse(text); } catch (parseError) {
                var parseErr = new Error(
                  response.status === 404
                    ? "CRM API endpoint was not found (404). Confirm serverless functions are deployed."
                    : ("The CRM server returned an unreadable response (HTTP " + response.status + "). Check the serverless function and Apps Script deployment.")
                );
                parseErr.status = response.status;
                throw parseErr;
              }
              if (!response.ok || !payload.ok) {
                var err = new Error(payload.error || ("Server error " + response.status));
                err.status = response.status;
                err.code = payload.code || "";
                throw err;
              }
              return payload.data;
            });
          }).then(onSuccess).catch(function (error) {
            var isAbort = error && error.name === "AbortError";
            onFailure({
              message: isAbort ? "Request timed out. Check your connection and retry." : (error && error.message ? error.message : "Network request failed."),
              status: error && error.status ? error.status : 0,
              code: error && error.code ? error.code : (isAbort ? "TIMEOUT" : "")
            });
          }).finally(function () {
            if (timer) clearTimeout(timer);
          });
        };
      }
    });
    return proxy;
  }

  Object.defineProperty(window.google.script, "run", {
    configurable: false,
    enumerable: true,
    get: createRunner
  });
})();
</script>`;

  let html = await read("Index.html");
  const styles = await read("Styles.html");
  const clientScript = await read("ClientScript.html");
  html = html.replace("<?!= include('Styles'); ?>", styles);
  html = html.replace("<?!= include('ClientScript'); ?>", bridge + "\n" + clientScript + "\n<script src=\"/pwa-runtime.js\" defer></script>");
  html = html.replace('<base target="_top">', '<base href="/">');
  html = html.replace(
    '<meta name="theme-color" content="#080c13">',
    '<meta name="theme-color" content="#080c13">\n' +
    '  <meta name="mobile-web-app-capable" content="yes">\n' +
    '  <meta name="apple-mobile-web-app-capable" content="yes">\n' +
    '  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">\n' +
    '  <meta name="apple-mobile-web-app-title" content="MedGenz CRM">\n' +
    '  <link rel="manifest" href="/manifest.webmanifest">\n' +
    '  <link rel="apple-touch-icon" href="/icons/icon-192.png">\n' +
    '  <link rel="shortcut icon" href="/icons/icon-192.png">\n' +
    '  <link rel="icon" type="image/png" sizes="192x192" href="/icons/icon-192.png">\n' +
    '  <link rel="icon" type="image/png" sizes="512x512" href="/icons/icon-512.png">'
  );
  html = html.replace(/[ \t]+$/gm, "");
  await fs.mkdir(outDir, { recursive: true });
  await fs.writeFile(path.join(outDir, "index.html"), html);
  console.log("Built PWA at " + path.relative(root, path.join(outDir, "index.html")));
}

const isDirectRun = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectRun) {
  await buildPwa();
}
