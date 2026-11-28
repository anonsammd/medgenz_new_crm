(function () {
  var installButton = document.getElementById("installAppBtn");
  var offlineBanner = document.getElementById("offlineBanner");
  var updateBanner = document.getElementById("pwaUpdateBanner");
  var updateBtn = document.getElementById("pwaUpdateBtn");
  var deferredInstallPrompt = null;
  var waitingWorker = null;
  var refreshingForUpdate = false;

  function updateNetworkStatus() {
    if (offlineBanner) offlineBanner.style.display = navigator.onLine ? "none" : "flex";
  }

  window.addEventListener("online", function () {
    updateNetworkStatus();
    if (typeof window.handleConnectionRestored === "function") {
      window.handleConnectionRestored();
    } else if (typeof window.reloadLeads === "function" && window.CURRENT_USER_EMAIL) {
      window.reloadLeads();
    }
  });
  window.addEventListener("offline", updateNetworkStatus);
  updateNetworkStatus();

  window.addEventListener("beforeinstallprompt", function (event) {
    event.preventDefault();
    deferredInstallPrompt = event;
    if (installButton) installButton.style.display = "inline-flex";
  });

  window.addEventListener("appinstalled", function () {
    deferredInstallPrompt = null;
    if (installButton) installButton.style.display = "none";
  });

  if (installButton) {
    installButton.addEventListener("click", async function () {
      if (deferredInstallPrompt) {
        deferredInstallPrompt.prompt();
        await deferredInstallPrompt.userChoice;
        deferredInstallPrompt = null;
        installButton.style.display = "none";
        return;
      }
      var ua = navigator.userAgent || "";
      var isAppleMobile = /iPhone|iPad|iPod/i.test(ua);
      if (isAppleMobile) {
        alert("To install MedGenz CRM: tap the Share button in Safari, then choose 'Add to Home Screen'.");
      } else {
        alert("Use your browser menu and choose 'Install app' or 'Add to Home Screen'.");
      }
    });

    var appleMobile = /iPhone|iPad|iPod/i.test(navigator.userAgent || "");
    var standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone;
    if (appleMobile && !standalone) installButton.style.display = "inline-flex";
  }

  function showUpdateReady(worker) {
    waitingWorker = worker;
    if (updateBanner) updateBanner.style.display = "flex";
  }

  if (updateBtn) {
    updateBtn.addEventListener("click", function () {
      if (!waitingWorker) return;
      updateBtn.disabled = true;
      updateBtn.innerText = "Updating...";
      waitingWorker.postMessage({ type: "SKIP_WAITING" });
    });
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.addEventListener("controllerchange", function () {
      if (refreshingForUpdate) return;
      refreshingForUpdate = true;
      window.location.reload();
    });

    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/sw.js", { scope: "/" }).then(function (registration) {
        if (registration.waiting) {
          showUpdateReady(registration.waiting);
        }
        registration.addEventListener("updatefound", function () {
          var installing = registration.installing;
          if (!installing) return;
          installing.addEventListener("statechange", function () {
            if (installing.state === "installed" && navigator.serviceWorker.controller) {
              showUpdateReady(installing);
            }
          });
        });
      }).catch(function (error) {
        console.warn("PWA service worker registration failed:", error);
      });
    });
  }
})();
