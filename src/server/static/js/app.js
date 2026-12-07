"use strict";

(() => {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const icons = {success: "✓", error: "✗", warning: "⚠", info: "ℹ"};
  const active = new Map();
  const queued = [];
  let nextID = 0;

  const removeToast = (id, immediate = false) => {
    const entry = active.get(id);
    if (!entry) return;
    window.clearTimeout(entry.timer);
    active.delete(id);
    if (immediate) entry.element.remove();
    else {
      entry.element.classList.add("toast-removing");
      entry.element.addEventListener("transitionend", () => entry.element.remove(), {once: true});
      window.setTimeout(() => entry.element.remove(), 250);
    }
    while (active.size < 5 && queued.length) queued.shift()();
  };

  const dismissToast = id => removeToast(id);
  const dismissAllToasts = () => {
    queued.length = 0;
    for (const id of active.keys()) removeToast(id, true);
  };

  const showToast = (message, type = "info") => {
    const safeType = Object.hasOwn(icons, type) ? type : "info";
    const id = `toast-${++nextID}`;
    const render = () => {
      const duration = safeType === "error" ? 0 : Number(safeType === "warning"
        ? container.dataset.toastWarningDuration
        : container.dataset.toastDuration) * 1000;
      const element = document.createElement("div");
      element.className = `toast toast-${safeType}`;
      element.setAttribute("role", "alert");
      element.setAttribute("aria-live", "polite");
      const icon = document.createElement("span");
      icon.className = "toast-icon";
      icon.setAttribute("aria-hidden", "true");
      icon.textContent = icons[safeType];
      const text = document.createElement("span");
      text.className = "toast-message";
      text.textContent = String(message);
      const close = document.createElement("button");
      close.className = "toast-close";
      close.type = "button";
      close.setAttribute("aria-label", container.dataset.toastDismiss || "Dismiss notification");
      close.textContent = "×";
      element.append(icon, text, close);
      if (duration > 0) {
        const progress = document.createElement("span");
        progress.className = "toast-progress";
        progress.setAttribute("aria-hidden", "true");
        element.append(progress);
      }
      container.prepend(element);
      const entry = {element, timer: 0, remaining: duration, started: 0};
      active.set(id, entry);
      const start = () => {
        if (entry.timer || entry.remaining <= 0 || element.matches(":hover, :focus-within")) return;
        entry.started = Date.now();
        entry.timer = window.setTimeout(() => removeToast(id), entry.remaining);
      };
      const pause = () => {
        if (!entry.timer) return;
        window.clearTimeout(entry.timer);
        entry.timer = 0;
        entry.remaining = Math.max(0, entry.remaining - (Date.now() - entry.started));
      };
      element.addEventListener("mouseenter", pause);
      element.addEventListener("mouseleave", start);
      element.addEventListener("focusin", pause);
      element.addEventListener("focusout", event => {
        if (!element.contains(event.relatedTarget)) start();
      });
      close.addEventListener("click", event => { event.stopPropagation(); removeToast(id); });
      element.addEventListener("click", () => removeToast(id));
      start();
    };
    if (active.size >= 5) queued.push(render);
    else render();
    return id;
  };

  document.addEventListener("keydown", event => {
    if (event.key !== "Escape") return;
    const latest = [...active.keys()].at(-1);
    if (latest) removeToast(latest);
  });
  window.showToast = showToast;
  window.dismissToast = dismissToast;
  window.dismissAllToasts = dismissAllToasts;
})();

(() => {
  const form = document.querySelector("[data-passkey-assertion]");
  if (!form) return;

  const error = form.querySelector("[data-passkey-error]");
  const decode = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    return Uint8Array.from(atob(padded), character => character.charCodeAt(0));
  };
  const encode = value => {
    if (!value) return null;
    const bytes = new Uint8Array(value);
    let binary = "";
    bytes.forEach(byte => { binary += String.fromCharCode(byte); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const serialize = credential => ({
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    response: {
      clientDataJSON: encode(credential.response.clientDataJSON),
      authenticatorData: encode(credential.response.authenticatorData),
      signature: encode(credential.response.signature),
      userHandle: encode(credential.response.userHandle),
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  });

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials?.get) {
      if (error) error.textContent = "This browser cannot sign in with a passkey.";
      window.setSubmitBusy(form, false);
      return;
    }
    try {
      const csrf = form.elements.namedItem("csrf_token").value;
      const challengeResponse = await fetch(form.dataset.challengeUrl, {
        method: "POST",
        credentials: "same-origin",
        headers: {"Content-Type": "application/json", "X-CSRF-Token": csrf},
        body: "{}",
      });
      const envelope = await challengeResponse.json();
      if (!challengeResponse.ok || !envelope.data?.public_key) throw new Error("Unable to start passkey verification.");
      const options = envelope.data.public_key;
      options.challenge = decode(options.challenge);
      (options.allowCredentials || []).forEach(item => { item.id = decode(item.id); });
      const credential = await navigator.credentials.get({publicKey: options});
      if (!credential) throw new Error("Passkey verification was cancelled.");
      form.elements.namedItem("challenge_id").value = envelope.data.challenge_id;
      form.elements.namedItem("credential").value = JSON.stringify(serialize(credential));
      form.submit();
    } catch (cause) {
      if (error) error.textContent = cause.message || "Passkey verification failed. Try again.";
      window.setSubmitBusy(form, false);
    }
  });
})();

(() => {
  const buttons = document.querySelectorAll("[data-passkey-reauth]");
  if (!buttons.length) return;

  const decode = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    return Uint8Array.from(atob(padded), character => character.charCodeAt(0));
  };
  const encode = value => {
    if (!value) return null;
    const bytes = new Uint8Array(value);
    let binary = "";
    bytes.forEach(byte => { binary += String.fromCharCode(byte); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const serialize = credential => ({
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    response: {
      clientDataJSON: encode(credential.response.clientDataJSON),
      authenticatorData: encode(credential.response.authenticatorData),
      signature: encode(credential.response.signature),
      userHandle: encode(credential.response.userHandle),
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  });

  buttons.forEach(button => button.addEventListener("click", async () => {
    const form = button.closest("form");
    const status = form?.querySelector("[data-passkey-status]");
    const password = form?.elements.namedItem("password")?.value;
    if (!form || !password || !window.PublicKeyCredential || !navigator.credentials?.get) {
      if (status) status.textContent = button.dataset.failed;
      return;
    }
    button.disabled = true;
    try {
      const base = `/api/${encodeURIComponent(button.dataset.apiVersion)}/users`;
      const challengeResponse = await fetch(`${base}/reauthenticate/passkey/challenge`, {
        method: "POST", credentials: "same-origin",
        headers: {"Content-Type": "application/json", "X-CSRF-Token": button.dataset.csrf},
        body: "{}",
      });
      const challenge = await challengeResponse.json();
      if (!challengeResponse.ok || !challenge.data?.public_key) throw new Error("challenge");
      const options = challenge.data.public_key;
      options.challenge = decode(options.challenge);
      (options.allowCredentials || []).forEach(item => { item.id = decode(item.id); });
      const credential = await navigator.credentials.get({publicKey: options});
      if (!credential) throw new Error("credential");
      const response = await fetch(`${base}/reauthenticate`, {
        method: "POST", credentials: "same-origin",
        headers: {"Content-Type": "application/json", "X-CSRF-Token": button.dataset.csrf},
        body: JSON.stringify({
          password,
          second_factor: {
            type: "passkey", challenge_id: challenge.data.challenge_id,
            proof: serialize(credential),
          },
        }),
      });
      if (!response.ok) throw new Error("verification");
      if (status) status.textContent = button.dataset.verified;
    } catch {
      if (status) status.textContent = button.dataset.failed;
    } finally {
      button.disabled = false;
    }
  }));
})();

document.addEventListener("keydown", event => {
  if (event.key !== "Escape" || !(event.target instanceof Element)) return;
  const menu = event.target.closest("details.notification-bell[open], details.profile-menu[open]");
  if (!menu) return;

  event.preventDefault();
  menu.open = false;
  menu.querySelector(":scope > summary")?.focus();
});

(() => {
  const script = document.currentScript;
  if (!script) return;
  const staticBase = new URL("../", script.src);
  let files = [];
  if (document.getElementById("graphiql")) {
    files = ["vendor/react/react.production.min.js", "vendor/react-dom/react-dom.production.min.js", "vendor/graphiql/graphiql.min.js", "js/docs-graphiql.js"];
  } else if (document.getElementById("swagger-ui")) {
    files = ["vendor/swagger/swagger-ui-bundle.js", "vendor/swagger/swagger-ui-standalone-preset.js", "js/docs-swagger.js"];
  }
  for (const file of files) {
    const vendorScript = document.createElement("script");
    vendorScript.src = new URL(file, staticBase).href;
    vendorScript.async = false;
    document.body.append(vendorScript);
  }
})();

(() => {
  const bell = document.querySelector("details.notification-bell[data-notification-ws]");
  const live = document.querySelector("[data-notification-live]");
  if (!bell || !live) return;

  const summary = bell.querySelector(":scope > summary");
  let unreadCount = Number(bell.querySelector(".badge")?.textContent.replace("+", "") || 0);
  let retryDelay = 1000;
  let retryTimer;
  let pollTimer;
  let connection;
  let stopped = false;

  const updateCount = count => {
    unreadCount = Math.max(0, Number(count) || 0);
    bell.dataset.unreadCount = String(unreadCount);
    if (!summary) return;
    summary.setAttribute("aria-label", unreadCount > 0
      ? bell.dataset.unreadLabel.replace("{count}", String(unreadCount))
      : bell.dataset.notificationsLabel);
    let badge = summary.querySelector(".badge");
    if (unreadCount === 0) {
      badge?.remove();
      return;
    }
    if (!badge) {
      badge = document.createElement("span");
      badge.className = "badge";
      summary.append(badge);
    }
    badge.textContent = unreadCount > 9 ? "9+" : String(unreadCount);
    badge.setAttribute("aria-label", bell.dataset.unreadLabel.replace("{count}", String(unreadCount)));
  };

  const refreshHistory = async () => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10000);
    try {
      const response = await fetch(bell.dataset.notificationHistory, {
        credentials: "same-origin",
        headers: { Accept: "text/html" },
        signal: controller.signal,
      });
      if (!response.ok) return;
      const documentCopy = new DOMParser().parseFromString(await response.text(), "text/html");
      const nextBell = documentCopy.querySelector("details.notification-bell");
      const nextDropdown = nextBell?.querySelector(".notification-dropdown");
      const currentDropdown = bell.querySelector(".notification-dropdown");
      const count = Number(documentCopy.querySelector("[data-unread-total]")?.dataset.unreadTotal);
      if (Number.isFinite(count)) updateCount(count);
      if (nextDropdown && currentDropdown) currentDropdown.replaceChildren(...Array.from(nextDropdown.childNodes, node => document.importNode(node, true)));
    } catch {
      // The next poll or WebSocket reconnect retries without changing the page.
    } finally {
      window.clearTimeout(timeout);
    }
  };

  const poll = async () => {
    await refreshHistory();
    if (!stopped) pollTimer = window.setTimeout(poll, 15000);
  };

  const reconnect = () => {
    if (stopped) return;
    const delay = Math.min(30000, retryDelay) * (0.8 + Math.random() * 0.4);
    retryDelay = Math.min(30000, retryDelay * 2);
    retryTimer = window.setTimeout(connect, delay);
  };

  const connect = () => {
    if (stopped) return;
    const socketURL = new URL(bell.dataset.notificationWs, window.location.href);
    socketURL.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    connection = new WebSocket(socketURL);
    connection.addEventListener("open", () => { retryDelay = 1000; });
    connection.addEventListener("message", event => {
      let message;
      try { message = JSON.parse(event.data); } catch { return; }
      if (message.type === "ping") {
        connection.send(JSON.stringify({ type: "pong" }));
      } else if (message.type === "unread_count") {
        updateCount(message.count);
      } else if (message.type === "notification") {
        live.textContent = `${message.title}: ${message.body}`;
        void refreshHistory();
      }
    });
    connection.addEventListener("close", reconnect, { once: true });
    connection.addEventListener("error", () => connection.close(), { once: true });
  };

  void poll();
  if ("WebSocket" in window) connect();
  window.addEventListener("pagehide", () => {
    stopped = true;
    window.clearTimeout(retryTimer);
    window.clearTimeout(pollTimer);
    connection?.close();
  }, { once: true });
})();

document.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;

  const value = document.getElementById(button.dataset.copy);
  const feedback = document.querySelector("[data-copy-feedback]");
  if (!value || !feedback) return;

  try {
    await navigator.clipboard.writeText(value.textContent.trim());
    feedback.textContent = "Copied.";
  } catch {
    const selection = window.getSelection();
    const range = document.createRange();
    range.selectNodeContents(value);
    selection.removeAllRanges();
    selection.addRange(range);
    feedback.textContent = "Select the highlighted value and copy it.";
  }
});

(() => {
  document.addEventListener("click", event => {
    if (event.target.closest("[data-offline-retry]")) window.location.reload();
  });

  const installButton = document.querySelector("[data-install-action]");
  const updateButton = document.getElementById("pwa-update");
  const offlineIndicator = document.getElementById("offline-indicator");
  let installPrompt;
  let updateAccepted = false;
  let reloadStarted = false;
  let dirtyForm = false;
  let pendingBuildStamp = "";
  let reconnecting = false;
  const renderedBuild = document.querySelector('meta[name="build-stamp"]')?.content || "";
  const recoveryKey = "casreg_recovered";

  const translations = {
    en: {title: "You are offline", heading: "The page did not load", message: "The application could not finish loading. Reload to try again.", retry: "Try again", reload: "Reload", status: "Offline", update: "Update now", available: "Update available · reload"},
    es: {title: "Sin conexión", heading: "La página no se cargó", message: "La aplicación no terminó de cargarse. Vuelve a cargarla para intentarlo de nuevo.", retry: "Reintentar", reload: "Recargar", status: "Sin conexión", update: "Actualizar ahora", available: "Actualización disponible · recargar" },
    fr: {title: "Hors ligne", heading: "La page ne s’est pas chargée", message: "L’application n’a pas fini de se charger. Rechargez la page pour réessayer.", retry: "Réessayer", reload: "Recharger", status: "Hors ligne", update: "Mettre à jour", available: "Mise à jour disponible · recharger" },
    de: {title: "Offline", heading: "Die Seite wurde nicht geladen", message: "Die Anwendung konnte nicht vollständig geladen werden. Laden Sie die Seite erneut.", retry: "Erneut versuchen", reload: "Neu laden", status: "Offline", update: "Jetzt aktualisieren", available: "Update verfügbar · neu laden"},
    it: {title: "Non in linea", heading: "La pagina non è stata caricata", message: "L’applicazione non ha terminato il caricamento. Ricarica la pagina per riprovare.", retry: "Riprova", reload: "Ricarica", status: "Non in linea", update: "Aggiorna ora", available: "Aggiornamento disponibile · ricarica" },
    ar: {title: "غير متصل", heading: "تعذر تحميل الصفحة", message: "لم يكتمل تحميل التطبيق. أعد تحميل الصفحة للمحاولة مرة أخرى.", retry: "أعد المحاولة", reload: "إعادة التحميل", status: "غير متصل", update: "حدّث الآن", available: "يتوفر تحديث · أعد التحميل"}
  };

  const reconnectingLabels = {en: "Reconnecting…", es: "Reconectando…", fr: "Reconnexion…", de: "Verbindung wird wiederhergestellt…", it: "Riconnessione…", ar: "جارٍ إعادة الاتصال…"};

  const currentStrings = () => translations[document.documentElement.lang] || translations.en;

  let bootFinished = document.readyState !== "loading";
  let watchdogTimer;
  const finishBoot = () => {
    bootFinished = true;
    window.clearTimeout(watchdogTimer);
  };
  document.addEventListener("DOMContentLoaded", finishBoot, {once: true});
  watchdogTimer = window.setTimeout(async () => {
    if (bootFinished) return;
    const watchdogKey = "casreg_watchdog_recovered";
    let recovered = false;
    try {
      recovered = sessionStorage.getItem(watchdogKey) === "1";
      if (!recovered) sessionStorage.setItem(watchdogKey, "1");
    } catch {
      recovered = true;
    }
    if (recovered) {
      const strings = currentStrings();
      const main = document.createElement("main");
      const heading = document.createElement("h1");
      const message = document.createElement("p");
      const reload = document.createElement("a");
      heading.textContent = strings.heading;
      message.textContent = strings.message;
      reload.href = window.location.href;
      reload.textContent = strings.reload;
      main.append(heading, message, reload);
      document.body.replaceChildren(main);
      return;
    }
    const cleanup = async () => {
      if ("serviceWorker" in navigator) {
        const registrations = await navigator.serviceWorker.getRegistrations();
        await Promise.allSettled(registrations.map(registration => registration.unregister()));
      }
      if ("caches" in window) {
        const names = await caches.keys();
        await Promise.allSettled(names.map(name => caches.delete(name)));
      }
    };
    await Promise.race([cleanup().catch(() => {}), new Promise(resolve => window.setTimeout(resolve, 2000))]);
    window.location.reload();
  }, 10000);

  try {
    if (sessionStorage.getItem(recoveryKey) === renderedBuild) sessionStorage.removeItem(recoveryKey);
  } catch {}

  const reloadForBuild = build => {
    if (!build || build === renderedBuild) return;
    try {
      if (sessionStorage.getItem(recoveryKey) === build) return;
    } catch {}
    pendingBuildStamp = build;
    if (dirtyForm) {
      if (updateButton) {
        updateButton.textContent = currentStrings().available;
        updateButton.hidden = false;
      }
      return;
    }
    window.setTimeout(reloadOnce, 0);
  };

  const originalFetch = window.fetch.bind(window);
  window.fetch = async (input, init = {}) => {
    const method = String(init.method || (input instanceof Request ? input.method : "GET")).toUpperCase();
    const retryable = method === "GET" || method === "HEAD";
    const callerSignal = init.signal || (input instanceof Request ? input.signal : undefined);
    let attempt = 0;
    while (true) {
      if (callerSignal?.aborted) throw new DOMException("The operation was aborted.", "AbortError");
      const controller = new AbortController();
      const abortRequest = () => controller.abort();
      callerSignal?.addEventListener("abort", abortRequest, {once: true});
      const timer = window.setTimeout(() => controller.abort(), 30000);
      try {
        const response = await originalFetch(input, {...init, signal: controller.signal});
        window.clearTimeout(timer);
        callerSignal?.removeEventListener("abort", abortRequest);
        const remoteBuild = response.headers.get("X-Build");
        if (remoteBuild) reloadForBuild(remoteBuild);
        if (response.status === 503 && retryable) {
          reconnecting = true;
          updateConnection();
          attempt += 1;
          const retryAfter = response.headers.get("Retry-After");
          const seconds = Number(retryAfter);
          const date = Date.parse(retryAfter || "");
          const serverDelay = Number.isFinite(seconds) ? seconds * 1000 : Number.isFinite(date) ? Math.max(0, date - Date.now()) : 0;
          const backoff = Math.min(30000, 1000 * (2 ** Math.min(attempt - 1, 5)));
          await new Promise(resolve => window.setTimeout(resolve, Math.max(serverDelay, backoff) + Math.random() * 1000));
          continue;
        }
        reconnecting = false;
        updateConnection();
        return response;
      } catch (error) {
        window.clearTimeout(timer);
        callerSignal?.removeEventListener("abort", abortRequest);
        reconnecting = true;
        updateConnection();
        if (!retryable || callerSignal?.aborted) throw error;
        attempt += 1;
        const backoff = Math.min(30000, 1000 * (2 ** Math.min(attempt - 1, 5)));
        await new Promise(resolve => window.setTimeout(resolve, backoff + Math.random() * 1000));
      }
    }
  };

  const updateConnection = () => {
    if (!offlineIndicator) return;
    offlineIndicator.hidden = navigator.onLine && !reconnecting;
    offlineIndicator.textContent = navigator.onLine ? reconnectingLabels[document.documentElement.lang] || reconnectingLabels.en : currentStrings().status;
  };

  const reloadOnce = () => {
    if (reloadStarted) return;
    reloadStarted = true;
    if (pendingBuildStamp) {
      try {
        sessionStorage.setItem(recoveryKey, pendingBuildStamp);
      } catch {}
    }
    window.location.reload();
  };

  const updateApp = registration => {
    updateAccepted = true;
    if (pendingBuildStamp) {
      try {
        sessionStorage.setItem(recoveryKey, pendingBuildStamp);
      } catch {}
    }
    const waiting = registration?.waiting;
    if (waiting) {
      waiting.postMessage({type: "SKIP_WAITING"});
      window.setTimeout(reloadOnce, 5000);
      return;
    }
    reloadOnce();
  };

  const showWaitingWorker = registration => {
    if (!registration.waiting) return;
    const installed = window.matchMedia("(display-mode: standalone)").matches || window.navigator.standalone === true;
    if (!installed) {
      registration.waiting.postMessage({type: "SKIP_WAITING"});
      return;
    }
    const dock = document.getElementById("banner-dock");
    if (!dock || dock.querySelector("[data-update-banner]")) return;
    const banner = document.createElement("div");
    banner.className = "site-banner site-banner-info";
    banner.setAttribute("data-update-banner", "");
    const label = document.createElement("span");
    label.className = "site-banner-text";
    label.textContent = dock.dataset.updateAvailable;
    const update = document.createElement("button");
    update.type = "button";
    update.className = "btn btn-primary btn-sm";
    update.textContent = dock.dataset.updateNow;
    update.addEventListener("click", () => updateApp(registration));
    const later = document.createElement("button");
    later.type = "button";
    later.className = "btn btn-secondary btn-sm";
    later.textContent = dock.dataset.updateLater;
    later.addEventListener("click", () => banner.remove());
    banner.append(label, update, later);
    dock.appendChild(banner);
  };

  document.addEventListener("input", event => {
    if (event.target.closest("form")) {
      dirtyForm = true;
      if (window.pwaRegistration) showWaitingWorker(window.pwaRegistration);
    }
  }, true);
  document.addEventListener("change", event => {
    if (event.target.closest("form")) {
      dirtyForm = true;
      if (window.pwaRegistration) showWaitingWorker(window.pwaRegistration);
    }
  }, true);

  if (installButton) {
    window.addEventListener("beforeinstallprompt", event => {
      event.preventDefault();
      installPrompt = event;
      installButton.hidden = false;
    });
    installButton.addEventListener("click", async () => {
      if (!installPrompt) return;
      const prompt = installPrompt;
      installPrompt = undefined;
      await prompt.prompt();
      await prompt.userChoice;
      installButton.hidden = true;
    });
    window.addEventListener("appinstalled", () => {
      installPrompt = undefined;
      installButton.hidden = true;
    });
  }

  if (!("serviceWorker" in navigator)) return;

  navigator.serviceWorker.addEventListener("controllerchange", () => {
    if (updateAccepted) reloadOnce();
  });

  if (updateButton) {
    updateButton.addEventListener("click", () => updateApp(window.pwaRegistration));
  }

  window.addEventListener("online", updateConnection);
  window.addEventListener("offline", updateConnection);
  updateConnection();

  window.addEventListener("load", async () => {
    try {
      const manifest = document.querySelector('link[rel="manifest"]');
      if (!manifest) return;
      const workerURL = new URL("sw.js", manifest.href);
      const registration = await navigator.serviceWorker.register(workerURL, {scope: new URL(".", workerURL).pathname});
      window.pwaRegistration = registration;
      const variant = document.querySelector('meta[name="offline-variant"]')?.content;
      const language = document.documentElement.lang || "en";
      const sendState = () => {
        const worker = navigator.serviceWorker.controller || registration.active;
        if (!worker) return;
        if (variant) worker.postMessage({type: "OFFLINE_VARIANT", variant});
        const resolvedLanguage = translations[language] ? language : "en";
        worker.postMessage({type: "OFFLINE_STRINGS", language: resolvedLanguage, strings: {...translations[resolvedLanguage], direction: document.documentElement.dir || "ltr"}});
      };
      navigator.serviceWorker.addEventListener("controllerchange", sendState, {once: true});
      sendState();
      registration.addEventListener("updatefound", () => {
        const installing = registration.installing;
        if (!installing) return;
        installing.addEventListener("statechange", () => {
          if (installing.state === "installed" && navigator.serviceWorker.controller) showWaitingWorker(registration);
        });
      });
      showWaitingWorker(registration);
    } catch (error) {
      console.error("Service worker registration failed", error);
    }
  }, {once: true});

})();

document.querySelectorAll("[data-support-draft]").forEach((form) => {
  const endpoint = form.dataset.draftsEndpoint;
  const csrf = form.dataset.csrf;
  const status = form.querySelector("[data-draft-status]");
  let draftID = form.dataset.draftId || "";
  let dirty = false;
  let saving = false;

  const values = () => ({
    title: form.elements.title.value,
    description: form.elements.description.value,
    category: form.elements.category.value,
    priority: form.elements.priority.value,
  });

  async function saveDraft() {
    if (!dirty || saving) return true;
    saving = true;
    if (status) status.textContent = "Saving draft…";
    try {
      const response = await fetch(draftID ? `${endpoint}/${draftID}` : endpoint, {
        method: draftID ? "PUT" : "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(values()),
      });
      const result = await response.json();
      if (!response.ok || result.ok !== true || !result.data?.id) {
        throw new Error(result.error?.message || "Draft save failed.");
      }
      draftID = String(result.data.id);
      dirty = false;
      if (status) status.textContent = "Draft saved.";
      return true;
    } catch (error) {
      if (status) status.textContent = error.message || "Draft could not be saved.";
      return false;
    } finally {
      saving = false;
    }
  }

  form.addEventListener("input", () => { dirty = true; });
  form.addEventListener("change", () => { dirty = true; });
  window.setInterval(saveDraft, 30000);
  form.addEventListener("submit", async (event) => {
    if (!draftID) return;
    event.preventDefault();
    dirty = true;
    if (!await saveDraft()) {
      window.setSubmitBusy(form, false);
      return;
    }
    if (event.submitter?.name === "submit" && event.submitter.value === "false") {
      window.setSubmitBusy(form, false);
      return;
    }
    try {
      const response = await fetch(`${endpoint}/${draftID}/submit`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRF-Token": csrf },
      });
      const result = await response.json();
      if (!response.ok || result.ok !== true || !result.data?.id) {
        throw new Error(result.error?.message || "Ticket submission failed.");
      }
      window.location.assign(`/support/tickets/${result.data.id}`);
    } catch (error) {
      if (status) status.textContent = error.message || "Ticket could not be submitted.";
      window.setSubmitBusy(form, false);
    }
  });
});

(() => {
  const form = document.querySelector("[data-passkey-ceremony]");
  if (!form) return;

  const error = form.querySelector("[data-passkey-error]");
  const completion = document.querySelector("[data-passkey-complete]");
  const name = form.elements.namedItem("name");
  const decode = value => {
    const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
    return Uint8Array.from(atob(padded), character => character.charCodeAt(0));
  };
  const encode = value => {
    const bytes = new Uint8Array(value);
    let binary = "";
    bytes.forEach(byte => { binary += String.fromCharCode(byte); });
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  };
  const serialize = credential => ({
    id: credential.id,
    rawId: encode(credential.rawId),
    type: credential.type,
    authenticatorAttachment: credential.authenticatorAttachment,
    response: {
      clientDataJSON: encode(credential.response.clientDataJSON),
      attestationObject: encode(credential.response.attestationObject),
      transports: credential.response.getTransports?.() || [],
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  });

  form.addEventListener("submit", async event => {
    event.preventDefault();
    if (!window.PublicKeyCredential || !navigator.credentials?.create || !completion) {
      if (error) error.textContent = "This browser cannot register a passkey. Set up an authenticator instead.";
      window.setSubmitBusy(form, false);
      return;
    }
    try {
      const options = JSON.parse(form.dataset.passkeyOptions);
      options.challenge = decode(options.challenge);
      options.user.id = decode(options.user.id);
      (options.excludeCredentials || []).forEach(item => { item.id = decode(item.id); });
      const credential = await navigator.credentials.create({publicKey: options});
      if (!credential) throw new Error("Passkey registration was cancelled.");
      completion.elements.namedItem("name").value = name.value.trim();
      completion.elements.namedItem("credential").value = JSON.stringify(serialize(credential));
      completion.submit();
    } catch (cause) {
      if (error) error.textContent = cause.message || "Passkey registration failed. Start again.";
      window.setSubmitBusy(form, false);
    }
  });
})();

(() => {
  function inputSubmitWrapper(input) {
    if (input.parentElement?.classList.contains("submit-input-wrap")) return input.parentElement;
    const wrapper = document.createElement("span");
    wrapper.className = "submit-input-wrap";
    input.before(wrapper);
    wrapper.append(input);
    return wrapper;
  }

  function setSubmitBusy(form, busy) {
    Array.from(form.elements).filter(element => element.type === "submit").forEach(button => {
      const input = button instanceof HTMLInputElement;
      if (busy) {
        const idleText = input ? button.value : button.textContent;
        button.dataset.idleText ??= idleText;
        button.dataset.loadingText ??= `${idleText.trim()} …`;
        button.style.minWidth = `${button.offsetWidth}px`;
        button.setAttribute("aria-busy", "true");
        button.setAttribute("aria-disabled", "true");
        if (input) {
          const wrapper = inputSubmitWrapper(button);
          wrapper.dataset.loadingText = button.dataset.loadingText;
          wrapper.setAttribute("aria-busy", "true");
          if (button.dataset.idleAriaLabel === undefined) {
            const label = button.getAttribute("aria-label");
            if (label === null) button.dataset.idleAriaLabelMissing = "true";
            else button.dataset.idleAriaLabel = label;
          }
          button.setAttribute("aria-label", button.dataset.loadingText);
        } else {
          button.textContent = button.dataset.loadingText;
        }
      } else {
        button.removeAttribute("aria-busy");
        button.removeAttribute("aria-disabled");
        if (button.dataset.idleText !== undefined) {
          if (!input) button.textContent = button.dataset.idleText;
        }
        if (input) {
          const wrapper = input.parentElement?.classList.contains("submit-input-wrap")
            ? input.parentElement
            : null;
          wrapper?.removeAttribute("aria-busy");
          if (wrapper) delete wrapper.dataset.loadingText;
          if (button.dataset.idleAriaLabelMissing === "true") button.removeAttribute("aria-label");
          else if (button.dataset.idleAriaLabel !== undefined) button.setAttribute("aria-label", button.dataset.idleAriaLabel);
          delete button.dataset.idleAriaLabel;
          delete button.dataset.idleAriaLabelMissing;
        }
        button.style.minWidth = "";
      }
    });
    if (!busy) {
      form.querySelectorAll(".submit-input-wrap[aria-busy]").forEach(wrapper => {
        wrapper.removeAttribute("aria-busy");
        delete wrapper.dataset.loadingText;
      });
    }
    if (busy) form.dataset.submitting = "true";
    else delete form.dataset.submitting;
  }

  window.setSubmitBusy = setSubmitBusy;
  document.addEventListener("submit", event => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || form.method === "dialog") return;
    if (form.dataset.submitting) {
      event.preventDefault();
      event.stopImmediatePropagation();
      return;
    }
    setSubmitBusy(form, true);
  }, true);

  window.addEventListener("pageshow", event => {
    if (event.persisted) {
      document.querySelectorAll("form[data-submitting]").forEach(form => setSubmitBusy(form, false));
    }
  });
})();

