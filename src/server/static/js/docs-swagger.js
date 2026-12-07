(() => {
  const mount = document.querySelector("#swagger-ui[data-spec-url]");
  if (!mount || typeof window.SwaggerUIBundle !== "function") return;

  window.ui = window.SwaggerUIBundle({
    url: mount.dataset.specUrl,
    dom_id: "#swagger-ui",
    deepLinking: true,
    displayRequestDuration: true,
    filter: true,
    persistAuthorization: false,
    presets: [window.SwaggerUIBundle.presets.apis, window.SwaggerUIStandalonePreset],
    layout: "StandaloneLayout",
    validatorUrl: null,
  });
})();
