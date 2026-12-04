// Mounts GraphiQL on the GraphQL endpoint. Requests run as this browser:
// its cookies, the CSRF token when the csrf module is registered, and the
// headers typed in GraphiQL's Headers tab. GraphiQL keeps its tabs, queries
// and variables in memory only, since variables can hold passwords.
(function () {
  "use strict";

  var body = document.body;
  var endpoint = body.dataset.endpoint;
  var csrfURL = body.dataset.csrfUrl;
  var csrfHeader = body.dataset.csrfHeader;
  var csrfToken = "";
  var root = document.getElementById("graphiql");

  if (!window.React || !window.ReactDOM || !window.GraphiQL || !window.GraphiQLPluginExplorer) {
    root.textContent = "GraphiQL could not be loaded. The console loads it from a CDN: check the connection, or the console's CDN setting.";
    return;
  }

  // Storage in memory, in place of localStorage.
  var memory = {};
  var storage = {
    getItem: function (key) { return Object.prototype.hasOwnProperty.call(memory, key) ? memory[key] : null; },
    setItem: function (key, value) { memory[key] = String(value); },
    removeItem: function (key) { delete memory[key]; },
    clear: function () { memory = {}; },
    get length() { return Object.keys(memory).length; }
  };

  function fetchCSRF() {
    return fetch(csrfURL, { credentials: "same-origin", cache: "no-store" })
      .then(function (response) { return response.json(); })
      .then(function (answer) {
        csrfToken = (answer && answer.data && answer.data.csrf_token) || "";
      });
  }

  function post(params, extra, retried) {
    var headers = { "Content-Type": "application/json", "Accept": "application/json" };
    Object.keys(extra || {}).forEach(function (name) {
      headers[name] = String(extra[name]);
    });
    if (csrfHeader && csrfToken) {
      headers[csrfHeader] = csrfToken;
    }
    return fetch(endpoint, {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: headers,
      body: JSON.stringify(params)
    }).then(function (response) {
      // A CSRF token expires; fetch a new one once and try again.
      if (response.status === 403 && csrfURL && !retried) {
        return fetchCSRF().then(function () { return post(params, extra, true); });
      }
      return response.text().then(function (text) {
        try {
          return JSON.parse(text);
        } catch (ignored) {
          return { errors: [{ message: response.status + " " + response.statusText + ": " + text }] };
        }
      });
    });
  }

  function fetcher(params, options) {
    var ready = csrfURL && !csrfToken ? fetchCSRF() : Promise.resolve();
    return ready.then(function () { return post(params, options && options.headers, false); });
  }

  var defaultQuery = [
    "# GoAuth GraphQL console",
    "#",
    "# Build an operation by clicking: in the Explorer on the left, tick a",
    "# query or mutation (switch with the drop-down at its bottom), tick the",
    "# arguments and fields you want and fill in their values, then press",
    "# the run button. Or type here: Ctrl+Space completes, and Docs (book",
    "# icon) describes every type.",
    "#",
    "# Requests run as this browser. Run the login mutation and its cookies",
    "# sign in the next requests, or add an Authorization header in the",
    "# Headers tab below.",
    ""
  ].join("\n");

  var explorer = GraphiQLPluginExplorer.explorerPlugin({ showAttribution: false });

  root.textContent = "";
  ReactDOM.createRoot(root).render(
    React.createElement(GraphiQL, {
      fetcher: fetcher,
      storage: storage,
      plugins: [explorer],
      defaultQuery: defaultQuery,
      defaultEditorToolsVisibility: true,
      shouldPersistHeaders: false
    })
  );

  // Open the Explorer. GraphiQL 4 decides whether its panel is collapsed on
  // the first render, before visiblePlugin takes effect, so press the
  // sidebar button as a person would, once it appears.
  var opened = false;
  var observer = new MutationObserver(function () {
    var button = opened ? null : root.querySelector('button[aria-label="Show GraphiQL Explorer"]');
    if (button) {
      opened = true;
      observer.disconnect();
      button.click();
    }
  });
  observer.observe(root, { childList: true, subtree: true });
})();
