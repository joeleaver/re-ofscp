// Shared helpers for the provider's own pages (docs/decisions/0035).
// Loaded before each page's script; exposes `window.ofscpPage`.
"use strict";

(function () {
  // Read a token from the query string, then drop the whole query from the
  // address bar and history, so the token is not left in either. The
  // server never reads it (it is not echoed, and never logged).
  function takeQueryParam(name) {
    var params = new URLSearchParams(window.location.search);
    var value = params.get(name);
    if (window.location.search) {
      window.history.replaceState(null, "", window.location.pathname);
    }
    return value === null ? null : value.trim();
  }

  // POST a JSON body to this provider. Resolves to { status, problem,
  // retryAfter }; status 0 means the request never got an answer. Bodies
  // other than problem details are not read.
  function postJson(path, body) {
    return fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    }).then(
      function (res) {
        var type = res.headers.get("Content-Type") || "";
        var result = {
          status: res.status,
          problem: null,
          retryAfter: res.headers.get("Retry-After"),
        };
        if (res.ok || type.indexOf("json") === -1) {
          return result;
        }
        return res.json().then(
          function (problem) {
            result.problem = problem;
            return result;
          },
          function () {
            return result;
          }
        );
      },
      function () {
        return { status: 0, problem: null, retryAfter: null };
      }
    );
  }

  function waitText(retryAfter) {
    var seconds = parseInt(retryAfter, 10);
    if (!(seconds > 0)) {
      return "a little while";
    }
    if (seconds < 90) {
      return seconds + (seconds === 1 ? " second" : " seconds");
    }
    var minutes = Math.ceil(seconds / 60);
    return minutes + " minutes";
  }

  // A failed answer in plain words. `messages` maps a problem's
  // `errorCode` (§7.3) to the page's own wording for it.
  function problemText(result, messages) {
    if (result.status === 0) {
      return "Couldn't reach the provider. Check your connection and try again.";
    }
    var problem = result.problem || {};
    var code = problem.errorCode;
    if (code && Object.prototype.hasOwnProperty.call(messages, code)) {
      return messages[code];
    }
    if (code === "too_many_requests" || result.status === 429) {
      return "Too many attempts. Try again in " + waitText(result.retryAfter) + ".";
    }
    if (code === "bad_request" || result.status === 400) {
      return problem.detail
        ? "The provider couldn't accept that: " + problem.detail
        : "The provider couldn't accept that. Check the fields and try again.";
    }
    if (result.status >= 500) {
      return "The provider couldn't handle that just now. Try again later.";
    }
    return (
      "That didn't work (" +
      (problem.title || "error " + result.status) +
      ")."
    );
  }

  // Show `text` in the alert element `el`, or hide it when `text` is empty.
  function showError(el, text) {
    el.textContent = text || "";
    el.hidden = !text;
  }

  // Mark `input` invalid unless its password's length is within the
  // provider's bounds, given in its data-min-bytes and data-max-bytes. The
  // provider counts UTF-8 bytes (MIN_PASSWORD_LEN / MAX_PASSWORD_LEN), not
  // characters, so neither may minlength/maxlength, which count UTF-16
  // code units and would turn away a password the provider accepts.
  function checkPassword(input) {
    var min = parseInt(input.getAttribute("data-min-bytes"), 10);
    var max = parseInt(input.getAttribute("data-max-bytes"), 10);
    var bytes = new TextEncoder().encode(input.value).length;
    var text = "";
    if (bytes < min) {
      text =
        "Use at least " + min + " characters. Accented letters, emoji and " +
        "other non-English characters may count as more than one.";
    } else if (bytes > max) {
      text =
        "That password is too long. Use a shorter one: the limit is " + max +
        " characters, and accented letters, emoji and other non-English " +
        "characters count as more than one.";
    }
    input.setCustomValidity(text);
  }

  window.ofscpPage = {
    checkPassword: checkPassword,
    takeQueryParam: takeQueryParam,
    postJson: postJson,
    problemText: problemText,
    showError: showError,
  };
})();
