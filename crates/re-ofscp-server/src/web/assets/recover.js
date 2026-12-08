// The recovery page, GET /recover?token={token} (§4.1.3,
// docs/decisions/0035 and 0033). Posts to POST /api/auth/recover/confirm.
"use strict";

(function () {
  var page = window.ofscpPage;
  // Always taken, so the token leaves the address bar at once.
  var token = page.takeQueryParam("token");

  var form = document.getElementById("recover-form");
  if (!form) {
    return;
  }
  var field = function (id) {
    return document.getElementById(id);
  };
  var tokenInput = field("token");
  var password = field("password");
  var password2 = field("password2");
  var error = field("form-error");
  var submit = field("submit");

  var showTokenField = function (show) {
    field("token-field").hidden = !show;
    field("token-note").hidden = show;
  };

  if (token) {
    tokenInput.value = token;
    showTokenField(false);
  }

  var checkRepeat = function () {
    password2.setCustomValidity(
      password2.value === password.value ? "" : "The passwords don't match."
    );
  };
  password.addEventListener("input", function () {
    page.checkPassword(password);
    checkRepeat();
  });
  password2.addEventListener("input", checkRepeat);

  // Where a new code comes from: a fresh recovery mail, or (on a provider
  // that sends none) an administrator.
  var renew =
    form.getAttribute("data-source") === "mail"
      ? "Request a new recovery mail from your OFSCP client; only the " +
        "latest one works. If an administrator gave you this code, ask " +
        "them for a new one."
      : "Ask an administrator of this provider for a new one.";

  // What each confirm error (§4.1.3) means for someone at this page.
  var messages = {
    recovery_token_invalid:
      "This recovery code doesn't work. It may have expired, been used " +
      "already, or been replaced by a newer request. " + renew,
  };

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    page.showError(error, "");
    page.checkPassword(password);
    checkRepeat();
    if (!form.reportValidity()) {
      if (!tokenInput.validity.valid) {
        // A prefilled code is hidden; show the field to fix it.
        showTokenField(true);
      }
      return;
    }
    var body = { token: tokenInput.value.trim(), newPassword: password.value };
    submit.disabled = true;
    submit.textContent = "Setting password…";
    page.postJson("/api/auth/recover/confirm", body).then(function (result) {
      if (result.status === 204) {
        done();
        return;
      }
      submit.disabled = false;
      submit.textContent = "Set new password";
      // The error element is an alert, so it is announced when shown. A
      // refused password (400 bad_request) keeps the code usable (§4.1.3),
      // and problemText shows the provider's reason.
      page.showError(error, page.problemText(result, messages));
      if (result.problem && result.problem.errorCode === "recovery_token_invalid") {
        showTokenField(true);
      }
    });
  });

  function done() {
    tokenInput.value = "";
    password.value = "";
    password2.value = "";
    field("recover").hidden = true;
    field("done").hidden = false;
    field("done-title").focus();
  }

  submit.disabled = false;
})();
