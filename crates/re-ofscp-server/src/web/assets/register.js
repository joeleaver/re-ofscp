// The sign-up page, GET /register?invite={token} (§4.1.1,
// docs/decisions/0035). Posts to POST /api/auth/register.
"use strict";

(function () {
  var page = window.ofscpPage;
  // Always taken, so the token leaves the address bar even when the page
  // has no use for it (closed, or open: an open provider ignores tokens).
  var invite = page.takeQueryParam("invite");

  var form = document.getElementById("register-form");
  if (!form) {
    return;
  }
  var authority = document.body.getAttribute("data-authority");
  var mode = form.getAttribute("data-mode");
  var field = function (id) {
    return document.getElementById(id);
  };
  var handle = field("handle");
  var password = field("password");
  var password2 = field("password2");
  var email = field("email");
  var inviteInput = field("invite");
  var error = field("form-error");
  var submit = field("submit");

  if (mode === "invite" && inviteInput && invite) {
    inviteInput.value = invite;
    field("invite-field").hidden = true;
    field("invite-note").hidden = false;
  }

  var address = field("address");
  handle.addEventListener("input", function () {
    address.textContent = (handle.value || "handle") + "@" + authority;
  });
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

  // What each registration error (§4.1.1) means for someone at this page.
  var messages = {
    registration_closed:
      "This provider isn't accepting sign-ups right now.",
    invite_required:
      "This invite can't be used. It may have expired, been used already, " +
      "or be meant for a different handle. Ask for a new one. If you " +
      "already signed up with it, sign in from your OFSCP client instead.",
    conflict: "That handle is taken. Choose another.",
  };

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    page.showError(error, "");
    page.checkPassword(password);
    checkRepeat();
    if (!form.reportValidity()) {
      if (inviteInput && !inviteInput.validity.valid) {
        // A prefilled invite is hidden; show the field to fix it.
        field("invite-field").hidden = false;
        field("invite-note").hidden = true;
      }
      return;
    }
    var body = { handle: handle.value, password: password.value };
    if (email.value.trim()) {
      body.recoveryEmail = email.value.trim();
    }
    if (mode === "invite" && inviteInput) {
      body.inviteToken = inviteInput.value.trim();
    }
    submit.disabled = true;
    submit.textContent = "Creating account…";
    page.postJson("/api/auth/register", body).then(function (result) {
      if (result.status === 201) {
        // The answer holds a bootstrap token (§4.2). It is not read or
        // kept: the user's client logs in and gets its own.
        done(body.handle);
        return;
      }
      submit.disabled = false;
      submit.textContent = "Create account";
      // The error element is an alert, so it is announced when shown.
      page.showError(error, page.problemText(result, messages));
      if (result.problem && result.problem.errorCode === "invite_required" && inviteInput) {
        field("invite-field").hidden = false;
        field("invite-note").hidden = true;
      }
    });
  });

  function done(name) {
    password.value = "";
    password2.value = "";
    if (inviteInput) {
      inviteInput.value = "";
    }
    field("done-address").textContent = name + "@" + authority;
    field("done-handle").textContent = name;
    field("signup").hidden = true;
    field("done").hidden = false;
    field("done-title").focus();
  }

  submit.disabled = false;
})();
