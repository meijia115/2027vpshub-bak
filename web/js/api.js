(function (global) {
  "use strict";

  function detectEntryPrefix() {
    var path = window.location.pathname || "/";
    var m = path.match(/^\/([^/]+)(\/|$)/);
    if (!m || !m[1]) {
      return "";
    }
    return "/" + m[1];
  }

  var state = {
    entryPrefix: detectEntryPrefix(),
    csrfToken: "",
    username: "",
    totpEnabled: false,
    overview: null
  };

  async function request(method, apiPath, body) {
    var headers = { "Accept": "application/json" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (method !== "GET" && method !== "HEAD" && state.csrfToken) {
      headers["X-CSRF-Token"] = state.csrfToken;
    }

    var resp = await fetch(state.entryPrefix + apiPath, {
      method: method,
      credentials: "same-origin",
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });

    var data = {};
    var text = await resp.text();
    if (text) {
      try {
        data = JSON.parse(text);
      } catch (e) {
        data = { error: text };
      }
    }

    if (!resp.ok) {
      var err = new Error(data.error || ("HTTP " + resp.status));
      err.status = resp.status;
      err.data = data;
      if (resp.status === 401 && typeof global.onUnauthorized === "function") {
        global.onUnauthorized();
      }
      throw err;
    }
    return data;
  }

  function uploadFormData(apiPath, formData, onProgress) {
    return new Promise(function (resolve, reject) {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", state.entryPrefix + apiPath, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader("Accept", "application/json");
      if (state.csrfToken) {
        xhr.setRequestHeader("X-CSRF-Token", state.csrfToken);
      }
      if (xhr.upload && typeof onProgress === "function") {
        xhr.upload.onprogress = function (ev) {
          if (ev.lengthComputable && ev.total > 0) {
            onProgress(Math.round((ev.loaded / ev.total) * 100), ev.loaded, ev.total);
          }
        };
      }
      xhr.onload = function () {
        var data = {};
        if (xhr.responseText) {
          try {
            data = JSON.parse(xhr.responseText);
          } catch (_) {
            data = { error: xhr.responseText };
          }
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
          return;
        }
        var err = new Error(data.error || ("HTTP " + xhr.status));
        err.status = xhr.status;
        err.data = data;
        if (xhr.status === 401 && typeof global.onUnauthorized === "function") {
          global.onUnauthorized();
        }
        reject(err);
      };
      xhr.onerror = function () {
        reject(new Error("网络请求失败或连接中断"));
      };
      xhr.send(formData);
    });
  }

  function fallbackCopy(val, okMsg) {
    var ta = document.createElement("textarea");
    ta.value = val;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(okMsg || "已复制到剪贴板", "success");
    } catch (_) {
      showToast("复制失败，请手动复制", "error");
    }
    document.body.removeChild(ta);
  }

  function copyText(text, okMsg) {
    var val = String(text == null ? "" : text);
    if (!val) {
      showToast("内容为空，无需复制", "error");
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(val).then(function () {
        showToast(okMsg || "已复制到剪贴板", "success");
      }).catch(function () {
        fallbackCopy(val, okMsg);
      });
      return;
    }
    fallbackCopy(val, okMsg);
  }

  function dismissToast(el) {
    if (!el || !el.parentNode) return;
    el.classList.add("toast-leaving");
    setTimeout(function () {
      if (el.parentNode) el.parentNode.removeChild(el);
    }, 260);
  }

  function showToast(msg, kind) {
    var container = document.getElementById("toast-container");
    if (!container) return;

    var text = String(msg == null ? "" : msg);
    var el = document.createElement("div");
    el.className = "toast " + (kind || "");

    if (kind === "error") {
      el.setAttribute("role", "alert");

      var head = document.createElement("div");
      head.className = "toast-head";

      var title = document.createElement("span");
      title.className = "toast-title";
      title.textContent = "操作异常";

      var actions = document.createElement("div");
      actions.className = "toast-actions";

      var btnCopy = document.createElement("button");
      btnCopy.type = "button";
      btnCopy.className = "toast-btn";
      btnCopy.textContent = "复制";
      btnCopy.addEventListener("click", function () {
        copyText(text, "已复制错误信息");
      });

      var btnClose = document.createElement("button");
      btnClose.type = "button";
      btnClose.className = "toast-btn";
      btnClose.textContent = "关闭";
      btnClose.addEventListener("click", function () {
        dismissToast(el);
      });

      actions.appendChild(btnCopy);
      actions.appendChild(btnClose);
      head.appendChild(title);
      head.appendChild(actions);

      var body = document.createElement("div");
      body.className = "toast-msg";
      body.textContent = text;

      el.appendChild(head);
      el.appendChild(body);
      container.appendChild(el);
      return;
    }

    el.textContent = text;
    container.appendChild(el);
    setTimeout(function () {
      dismissToast(el);
    }, 4000);
  }

  function uiConfirm(title, message, opts) {
    opts = opts || {};
    return new Promise(function (resolve) {
      var modal = document.getElementById("confirm-modal");
      var titleEl = document.getElementById("confirm-title");
      var msgEl = document.getElementById("confirm-message");
      var btnOk = document.getElementById("confirm-ok");
      var btnCancel = document.getElementById("confirm-cancel");

      if (!modal || !titleEl || !msgEl || !btnOk || !btnCancel) {
        resolve(false);
        return;
      }

      var variant = opts.variant === "primary" ? "primary" : "danger";
      titleEl.textContent = title || "确认操作";
      msgEl.textContent = message || "";
      btnOk.textContent = opts.okText || "确认执行";
      btnCancel.textContent = opts.cancelText || "取消";

      btnOk.classList.remove("btn-primary", "btn-danger");
      btnOk.classList.add(variant === "primary" ? "btn-primary" : "btn-danger");

      modal.classList.remove("hidden");

      var settled = false;
      var downOnBackdrop = false;

      function cleanup(result) {
        if (settled) return;
        settled = true;
        modal.classList.add("hidden");
        btnOk.removeEventListener("click", onOk);
        btnCancel.removeEventListener("click", onCancel);
        modal.removeEventListener("mousedown", onBackdropDown);
        modal.removeEventListener("click", onBackdropClick);
        document.removeEventListener("keydown", onKey);
        resolve(result);
      }

      function onOk() { cleanup(true); }
      function onCancel() { cleanup(false); }
      function onBackdropDown(ev) {
        downOnBackdrop = ev.target === modal;
      }
      function onBackdropClick(ev) {
        if (ev.target === modal && downOnBackdrop) {
          cleanup(false);
        }
        downOnBackdrop = false;
      }
      function onKey(ev) {
        if (ev.key === "Escape") {
          cleanup(false);
        }
      }

      btnOk.addEventListener("click", onOk);
      btnCancel.addEventListener("click", onCancel);
      modal.addEventListener("mousedown", onBackdropDown);
      modal.addEventListener("click", onBackdropClick);
      document.addEventListener("keydown", onKey);
    });
  }

  function escapeHTML(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  global.VpsApi = {
    state: state,
    get: function (p) { return request("GET", p); },
    post: function (p, b) { return request("POST", p, b); },
    put: function (p, b) { return request("PUT", p, b); },
    del: function (p, b) { return request("DELETE", p, b); },
    upload: uploadFormData,
    toast: showToast,
    confirm: uiConfirm,
    copyText: copyText,
    esc: escapeHTML
  };
})(window);
