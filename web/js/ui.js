(function (global) {
  "use strict";

  var api = global.VpsApi;
  var tipPortal = null;
  var activeTipBtn = null;
  var backdropDownTarget = null;
  var ENCRYPTED_SAVED_HINT = "原密钥已加密托管（留空即保留），如需更换请直接输入新值";

  function isEncryptedSavedEmpty(inp) {
    if (!inp || String(inp.value || "") !== "") return false;
    if (inp.getAttribute("data-ui-has-saved") === "1") return true;
    var ph = String(inp.getAttribute("placeholder") || "");
    return ph.indexOf("已加密保存") !== -1;
  }

  var CHARSETS = {
    urlsafe: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-",
    alnum: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    hex: "0123456789abcdef",
    strong: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#%^&*-_=+"
  };

  function randomChars(charset, len) {
    var out = "";
    var n = charset.length;
    var buf = new Uint32Array(len);
    if (global.crypto && global.crypto.getRandomValues) {
      global.crypto.getRandomValues(buf);
    } else {
      for (var k = 0; k < len; k++) {
        buf[k] = Math.floor(Math.random() * 4294967296);
      }
    }
    for (var i = 0; i < len; i++) {
      out += charset.charAt(buf[i] % n);
    }
    return out;
  }

  function genSecret(profile) {
    switch (profile) {
      case "hex16":
        return randomChars(CHARSETS.hex, 16);
      case "hex64":
        return randomChars(CHARSETS.hex, 64);
      case "urlsafe":
      case "hy2":
        return randomChars(CHARSETS.urlsafe, 28);
      case "aria2":
        return randomChars(CHARSETS.urlsafe, 32);
      case "alnum":
        return randomChars(CHARSETS.alnum, 24);
      case "passphrase":
        return randomChars(CHARSETS.strong, 32);
      case "admin":
        return "Vh!" + randomChars(CHARSETS.alnum, 14) + "@" + randomChars("0123456789", 4);
      default:
        return randomChars(CHARSETS.urlsafe, 24);
    }
  }

  function copyText(text, okMsg) {
    return api.copyText(text, okMsg);
  }

  function setButtonLoading(btn, loading, text) {
    if (typeof btn === "string") {
      btn = document.querySelector(btn);
    }
    if (!btn) return;

    if (loading) {
      if (btn.__vpsOrigHtml === undefined) {
        btn.__vpsOrigHtml = btn.innerHTML;
      }
      var label = text !== undefined ? text : (btn.textContent || "处理中...");
      btn.disabled = true;
      btn.classList.add("is-loading");
      btn.setAttribute("aria-busy", "true");
      btn.innerHTML = '<span class="btn-spinner" aria-hidden="true"></span><span>' + api.esc(label) + '</span>';
    } else {
      btn.disabled = false;
      btn.classList.remove("is-loading");
      btn.removeAttribute("aria-busy");
      if (text !== undefined) {
        btn.textContent = text;
      } else if (btn.__vpsOrigHtml !== undefined) {
        btn.innerHTML = btn.__vpsOrigHtml;
      }
      delete btn.__vpsOrigHtml;
    }
  }

  function tip(title, body) {
    return '<button type="button" class="gh-tip-btn" data-tip-title="' + api.esc(title || "参数说明") + '" data-tip-body="' + api.esc(body || "") + '" aria-label="参数说明">?</button>';
  }

  function secretField(opts) {
    var id = opts.id;
    var val = opts.value || "";
    var ph = opts.placeholder || "";
    var profile = opts.genProfile || "";
    var genLabel = opts.genLabel || "生成强密码";
    var copyable = opts.copyable !== false;
    var baseCls = opts.mono === false ? "" : "mono";
    var isNativePwd = !!opts.nativePassword;
    var hasSavedAttr = opts.hasSaved ? ' data-ui-has-saved="1"' : "";
    var html = '<div class="gh-input-group">';

    if (isNativePwd) {
      var nativeType = opts.defaultVisible ? "text" : "password";
      var ac = opts.autocomplete || "new-password";
      html += '<input id="' + api.esc(id) + '" class="' + baseCls + '" type="' + nativeType + '" data-ui-native-pwd="1"' + hasSavedAttr + ' value="' + api.esc(val) + '" placeholder="' + api.esc(ph) + '" autocomplete="' + api.esc(ac) + '">';
    } else {
      var maskedCls = opts.defaultVisible ? baseCls : (baseCls ? (baseCls + " secret-masked") : "secret-masked");
      html += '<input id="' + api.esc(id) + '" class="' + maskedCls + '" type="text" data-ui-masked="1"' + hasSavedAttr + ' value="' + api.esc(val) + '" placeholder="' + api.esc(ph) + '" autocomplete="off" data-bwignore="true" data-1p-ignore="true" data-lpignore="true" spellcheck="false">';
    }
    html += '<button type="button" class="gh-ig-btn" data-ui-eye="' + api.esc(id) + '" title="显示/隐藏">' + (opts.defaultVisible ? "隐藏" : "显示") + '</button>';
    if (profile) {
      html += '<button type="button" class="gh-ig-btn" data-ui-gen="' + api.esc(id) + '" data-ui-profile="' + api.esc(profile) + '" title="按官方建议规则生成">' + api.esc(genLabel) + '</button>';
    }
    if (copyable) {
      html += '<button type="button" class="gh-ig-btn" data-ui-copy="' + api.esc(id) + '" title="一键复制">复制</button>';
    }
    html += '</div>';
    if (opts.hint) {
      html += '<div class="form-hint">' + api.esc(opts.hint) + '</div>';
    }
    return html;
  }

  function ensureTipPortal() {
    if (!tipPortal) {
      tipPortal = document.createElement("div");
      tipPortal.className = "gh-tooltip-portal hidden";
      document.body.appendChild(tipPortal);
    }
    return tipPortal;
  }

  function showTipForButton(btn) {
    var portal = ensureTipPortal();
    var title = btn.getAttribute("data-tip-title") || "";
    var body = btn.getAttribute("data-tip-body") || "";
    portal.innerHTML = (title ? '<div class="gh-tooltip-title">' + api.esc(title) + '</div>' : '') +
      '<div>' + api.esc(body) + '</div>';
    portal.classList.remove("hidden");
    activeTipBtn = btn;

    var rect = btn.getBoundingClientRect();
    var pw = portal.offsetWidth || 280;
    var ph = portal.offsetHeight || 90;
    var vw = window.innerWidth;
    var vh = window.innerHeight;

    var left = rect.left + rect.width / 2 - pw / 2;
    if (left < 12) left = 12;
    if (left + pw > vw - 12) left = vw - pw - 12;

    var top = rect.bottom + 8;
    if (top + ph > vh - 12) {
      top = rect.top - ph - 8;
    }
    if (top < 12) top = 12;

    portal.style.left = Math.round(left) + "px";
    portal.style.top = Math.round(top) + "px";
  }

  function hideTip() {
    if (tipPortal) {
      tipPortal.classList.add("hidden");
    }
    activeTipBtn = null;
  }

  function closeOpenCustomModals() {
    hideTip();
    var hostIds = ["store-modal-host", "sites-modal-host", "nodes-modal-host", "fw-modal-host", "ka-modal-host", "bk-modal-host"];
    var closed = false;
    hostIds.forEach(function (id) {
      var el = document.getElementById(id);
      if (el && el.innerHTML.trim() !== "") {
        el.innerHTML = "";
        closed = true;
      }
    });
    return closed;
  }

  function openModal(hostId, title, bodyHTML, footerHTML, maxWidth) {
    var host = document.getElementById(hostId);
    if (!host) return;
    var mw = maxWidth || 720;
    host.innerHTML =
      '<div class="modal-backdrop" data-ui-backdrop="' + api.esc(hostId) + '">' +
      '  <div class="modal-card" style="max-width:min(' + mw + 'px, calc(100vw - 24px));">' +
      '    <div class="modal-header">' +
      '      <h3>' + api.esc(title) + '</h3>' +
      '      <button type="button" class="btn btn-ghost btn-sm" data-ui-close-modal="' + api.esc(hostId) + '">关闭</button>' +
      '    </div>' +
      '    <div class="modal-body">' + bodyHTML + '</div>' +
      (footerHTML ? '<div class="modal-footer">' + footerHTML + '</div>' : '') +
      '  </div>' +
      '</div>';
  }

  function closeModal(hostId) {
    hideTip();
    var host = document.getElementById(hostId);
    if (host) host.innerHTML = "";
  }

  function initGlobalDelegates() {
    if (global.__vpsUiInitialized) return;
    global.__vpsUiInitialized = true;

    document.addEventListener("mouseover", function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest(".gh-tip-btn") : null;
      if (btn) showTipForButton(btn);
    });

    document.addEventListener("mouseout", function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest(".gh-tip-btn") : null;
      if (btn && activeTipBtn === btn) {
        hideTip();
      }
    });

    document.addEventListener("mousedown", function (ev) {
      backdropDownTarget = (ev.target && ev.target.classList && ev.target.classList.contains("modal-backdrop"))
        ? ev.target
        : null;
    });

    document.addEventListener("click", function (ev) {
      var tipBtn = ev.target && ev.target.closest ? ev.target.closest(".gh-tip-btn") : null;
      if (tipBtn) {
        ev.preventDefault();
        if (activeTipBtn === tipBtn && tipPortal && !tipPortal.classList.contains("hidden")) {
          hideTip();
        } else {
          showTipForButton(tipBtn);
        }
        return;
      }
      if (activeTipBtn) {
        hideTip();
      }

      var eyeBtn = ev.target && ev.target.closest ? ev.target.closest("[data-ui-eye]") : null;
      if (eyeBtn) {
        var inp = document.getElementById(eyeBtn.getAttribute("data-ui-eye"));
        if (inp) {
          if (isEncryptedSavedEmpty(inp)) {
            api.toast(ENCRYPTED_SAVED_HINT);
            return;
          }
          if (inp.getAttribute("data-ui-native-pwd") === "1" || (inp.type === "password" && inp.getAttribute("data-ui-masked") !== "1")) {
            var toText = inp.type === "password";
            inp.type = toText ? "text" : "password";
            eyeBtn.textContent = toText ? "隐藏" : "显示";
          } else {
            var toVisible = inp.classList.contains("secret-masked");
            inp.classList.toggle("secret-masked", !toVisible);
            eyeBtn.textContent = toVisible ? "隐藏" : "显示";
          }
        }
        return;
      }

      var genBtn = ev.target && ev.target.closest ? ev.target.closest("[data-ui-gen]") : null;
      if (genBtn) {
        var gInp = document.getElementById(genBtn.getAttribute("data-ui-gen"));
        if (gInp) {
          var prof = genBtn.getAttribute("data-ui-profile") || "urlsafe";
          gInp.value = genSecret(prof);
          gInp.type = "text";
          gInp.classList.remove("secret-masked");
          var siblingEye = gInp.parentNode ? gInp.parentNode.querySelector("[data-ui-eye]") : null;
          if (siblingEye) siblingEye.textContent = "隐藏";
          gInp.dispatchEvent(new Event("input", { bubbles: true }));
          api.toast("已生成强密钥（点击保存后生效）", "success");
        }
        return;
      }

      var copyBtn = ev.target && ev.target.closest ? ev.target.closest("[data-ui-copy]") : null;
      if (copyBtn) {
        var cInp = document.getElementById(copyBtn.getAttribute("data-ui-copy"));
        if (cInp) {
          if (isEncryptedSavedEmpty(cInp)) {
            api.toast(ENCRYPTED_SAVED_HINT);
            return;
          }
          copyText(cInp.value, "已复制到剪贴板");
        }
        return;
      }

      var closeBtn = ev.target && ev.target.closest ? ev.target.closest("[data-ui-close-modal]") : null;
      if (closeBtn) {
        closeModal(closeBtn.getAttribute("data-ui-close-modal"));
        return;
      }

      if (ev.target && ev.target.classList && ev.target.classList.contains("modal-backdrop") && backdropDownTarget === ev.target) {
        var hId = ev.target.getAttribute("data-ui-backdrop");
        if (hId) closeModal(hId);
      }
      backdropDownTarget = null;
    });

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        hideTip();
        var confirmModal = document.getElementById("confirm-modal");
        if (confirmModal && !confirmModal.classList.contains("hidden")) {
          return; // handled by api.confirm keydown listener
        }
        closeOpenCustomModals();
      }
    });
  }

  initGlobalDelegates();

  global.VpsUI = {
    tip: tip,
    secretField: secretField,
    genSecret: genSecret,
    copyText: copyText,
    openModal: openModal,
    closeModal: closeModal,
    setButtonLoading: setButtonLoading
  };
})(window);
