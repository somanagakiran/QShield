// QShield content script: guards the chat box on AI sites.
//
//  PASTE: every paste is checked first. Secrets are swapped for placeholders before
//         they ever appear in the box.
//  SEND:  pressing Enter or clicking Send is checked too (catches typed secrets).
//         If secrets are found they are replaced, and the user reviews and sends again.
//
// The real secrets go to the local QShield agent's vault, never to the website.

(() => {
  const EDITOR = 'textarea, [contenteditable="true"], [contenteditable=""]';
  const SEND_BUTTON = [
    'button[data-testid="send-button"]',
    'button[aria-label*="Send" i]',
    'button[aria-label*="Submit" i]',
    'button[type="submit"]',
  ].join(",");

  // Small built-in fallback used only if the agent isn't running.
  const FALLBACK = [
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
    /\bgh[pousr]_[A-Za-z0-9]{36,}/,
    /\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}/,
    /\b[sr]k_live_[0-9a-zA-Z]{20,}/,
    /\bAIza[0-9A-Za-z_\-]{35}\b/,
    /\bxox[abprs]-[A-Za-z0-9\-]{10,}/,
    /[a-z][a-z0-9+.\-]*:\/\/[^:\/\s@]+:[^\s\/]{3,}@/i,
    /\b(?:password|passwd|pwd|secret|api[_\-]?key|token)\b\s*[:=]\s*["']?[^\s"']{4,}/i,
  ];

  // Say hello so the QShield console knows the extension is installed and active.
  try { chrome.runtime.sendMessage({ type: "health" }, () => void chrome.runtime.lastError); } catch {}

  let bypassNextSend = false;
  let busy = false;

  const site = location.hostname;
  const editorOf = (el) => (el && el.closest ? el.closest(EDITOR) : null);
  const textOf = (ed) => (ed.tagName === "TEXTAREA" ? ed.value : ed.innerText);

  function ask(text, trigger) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: "protect", text, trigger, site }, (res) => {
          if (chrome.runtime.lastError || !res) resolve({ ok: false });
          else resolve(res);
        });
      } catch {
        resolve({ ok: false }); // extension reloaded / context gone
      }
    });
  }

  function fallbackHit(text) {
    return FALLBACK.some((rx) => rx.test(text));
  }

  function insertText(ed, text) {
    ed.focus();
    document.execCommand("insertText", false, text);
  }

  function replaceAll(ed, text) {
    ed.focus();
    if (ed.tagName === "TEXTAREA") {
      ed.select();
    } else {
      const range = document.createRange();
      range.selectNodeContents(ed);
      const sel = getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    }
    document.execCommand("insertText", false, text);
  }

  function banner(message, tone) {
    let box = document.getElementById("qshield-banner");
    if (!box) {
      box = document.createElement("div");
      box.id = "qshield-banner";
      box.setAttribute("role", "alert");
      Object.assign(box.style, {
        position: "fixed", right: "16px", bottom: "16px", zIndex: 2147483647,
        maxWidth: "380px", padding: "12px 14px", borderRadius: "10px",
        font: "14px/1.4 system-ui, sans-serif", color: "#fff",
        boxShadow: "0 6px 24px rgba(0,0,0,.25)", cursor: "pointer",
      });
      box.addEventListener("click", () => box.remove());
      document.documentElement.appendChild(box);
    }
    box.style.background = tone === "warn" ? "#b3261e" : "#1757ac";
    box.textContent = "QShield · " + message;
    clearTimeout(box._t);
    box._t = setTimeout(() => box.remove(), 9000);
  }

  function describe(res) {
    const kinds = (res.kinds || []).map((k) => k.replace(/_/g, " ")).join(", ");
    return `${res.count} secret${res.count > 1 ? "s" : ""} replaced with safe placeholders (${kinds}).`;
  }

  function submit(ed) {
    bypassNextSend = true;
    const btn = document.querySelector(SEND_BUTTON);
    if (btn && !btn.disabled) {
      btn.click();
    } else {
      ed.dispatchEvent(new KeyboardEvent("keydown", {
        key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true, cancelable: true,
      }));
    }
    setTimeout(() => (bypassNextSend = false), 500);
  }

  // ---------- PASTE ----------
  document.addEventListener("paste", async (e) => {
    const ed = editorOf(e.target);
    if (!ed) return;
    const text = e.clipboardData && e.clipboardData.getData("text/plain");
    if (!text) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    const res = await ask(text, "paste");
    if (res.ok) {
      insertText(ed, res.text);
      if (res.count > 0) banner(describe(res));
    } else if (fallbackHit(text)) {
      chrome.runtime.sendMessage({ type: "report", kinds: ["unknown_offline"], site });
      banner("This paste looks like it contains a secret, so it was blocked. " +
             "Start the QShield agent to paste it safely.", "warn");
    } else {
      insertText(ed, text);
    }
  }, true);

  // ---------- SEND (Enter key or Send button) ----------
  async function guardSend(e, ed) {
    if (bypassNextSend) return;          // our own re-submit
    if (!ed) return;
    const text = textOf(ed);
    if (!text || !text.trim()) return;
    if (busy) { e.preventDefault(); e.stopImmediatePropagation(); return; }

    e.preventDefault();
    e.stopImmediatePropagation();
    busy = true;
    try {
      const res = await ask(text, "send");
      if (res.ok && res.count > 0) {
        replaceAll(ed, res.text);
        banner(describe(res) + " Check the message, then send again.");
        return;
      }
      if (!res.ok && fallbackHit(text)) {
        chrome.runtime.sendMessage({ type: "report", kinds: ["unknown_offline"], site });
        banner("Message NOT sent: it looks like it contains a secret. " +
               "Remove it or start the QShield agent.", "warn");
        return;
      }
      submit(ed);
    } finally {
      busy = false;
    }
  }

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.shiftKey || e.isComposing || e.altKey) return;
    const ed = editorOf(e.target);
    if (ed) guardSend(e, ed);
  }, true);

  document.addEventListener("click", (e) => {
    const btn = e.target.closest && e.target.closest(SEND_BUTTON);
    if (!btn) return;
    const form = btn.closest("form") || document;
    const ed = form.querySelector(EDITOR) || document.querySelector(EDITOR);
    if (ed) guardSend(e, ed);
  }, true);
})();
