// QShield background worker: the only part that talks to the local agent.
// (Web pages can't reach the agent. Only the extension's own origin is allowed.)

const AGENT = "http://127.0.0.1:7777";

async function call(path, body) {
  const opt = body
    ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
    : {};
  const r = await fetch(AGENT + path, opt);
  if (!r.ok) throw new Error("agent error " + r.status);
  return r.json();
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "protect") {
    call("/protect", { text: msg.text, source: "browser_" + msg.trigger, site: msg.site })
      .then((d) => sendResponse({ ok: true, ...d }))
      .catch(() => sendResponse({ ok: false }));
    return true; // async response
  }
  if (msg?.type === "report") {
    call("/report", { kinds: msg.kinds, source: "browser_offline", site: msg.site })
      .catch(() => {});
    return false;
  }
  if (msg?.type === "health") {
    call("/health")
      .then((d) => sendResponse({ ok: true, ...d }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  return false;
});
