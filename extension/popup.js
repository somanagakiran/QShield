const status = document.getElementById("status");
const details = document.getElementById("details");

function el(tag, attrs = {}, text = "") {
  const e = document.createElement(tag);
  Object.assign(e, attrs);
  if (text) e.textContent = text;
  return e;
}

chrome.runtime.sendMessage({ type: "health" }, (res) => {
  if (!res || !res.ok) {
    status.className = "status bad";
    status.textContent = "Agent not running";
    details.append(
      el("p", {}, "Paste protection still blocks obvious secrets, but can't hide them safely."),
      el("p", { className: "sub" }, "Start it with:"),
      el("code", {}, "python guard.py agent run"),
    );
    return;
  }
  status.className = "status ok";
  status.textContent = "Protected";
  const nums = el("div", { className: "nums" });
  const today = el("div"); today.append(el("b", {}, String(res.blocked_today)), el("span", { className: "sub" }, "blocked today"));
  const total = el("div"); total.append(el("b", {}, String(res.blocked_total)), el("span", { className: "sub" }, "blocked total"));
  nums.append(today, total);
  details.append(nums);
  details.append(el("p", { className: "sub" },
    res.enrolled ? `Reporting to company dashboard as ${res.employee}.` : "Standalone mode (no company dashboard)."));
});
