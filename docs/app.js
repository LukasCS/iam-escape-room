(async function () {
  const run = await fetch("run.json").then((r) => r.json());
  const nav = document.getElementById("levels");
  const term = document.getElementById("term");
  const esc = (s) => String(s).replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const json = (d) => JSON.stringify(d, null, 2);
  let current = "l1", timer = null;

  const findings = (list, principalPrefix) => list.filter((f) => principalPrefix(f.principal));
  const belongs = (lv) => (p) => p.includes(lv + "-") || (lv === "l6" && p === "user/l6-backup-bot");

  function lines(lv) {
    const L = [];
    const ex = run.exploits[lv], fx = run.exploits_after_fix[lv];
    L.push(["dim", `# ${lv}: ${window.LEVELS[lv].story}`]);
    L.push(["cmd", `$ python -m escaperoom scan`]);
    const before = findings(run.scan_before, belongs(lv));
    for (const f of before) L.push(["warn", `${f.rule}  ${f.principal}  ${f.policy}  ${f.detail}`]);
    L.push(["cmd", `$ python -m escaperoom exploit ${lv}`]);
    for (const m of ex.log) L.push(["dim", `  [${lv}] ${m}`]);
    L.push([ex.result.startsWith("FLAG{") ? "ok" : "no", `${lv}: ${ex.result.startsWith("FLAG{") ? "ESCAPED" : "STOPPED"} ${ex.result}`]);
    if (lv === "l6") {
      const left = findings(run.scan_after_exploits, (p) => p === "user/l6-backup-bot");
      L.push(["cmd", `$ python -m escaperoom scan   # after the exploit`]);
      for (const f of left) L.push(["warn", `${f.rule}  ${f.principal}  ${f.detail}`]);
    }
    L.push(["cmd", `$ terraform apply -var 'fixed=["l1","l2","l3","l4","l5","l6"]' && python -m escaperoom cleanup`]);
    if (lv === "l6") for (const r of run.cleanup) L.push(["dim", `removed ${r}`]);
    L.push(["cmd", `$ python -m escaperoom scan`]);
    const after = findings(run.scan_after_fix, belongs(lv));
    L.push([after.length ? "warn" : "ok", after.length ? after.map((f) => f.rule).join(" ") : "no findings"]);
    L.push(["cmd", `$ python -m escaperoom exploit ${lv}`]);
    for (const m of fx.log) L.push(["dim", `  [${lv}] ${m}`]);
    L.push([fx.result.startsWith("FLAG{") ? "no" : "ok", `${lv}: ${fx.result.startsWith("FLAG{") ? "ESCAPED " : "STOPPED "}${fx.result}`]);
    return L;
  }

  function show(lv, animate) {
    current = lv;
    for (const b of nav.querySelectorAll("button")) b.classList.toggle("on", b.dataset.lv === lv);
    const pb = run.policies_before[lv], pa = run.policies_after[lv];
    document.getElementById("bad").textContent = `${pb.label}\n${json(pb.document)}`;
    document.getElementById("good").textContent = `${pa.label}\n${json(pa.document)}`;
    document.getElementById("lvname").textContent = lv;
    clearInterval(timer);
    const L = lines(lv);
    const render = (n) => (term.innerHTML = L.slice(0, n).map(([c, t]) => `<span class="${c}">${esc(t)}</span>`).join("\n"));
    if (!animate) return render(L.length);
    let n = 0;
    timer = setInterval(() => { render(++n); if (n >= L.length) clearInterval(timer); }, 260);
  }

  for (const lv of Object.keys(window.LEVELS)) {
    const b = document.createElement("button");
    b.dataset.lv = lv;
    b.innerHTML = `<span class="n">${lv.toUpperCase()}</span>${esc(window.LEVELS[lv].name)}`;
    b.onclick = () => show(lv, true);
    nav.appendChild(b);
  }
  const passed = run.steps.filter((s) => s.ok).length;
  const sum = document.createElement("button");
  sum.className = "summary";
  sum.textContent = `${passed} of ${run.steps.length} checks passed`;
  sum.onclick = () => {
    clearInterval(timer);
    for (const b of nav.querySelectorAll("button")) b.classList.toggle("on", b === sum);
    term.innerHTML = run.steps.map((s) => `<span class="${s.ok ? "ok" : "no"}">${s.ok ? "PASS" : "FAIL"}</span>  ${esc(s.check)}${s.detail ? `  <span class="dim">${esc(s.detail)}</span>` : ""}`).join("\n");
  };
  nav.appendChild(sum);
  document.getElementById("play").onclick = () => show(current, true);
  const v = run.versions;
  document.getElementById("foot").textContent =
    `Recorded against moto ${v.moto} in server mode with IAM enforcement on (a local stand-in, not real AWS). ` +
    `Terraform ${v.terraform}, Python ${v.python}, boto3 ${v.boto3}. Flags and accounts are invented.`;
  show("l1", false);
})();
