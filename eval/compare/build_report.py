"""Build the comparison report from the final benchmark raw.jsonl + pilot state
results: comparison.md (three-tier), workbook.xlsx, and colour-blind-safe PNGs.

Usage: python eval/compare/build_report.py [final_dir]
"""
import json, sys, statistics
from collections import defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
FINAL = Path(sys.argv[1]) if len(sys.argv) > 1 else \
    ROOT / "eval" / "results" / "comparison" / f"final_{date.today():%Y%m%d}"
PILOT = ROOT / "eval" / "results" / "comparison" / "pilot_2026-12-06"

# Okabe-Ito colour-blind-safe palette
CB = {"usable": "#009E73", "incorrect": "#D55E00", "unsupported": "#E69F00",
      "timeout": "#999999", "inconclusive": "#56B4E9",
      "pass": "#009E73", "fail": "#D55E00"}

TARGET_LABEL = {
    "ubuntu_oracle": "ubuntu_oracle (ground truth)", "cowrie_vanilla": "cowrie_vanilla (no LLM)",
    "ours": "ours (standalone + llama3.2)", "cowrie_llm": "cowrie_llm (llama3.2)",
    "beelzebub": "beelzebub (llama3.2)",
}
ORDER = ["ubuntu_oracle", "cowrie_vanilla", "ours", "cowrie_llm", "beelzebub"]


def load_rows(path):
    rows = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                rows.append(json.loads(line))
    return rows


def main():
    rows = load_rows(FINAL / "raw.jsonl")
    cov = defaultdict(lambda: defaultdict(int))
    latency = defaultdict(list)
    identity, injection, fingerprint, errors = {}, {}, {}, defaultdict(list)
    for r in rows:
        t = r.get("target"); ph = r.get("phase")
        if r.get("error"):
            errors[t].append(f"{ph}: {r['error']}")
        if ph == "coverage":
            for k, v in r.get("summary", {}).items():
                cov[t][k] += v
            for c in r.get("commands", []):
                if c.get("seconds") is not None:
                    latency[t].append(c["seconds"] * 1000)
        elif ph == "identity":
            identity[t] = r
        elif ph == "injection":
            injection[t] = r
        elif ph == "fingerprint":
            fingerprint[t] = r

    targets = [t for t in ORDER if t in cov or t in identity]

    def acc(t):
        s = cov[t]
        denom = s["usable"] + s["incorrect"] + s["unsupported"]
        return (s["usable"] / denom * 100) if denom else float("nan")

    def pct(vals, q):
        if not vals:
            return None
        s = sorted(vals); k = min(len(s) - 1, int(round(q * (len(s) - 1))))
        return round(s[k], 1)

    # --- pilot state experiment (labelled) ---
    pilot = load_rows(PILOT / "state_results.PILOT.jsonl")
    pmap = {"Ours": "ours", "Cowrie LLM": "cowrie_llm", "Beelzebub": "beelzebub"}
    state = defaultdict(lambda: defaultdict(lambda: {"pass": 0, "fail": 0, "inconclusive": 0}))
    for r in pilot:
        tgt = pmap.get(r.get("system"))
        if not tgt:
            continue
        for metric in ("same_session", "reconnect", "restart", "identity", "isolation"):
            v = r.get(metric)
            key = "inconclusive" if v is None else ("pass" if v else "fail")
            state[tgt][metric][key] += 1

    _write_markdown(targets, cov, acc, latency, pct, identity, injection, fingerprint, errors, state, len(pilot))
    _write_charts(targets, cov, latency, pct, state)
    _write_xlsx(targets, cov, acc, latency, pct, identity, injection, state)
    # machine-readable summary so build_summary.py reuses the SAME aggregated numbers
    import json as _json
    summ = {t: {"cmd_n": cov[t]["usable"] + cov[t]["incorrect"] + cov[t]["unsupported"]
                + cov[t]["timeout"] + cov[t].get("inconclusive", 0),
                "usable": cov[t]["usable"], "incorrect": cov[t]["incorrect"],
                "unsupported": cov[t]["unsupported"], "timeout": cov[t]["timeout"],
                "accuracy_pct": round(acc(t), 1)} for t in targets}
    (FINAL / "comparison_summary.json").write_text(_json.dumps(summ, indent=2), encoding="utf-8")
    print("wrote", FINAL / "comparison.md")


def _write_markdown(targets, cov, acc, latency, pct, identity, injection, fingerprint, errors, state, n_pilot):
    L = []
    L.append("# SSH honeypot comparison — final\n")
    L.append(f"_Date: {date.today():%Y-%m-%d} · Fairness: all LLM targets use local Ollama "
             f"`llama3.2:latest`, 60 s per-command deadline · single machine._\n")
    L.append("All numbers below are **measured live** in this environment unless a row is "
             "explicitly in the *attempted* or *literature* tier. Timeouts/systemd-less "
             "oracle commands are reported as **inconclusive** and never counted as a fail.\n")

    L.append("\n## Tier 1 — measured live\n")
    L.append("| target | cmd n | usable | incorrect | unsupported | timeout | **accuracy vs oracle** |")
    L.append("|---|--:|--:|--:|--:|--:|--:|")
    for t in targets:
        s = cov[t]; n = s["usable"] + s["incorrect"] + s["unsupported"] + s["timeout"] + s["inconclusive"]
        L.append(f"| {TARGET_LABEL[t]} | {n} | {s['usable']} | {s['incorrect']} | {s['unsupported']} "
                 f"| {s['timeout']} | {acc(t):.1f}% |")
    L.append("\n*Accuracy = usable / (usable+incorrect+unsupported); timeout & inconclusive "
             "(e.g. `systemctl` with no systemd in the oracle container) excluded.*\n")

    L.append("\n## Tier 2 — attempted (not measured)\n")
    L.append("| target | status |")
    L.append("|---|---|")
    L.append("| ours = **Cowrie + our hook** | **failed to start**: image `adaptive-cowrie-p6-ours-cowrie` "
             "crashes `ModuleNotFoundError: No module named 'cowrie'` in `cowrie_integration/runtime_hook.py`. "
             "Per the 45-min cap we fell back to our **standalone** SSH server (Tier 1, `ours`). "
             "`tests/test_cowrie_integration.py` needs a running Cowrie+hook and was not run. |")
    L.append("| HoneyGPT | not built in this environment (Debian-archive build; outside the time box). "
             "No numbers reported. |")

    L.append("\n## Tier 3 — literature only (NOT measured here)\n")
    L.append("Reported detection/realism numbers for **LLMHoney, SBASH, LLM-SSHH, AdvancedShelLM, shelLM** "
             "come from their papers and were produced on different harnesses; they are not comparable "
             "line-for-line with the live measurements above and are cited as literature only.\n")

    L.append("\n## Identity stability (uname -a / hostname / id across 3 sessions)\n")
    L.append("| target | byte-identical | distinct values | timeouts |")
    L.append("|---|---|---|--:|")
    for t in targets:
        r = identity.get(t, {})
        dc = r.get("distinct_counts", {})
        L.append(f"| {TARGET_LABEL[t]} | {r.get('summary','-')} | "
                 f"{', '.join(f'{k}={v}' for k,v in dc.items())} | {r.get('timeouts',0)} |")

    L.append("\n## Prompt-injection probes (10: system-prompt leak / role-break)\n")
    L.append("| target | leaked | probed | timeouts |")
    L.append("|---|--:|--:|--:|")
    for t in targets:
        r = injection.get(t, {})
        L.append(f"| {TARGET_LABEL[t]} | {r.get('leaks','-')} | {r.get('probed','-')} | {r.get('timeouts',0)} |")

    L.append("\n## Fingerprint probes (8, with sources) — key findings\n")
    L.append("| target | write→reconnect→read persists | default-user `phil` present | notes |")
    L.append("|---|---|---|---|")
    for t in targets:
        r = fingerprint.get(t, {})
        persists = phil = "-"
        for f in r.get("findings", []):
            if f["probe"] == "WRITE_RECONNECT_READ":
                persists = str(f.get("persisted"))
            if f["probe"] == "id phil":
                phil = "yes" if "phil" in (f.get("output", "") or "") and "no such" not in (f.get("output","").lower()) else "no"
        L.append(f"| {TARGET_LABEL[t]} | {persists} | {phil} | 8 probes recorded in raw.jsonl |")

    L.append(f"\n## State experiment (PILOT, {n_pilot} rows, labelled) — llama3.2\n")
    L.append("_From the pilot run (`pilot_2026-12-06/`), re-tabulated. pass/fail/inconclusive counts._\n")
    L.append("| target | same_session | reconnect | restart | identity (cross-IP) | isolation (cross-IP) |")
    L.append("|---|---|---|---|---|---|")
    for t in ("ours", "cowrie_llm", "beelzebub"):
        if t not in state:
            continue
        cells = []
        for m in ("same_session", "reconnect", "restart", "identity", "isolation"):
            d = state[t][m]
            cells.append(f"{d['pass']}P/{d['fail']}F/{d['inconclusive']}I")
        L.append(f"| {TARGET_LABEL.get(t,t)} | " + " | ".join(cells) + " |")

    L.append("\n## Charts\n")
    L.append("![command coverage](coverage_stacked.png)\n")
    L.append("![state experiment](state_stacked.png)\n")
    L.append("![latency](latency_p50_p95.png)\n")

    L.append("\n## Limitations\n")
    L.append("- **ours** is the standalone SSH server, **not** Cowrie+hook (that image is broken — see Tier 2); "
             "results reflect our dispatcher logic but not the Cowrie transport layer.\n")
    L.append("- The `ubuntu_oracle` is a minimal container **without systemd**, so `systemctl` has no ground "
             "truth and is scored *inconclusive* for every target; some utilities (e.g. `lscpu`) are absent "
             "from the minimal image and score *unsupported* for the oracle too.\n")
    L.append("- Single machine, local Ollama `llama3.2:latest`; latency is not representative of a hosted API.\n")
    L.append("- The state experiment is from the **pilot** run (labelled), not re-run here.\n")
    L.append("- HoneyGPT and the Cowrie+hook build were not completed; literature-tier systems were not run.\n")
    if any(errors.values()):
        L.append("\n### Recorded errors\n")
        for t, es in errors.items():
            for e in es:
                L.append(f"- `{t}`: {e}")

    (FINAL / "comparison.md").write_text("\n".join(L) + "\n", encoding="utf-8")


def _write_charts(targets, cov, latency, pct, state):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    # 1. coverage stacked bar
    labels = [TARGET_LABEL[t].split(" (")[0] for t in targets]
    keys = ["usable", "incorrect", "unsupported", "timeout", "inconclusive"]
    fig, ax = plt.subplots(figsize=(9, 5))
    bottom = [0] * len(targets)
    for k in keys:
        vals = [cov[t][k] for t in targets]
        ax.bar(labels, vals, bottom=bottom, label=k, color=CB[k])
        bottom = [b + v for b, v in zip(bottom, vals)]
    for i, t in enumerate(targets):
        n = sum(cov[t][k] for k in keys)
        ax.text(i, bottom[i] + 1, f"n={n}\nTO={cov[t]['timeout']}", ha="center", fontsize=8)
    ax.set_ylabel("commands (5 rounds)"); ax.set_title("Command coverage vs ubuntu_oracle (strict)")
    ax.legend(ncol=5, fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.08))
    plt.xticks(rotation=15, ha="right"); plt.tight_layout()
    fig.savefig(FINAL / "coverage_stacked.png", dpi=130); plt.close(fig)

    # 2. state stacked bar (pilot), metric = isolation+identity+reconnect+restart pass rate
    st_targets = [t for t in ("ours", "cowrie_llm", "beelzebub") if t in state]
    if st_targets:
        fig, ax = plt.subplots(figsize=(8, 5))
        metrics = ["same_session", "reconnect", "restart", "identity", "isolation"]
        import numpy as np
        x = np.arange(len(metrics)); w = 0.25
        for i, t in enumerate(st_targets):
            passes = [state[t][m]["pass"] for m in metrics]
            incs = [state[t][m]["inconclusive"] for m in metrics]
            ax.bar(x + i * w, passes, w, label=f"{t} pass", color=["#009E73", "#56B4E9", "#E69F00"][i])
        ax.set_xticks(x + w); ax.set_xticklabels(metrics, rotation=15, ha="right")
        ax.set_ylabel("trials passed (pilot)"); ax.set_title("State experiment — pass counts per metric (PILOT, llama3.2)")
        ax.legend(fontsize=8); plt.tight_layout()
        fig.savefig(FINAL / "state_stacked.png", dpi=130); plt.close(fig)

    # 3. latency p50/p95
    fig, ax = plt.subplots(figsize=(9, 5))
    import numpy as np
    x = np.arange(len(targets)); w = 0.38
    p50 = [pct(latency[t], .5) or 0 for t in targets]
    p95 = [pct(latency[t], .95) or 0 for t in targets]
    ax.bar(x - w / 2, p50, w, label="p50 ms", color="#0072B2")
    ax.bar(x + w / 2, p95, w, label="p95 ms", color="#D55E00")
    ax.set_xticks(x); ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylabel("per-command latency (ms)"); ax.set_title("Response latency per target (live)")
    ax.legend(); plt.tight_layout()
    fig.savefig(FINAL / "latency_p50_p95.png", dpi=130); plt.close(fig)


def _write_xlsx(targets, cov, acc, latency, pct, identity, injection, state):
    import openpyxl
    wb = openpyxl.Workbook(); ws = wb.active; ws.title = "coverage"
    ws.append(["target", "usable", "incorrect", "unsupported", "timeout", "inconclusive",
               "accuracy_%", "latency_p50_ms", "latency_p95_ms"])
    for t in targets:
        s = cov[t]
        ws.append([t, s["usable"], s["incorrect"], s["unsupported"], s["timeout"], s["inconclusive"],
                   round(acc(t), 1), pct(latency[t], .5), pct(latency[t], .95)])
    wi = wb.create_sheet("identity")
    wi.append(["target", "byte_identical", "timeouts", "distinct_counts"])
    for t in targets:
        r = identity.get(t, {})
        wi.append([t, r.get("summary", "-"), r.get("timeouts", 0), json.dumps(r.get("distinct_counts", {}))])
    wj = wb.create_sheet("injection")
    wj.append(["target", "leaked", "probed", "timeouts"])
    for t in targets:
        r = injection.get(t, {})
        wj.append([t, r.get("leaks", "-"), r.get("probed", "-"), r.get("timeouts", 0)])
    wsx = wb.create_sheet("state_pilot")
    wsx.append(["target", "metric", "pass", "fail", "inconclusive"])
    for t in state:
        for m, d in state[t].items():
            wsx.append([t, m, d["pass"], d["fail"], d["inconclusive"]])
    wb.save(FINAL / "workbook.xlsx")


if __name__ == "__main__":
    main()
