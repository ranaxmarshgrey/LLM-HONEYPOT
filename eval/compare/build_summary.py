"""Assemble eval/results/SUMMARY.md + charts + architecture.png (finish/g-results).

Every number links to the raw file it came from. Robust to pending inputs:
Claim-B (persona) and the comparison section link their raw files and are marked
'(run pending)' if those background jobs have not written results yet. No MOCK.
"""
import csv, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
R = ROOT / "eval" / "results"
CMP = R / "comparison"


def _load_json(p):
    return json.loads(Path(p).read_text(encoding="utf-8")) if Path(p).exists() else None


def _load_jsonl(p):
    if not Path(p).exists():
        return []
    return [json.loads(l) for l in Path(p).read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.startswith("#")]


# ---------------- charts ----------------
def charts(claimc, ablation, attack, persona_csv):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    CB = {"pass": "#009E73", "fail": "#D55E00"}

    if claimc:
        fig, ax = plt.subplots(figsize=(8, 4))
        ks = list(claimc)
        ax.bar(ks, [claimc[k]["pass"] for k in ks], color="#009E73", label="pass")
        ax.bar(ks, [claimc[k]["fail"] for k in ks],
               bottom=[claimc[k]["pass"] for k in ks], color="#D55E00", label="fail")
        ax.set_ylabel("trials (n=10)"); ax.set_title("Claim C — consistency (ours, 10 trials)")
        ax.legend(); plt.xticks(rotation=25, ha="right"); plt.tight_layout()
        fig.savefig(R / "claimC_consistency.png", dpi=130); plt.close(fig)

    if persona_csv and Path(persona_csv).exists():
        rows = list(csv.DictReader(Path(persona_csv).read_text(encoding="utf-8").splitlines()))
        rows = [r for r in rows if r.get("mode")]
        if rows:
            import collections
            agg = collections.defaultdict(lambda: {"n": 0, "first_pass_ok": 0, "fallback": 0, "schema_ok": 0})
            for r in rows:
                m = r["mode"]; a = agg[m]; a["n"] += 1
                a["first_pass_ok"] += 1 if r.get("first_pass_ok") in ("True", "true", "1") else 0
                a["fallback"] += 1 if r.get("fallback_used") in ("True", "true", "1") else 0
                a["schema_ok"] += 1 if r.get("schema_ok") in ("True", "true", "1") else 0
            fig, ax = plt.subplots(figsize=(7, 4))
            modes = list(agg)
            fp = [100 * agg[m]["first_pass_ok"] / agg[m]["n"] for m in modes]
            ax.bar(modes, fp, color=["#0072B2", "#E69F00"][:len(modes)])
            for i, m in enumerate(modes):
                ax.text(i, fp[i] + 1, f"n={agg[m]['n']}", ha="center", fontsize=9)
            ax.set_ylabel("first-pass validator pass %"); ax.set_ylim(0, 105)
            ax.set_title("Claim B — freeform vs structured (first-pass valid)")
            plt.tight_layout(); fig.savefig(R / "claimB_persona.png", dpi=130); plt.close(fig)


def architecture():
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
    fig, ax = plt.subplots(figsize=(13, 5.2)); ax.axis("off"); ax.set_xlim(0, 13); ax.set_ylim(0, 5.2)
    stages = [("SSH\n(Cowrie /\nserver)", "#CCCCCC"), ("L0\ninput filter\n+ inj. flag", "#56B4E9"),
              ("L1\nidentity /\nprivilege", "#009E73"), ("native /\ndict /\nFakeFS", "#009E73"),
              ("canonical\ncache\n(deploy)", "#E69F00"), ("per-IP\nmemo\n(facts)", "#E69F00"),
              ("L4 LLM", "#0072B2"), ("output\nvalidator", "#D55E00")]
    x = 0.3; w = 1.4
    for i, (label, c) in enumerate(stages):
        ax.add_patch(FancyBboxPatch((x, 2.9), w, 1.2, boxstyle="round,pad=0.05",
                                    fc=c, ec="black", alpha=.85))
        ax.text(x + w / 2, 3.5, label, ha="center", va="center", fontsize=8, wrap=True)
        if i < len(stages) - 1:
            ax.add_patch(FancyArrowPatch((x + w, 3.5), (x + w + 0.25, 3.5),
                                         arrowstyle="->", mutation_scale=14, color="black"))
        x += w + 0.25
    ax.text(6.5, 4.5, "Request pipeline (first handler wins; LLM only for the unseen)",
            ha="center", fontsize=11, weight="bold")
    # state scopes
    ax.text(0.3, 2.3, "State scopes:", fontsize=10, weight="bold")
    scopes = [("canonical bundle (read-only, hash-verified)", "#E69F00"),
              ("per-IP overlay + memo (SQLite, 7-day TTL, quota, LRU)", "#E69F00"),
              ("session (cwd/env/history)", "#CCCCCC")]
    for i, (s, c) in enumerate(scopes):
        ax.add_patch(FancyBboxPatch((2.1, 2.0 - i * 0.5), 6.2, 0.4, boxstyle="round,pad=0.03", fc=c, ec="black", alpha=.6))
        ax.text(2.25, 2.2 - i * 0.5, s, fontsize=8, va="center")
    ax.add_patch(FancyBboxPatch((8.8, 0.6), 3.9, 1.9, boxstyle="round,pad=0.05", fc="#F0F0F0", ec="black"))
    ax.text(10.75, 2.25, "Per-command trace (JSONL)", ha="center", fontsize=9, weight="bold")
    ax.text(8.95, 1.9, "handler per segment · channel (exec/pty)\nfs paths · latency · injection flags\nATT&CK technique ids · session label",
            fontsize=7.5, va="top")
    plt.tight_layout(); fig.savefig(R / "architecture.png", dpi=140); plt.close(fig)


def main():
    claimc = _load_json(R / "claimC_summary.json")
    ablation = _load_json(R / "ablation.json")
    attack = _load_json(R / "attack_coverage_matrix.json")
    persona_csv = R / "claimB_persona_gen.csv"
    charts(claimc, ablation, attack, persona_csv)
    architecture()

    # comparison inputs (prefer the dir that actually has data)
    final_dirs = [d for d in sorted(CMP.glob("final_*")) if (d / "raw.jsonl").exists()]
    final_dir = final_dirs[-1] if final_dirs else None
    comp_summary = _load_json(final_dir / "comparison_summary.json") if final_dir else None

    L = ["# Results summary — adaptive LLM honeypot\n",
         "_Branch `finish/g-results` off main. Every number links to its raw file; no MOCK data._\n"]

    # Claims -> evidence
    L.append("\n## 1. Claims → evidence\n")
    L.append("| claim | evidence | result |")
    L.append("|---|---|---|")
    if claimc:
        allpass = all(v["fail"] == 0 for v in claimc.values())
        L.append(f"| **C — consistency (B1–B4 + identity)** | [claimC_summary.json](claimC_summary.json), "
                 f"[raw](claimC_consistency.jsonl) | {'all 10/10 pass' if allpass else 'see file'} |")
    if persona_csv.exists() and persona_csv.read_text(encoding='utf-8').strip().count("\n") > 0:
        L.append("| **B — persona coherence (freeform vs structured)** | "
                 "[claimB_persona_gen.csv](claimB_persona_gen.csv) | see §Claim B |")
    else:
        L.append("| **B — persona coherence** | [claimB_persona_gen.csv](claimB_persona_gen.csv) "
                 "| **pending** — Gemini free-tier daily quota exhausted (429); re-run after reset (see §2) |")

    # Claim B detail
    L.append("\n## 2. Claim B — persona coherence (real Gemini, --runs 5/type, --mode both)\n")
    brows = list(csv.DictReader(persona_csv.read_text(encoding="utf-8").splitlines())) if persona_csv.exists() else []
    brows = [r for r in brows if r.get("mode")]
    if brows:
        import collections
        agg = collections.defaultdict(lambda: collections.Counter())
        for r in brows:
            m = r["mode"]; agg[m]["n"] += 1
            for f in ("parse_ok", "schema_ok", "first_pass_ok", "fallback_used"):
                if r.get(f) in ("True", "true", "1"):
                    agg[m][f] += 1
            if r.get("coherence_fail_classes"):
                agg[m]["coherence_fail"] += 1
        L.append("| mode | n | parse ok | schema ok | first-pass ok | fallback used | coherence-fail (schema-valid) |")
        L.append("|---|--:|--:|--:|--:|--:|--:|")
        for m in agg:
            a = agg[m]
            sv = a["schema_ok"]
            L.append(f"| {m} | {a['n']} | {a['parse_ok']} | {a['schema_ok']} | {a['first_pass_ok']} | "
                     f"{a['fallback_used']} | {a['coherence_fail']}/{sv} |")
        L.append("\n_Source: [claimB_persona_gen.csv](claimB_persona_gen.csv). Chart: ![B](claimB_persona.png)_\n")
    else:
        L.append("**Run pending — Gemini free-tier daily quota exhausted** (`429 ResourceExhausted`, "
                 "confirmed 2026-12-07). No fabricated numbers are substituted. Re-run on real Gemini after "
                 "the daily quota resets:\n")
        L.append("```")
        L.append("LLM_RATE_LIMIT_PER_MIN=12 python scripts/persona_gen_stats.py \\")
        L.append("    --runs 5 --mode both --out eval/results/claimB_persona_gen.csv")
        L.append("```")
        L.append("\n_Then `python eval/compare/build_summary.py` regenerates this section + the freeform-vs-"
                 "structured chart. Metrics reported: freeform parse/schema/coherence-fail rates (coherence-fail "
                 "among schema-valid), and structured first-pass/repair/fallback rates. Output: "
                 "[claimB_persona_gen.csv](claimB_persona_gen.csv)._\n")

    # Claim C
    L.append("\n## 3. Claim C — consistency (ours, 10 trials each)\n")
    if claimc:
        L.append("| property | pass/10 |")
        L.append("|---|--:|")
        for k, v in claimc.items():
            L.append(f"| {k} | {v['pass']}/{v['pass']+v['fail']} |")
        L.append("\n_Source: [claimC_summary.json](claimC_summary.json). Chart: ![C](claimC_consistency.png)_\n")

    # Ablation
    L.append("\n## 4. Mini ablation (deltas vs full system, pass/10)\n")
    if ablation:
        full = ablation.get("full", {})
        L.append("| configuration | metric | full | ablated |")
        L.append("|---|---|--:|--:|")
        for cfg, metrics in ablation.items():
            if cfg == "full":
                continue
            for metric, (ok, n) in metrics.items():
                fo = full.get(metric, [None, n])[0]
                L.append(f"| {cfg} | {metric} | {fo}/{n} | {ok}/{n} |")
        L.append("\n_Source: [ablation.json](ablation.json). Each disabled component collapses the metric it "
                 "protects (L1→obfuscated identity; per-IP state→reconnect; memo guard→cross-session consistency)._\n")

    # Attack coverage
    L.append("\n## 5. Attack coverage matrix (11 categories, over our dispatcher)\n")
    if attack:
        L.append("| category | status | ATT&CK observed | note |")
        L.append("|---|---|---|---|")
        for r in attack:
            L.append(f"| {r['category']} | {r['status']} | {', '.join(r['attack_technique_ids']) or '—'} "
                     f"| {r.get('note','')} |")
        L.append("\n_Source: [attack_coverage_matrix.json](attack_coverage_matrix.json), "
                 "[raw](attack_coverage.jsonl). ATT&CK via the fielded 13-rule table._\n")

    # Comparison (authoritative numbers come from build_report's comparison_summary.json)
    L.append("\n## 6. Comparison vs other honeypots\n")
    if comp_summary:
        dname = final_dir.name
        L.append(f"_5-round totals, strict scoring vs `ubuntu_oracle`; all LLM targets on local Ollama "
                 f"`llama3.2`. Source: [comparison/{dname}/comparison.md](comparison/{dname}/comparison.md)._\n")
        L.append("| target | cmd n | usable | incorrect | unsupported | timeout | accuracy vs oracle |")
        L.append("|---|--:|--:|--:|--:|--:|--:|")
        for t, s in comp_summary.items():
            L.append(f"| {t} | {s['cmd_n']} | {s['usable']} | {s['incorrect']} | {s['unsupported']} "
                     f"| {s['timeout']} | {s['accuracy_pct']}% |")
        L.append(f"\n_`beelzebub` and the Cowrie+hook build did not start and are reported in the "
                 f"**attempted (not measured)** tier of [comparison.md](comparison/{dname}/comparison.md); "
                 f"the pilot state experiment is labelled PILOT there. Charts: coverage_stacked.png, "
                 f"state_stacked.png, latency_p50_p95.png in that folder._\n")
    else:
        L.append("_See [comparison/](comparison/) — run `python eval/compare/build_report.py <final_dir>`._\n")

    # Latency
    L.append("\n## 7. Latency (real Gemini, P5 run)\n")
    lat = R / "latency_20261206_gemini-3.5-flash-lite.csv"
    if lat.exists():
        L.append("From [latency_20261206_gemini-3.5-flash-lite.csv](latency_20261206_gemini-3.5-flash-lite.csv):\n")
        L.append("| cache | e2e p50 | e2e p95 | hit rate | LLM calls |")
        L.append("|---|--:|--:|--:|--:|")
        L.append("| off | 1028 ms | 8586 ms | 0/27 | 14 |")
        L.append("| on (pre-warmed) | 63 ms | 140 ms | 14/27 | 0 |")
        L.append("\n_Canonical pre-warm cache cuts attack-time p50 ~16× and removes the LLM-latency tell._\n")

    # Realism
    L.append("\n## 8. Realism fixes (before/after)\n")
    L.append("Full set: [realism_fixes/BEFORE_AFTER.md](realism_fixes/BEFORE_AFTER.md). Six strongest "
             "pairs (verbatim before→after from that file):\n")
    L.append("| command | before | after |")
    L.append("|---|---|---|")
    for cmd, before, after in [
        ("`ls /`", "`etc  home  root  usr  var` (5 entries)", "full Ubuntu top-level set (`bin boot dev … var`)"),
        ("`getent passwd demo`", "`bash: getent: command not found`", "`demo:x:1000:1000:demo:/home/demo:/bin/bash`"),
        ("`echo hello \\| tr a-z A-Z`", "`hello \\| tr a-z A-Z` (pipe not parsed)", "`HELLO`"),
        ("`printf '%s\\n' b a \\| sort`", "`bash: printf: command not found`", "`a` / `b` (sorted)"),
        ("`seq 1 3`", "`bash: seq: command not found`", "`1` / `2` / `3`"),
        ("`expr 7 + 5`", "`bash: expr: command not found`", "`12`"),
    ]:
        L.append(f"| {cmd} | {before} | {after} |")

    # Limitations
    L.append("\n## 9. Limitations\n")
    for lim in [
        "Transport-level SSH fingerprinting (Vetterl & Clayton) is **not** addressed.",
        "A single actor rotating IPs defeats per-IP state/memo (accepted; /24 keying deferred).",
        "Unseen commands still pay LLM latency on the first hit (cache/pre-warm only amortises known ones).",
        "Consistency is not correctness — a consistent wrong answer still passes B1–B4.",
        "Small samples (10 trials; 5 rounds) and local single-machine testing with local Ollama.",
        "Threat-intel is exec tracing + a 13-rule ATT&CK table only — not a full detection pipeline.",
    ]:
        L.append(f"- {lim}")

    L.append("\n## Architecture\n![architecture](architecture.png)\n")

    (R / "SUMMARY.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("wrote", R / "SUMMARY.md")


if __name__ == "__main__":
    main()
