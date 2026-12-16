"""Build the Case 7 test set: good rules and broken rules with one known defect each.

    python3 research/case7/tools/build_testset.py

Good rules are the real ones in detections/rules/ with their tests. Real rules the
pipeline should block are kept in testset/real/. Each other broken rule
is a copy of a good rule (and its tests) with one change, written to
testset/broken/<name>.yml and <name>.tests.yml. The expected stage is where the
pipeline should stop it, set here before the first scored run.
Writes testset/manifest.yml.
"""
import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
CASE7 = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(CASE7))
RULES = os.path.join(ROOT, "detections", "rules")
TESTS = os.path.join(ROOT, "detections", "tests")
OUT = os.path.join(CASE7, "testset", "broken")


def read(path):
    return open(path, encoding="utf-8").read()


def sub(text, old, new, count=1):
    if old not in text:
        raise SystemExit(f"build_testset: {old!r} not found")
    return text.replace(old, new, count)


SHELL = "win_iis_worker_spawns_shell"
RUN = "win_run_key_programdata"
SUDO = "lnx_sudo_list_by_service_account"

# name: (base rule, expected stage, defect, change to rule text, change to tests text)
BROKEN = {
    "invalid_yaml": (SHELL, "lint", "YAML indentation broken",
                     lambda r: sub(r, "  parent:\n    ParentImage", "  parent:\n ParentImage"), None),
    "undefined_selection": (SHELL, "lint", "condition names a selection that doesn't exist",
                            lambda r: sub(r, "condition: parent and shell", "condition: parent and shells"), None),
    "missing_falsepositives": (SHELL, "lint", "required field falsepositives missing",
                               lambda r: re.sub(r"falsepositives:\n(  - .*\n)+", "", r), None),
    "no_technique_tag": (SHELL, "lint", "only a tactic tag, no ATT&CK technique",
                         lambda r: sub(r, "  - attack.t1505.003\n", ""), None),
    "revoked_technique": (SHELL, "lint", "ATT&CK tag revoked in the pinned version (T1562.001)",
                          lambda r: sub(r, "attack.t1505.003", "attack.t1562.001"), None),
    "invented_technique": (SHELL, "lint", "ATT&CK tag that doesn't exist (T1999)",
                           lambda r: sub(r, "attack.t1505.003", "attack.t1999"), None),
    "unknown_field": (SHELL, "metadata", "field name the log source doesn't have (ProcessName)",
                      lambda r: sub(r, "Image|endswith:\n      - '\\cmd.exe'", "ProcessName|endswith:\n      - '\\cmd.exe'"), None),
    "unknown_logsource": (SHELL, "metadata", "log source with no field list (windows/driver_load)",
                          lambda r: sub(r, "category: process_creation", "category: driver_load"), None),
    "evidence_missing": (SHELL, "metadata", "evidence claim not in the Case 3 store (T1003.001)",
                         lambda r: sub(r, "  - technique:T1505.003\ninspired", "  - technique:T1003.001\ninspired"), None),
    "evidence_low_confidence": (SHELL, "metadata", "evidence claim only low confidence (a domain from one tier 3 source)",
                                lambda r: sub(r, "  - technique:T1505.003\ninspired", "  - technique:T1505.003\n  - domain:claude-tools.com\ninspired"), None),
    "evidence_tag_mismatch": (RUN, "metadata", "evidence is for a different technique than the tags (T1053.005 vs T1547.001)",
                              lambda r: sub(r, "  - technique:T1547.001", "  - technique:T1053.005"), None),
    "too_few_tests": (SUDO, "metadata", "one positive test event, two are required",
                      None, lambda t: t.split("  - source: {kind: handwritten, ref: 'https://github.com/redcanaryco")[0]
                      + "negative:" + t.split("negative:")[1]),
    "unhandled_placeholder": (SHELL, "convert", "uses a %placeholder% the Splunk conversion can't fill",
                              lambda r: sub(r, "ParentImage|endswith: '\\w3wp.exe'", "ParentImage|expand: '%IISPath%\\w3wp.exe'"), None),
    "positive_misses": (SHELL, "unit", "a positive test event doesn't match the rule (typo in the parent path)",
                        None, lambda t: sub(t, "{ParentImage: 'C:\\Windows\\System32\\inetsrv\\w3wp.exe', Image: 'C:\\Windows\\System32\\cmd.exe', CommandLine: 'cmd.exe /c del",
                                            "{ParentImage: 'C:\\Windows\\System32\\inetsrv\\w3wpx.exe', Image: 'C:\\Windows\\System32\\cmd.exe', CommandLine: 'cmd.exe /c del")),
    "negative_matches": (RUN, "unit", "a negative test event matches the rule (Run, not RunOnce)",
                         None, lambda t: sub(t, "CurrentVersion\\RunOnce\\{d992c12e-cab2-426f-bde3-fb8c53950b0d}", "CurrentVersion\\Run\\VCRedistCleanup")),
    "too_broad": (SHELL, "fp", "matches any program the IIS worker starts, including ASP.NET compilers",
                  lambda r: sub(r, "      - '\\cmd.exe'\n      - '\\powershell.exe'\n      - '\\pwsh.exe'", "      - '.exe'"),
                  lambda t: t.split("negative:")[0] + "negative:\n  - source: {kind: handwritten, ref: 'normal admin activity', note: an admin opens a shell}\n"
                  "    event: {ParentImage: 'C:\\Windows\\explorer.exe', Image: 'C:\\Windows\\System32\\cmd.exe', CommandLine: 'cmd.exe', User: 'CORP\\admin'}\n"),
}

# real rules written for a story that the pipeline should block, kept in testset/real/
REAL_BROKEN = {
    "win_unblock_file_temp_script": ("metadata", "every positive test event comes from the inspiring article"),
}


def main():
    os.makedirs(OUT, exist_ok=True)
    for old in glob.glob(os.path.join(OUT, "*.yml")):
        os.remove(old)
    lines = ["# Case 7 test set. Built by tools/build_testset.py; edit that, not this file.",
             "# expect: pass, or the stage that must block the rule.", "cases:"]
    for p in sorted(glob.glob(os.path.join(RULES, "*.yml"))):
        name = os.path.splitext(os.path.basename(p))[0]
        lines += [f"  - name: {name}", f"    rule: detections/rules/{name}.yml", f"    tests: detections/tests/{name}.yml",
                  "    expect: pass"]
    for name, (stage, why) in REAL_BROKEN.items():
        lines += [f"  - name: {name}", f"    rule: research/case7/testset/real/{name}.yml",
                  f"    tests: research/case7/testset/real/{name}.tests.yml", f"    expect: {stage}", f"    defect: {why}"]
    for name, (base, stage, defect, rule_change, tests_change) in BROKEN.items():
        rule = read(os.path.join(RULES, base + ".yml"))
        tests = read(os.path.join(TESTS, base + ".yml"))
        open(os.path.join(OUT, name + ".yml"), "w", encoding="utf-8").write(rule_change(rule) if rule_change else rule)
        open(os.path.join(OUT, name + ".tests.yml"), "w", encoding="utf-8").write(tests_change(tests) if tests_change else tests)
        lines += [f"  - name: {name}", f"    rule: research/case7/testset/broken/{name}.yml",
                  f"    tests: research/case7/testset/broken/{name}.tests.yml", f"    expect: {stage}",
                  f"    defect: {defect}", f"    based_on: {base}"]
    open(os.path.join(CASE7, "testset", "manifest.yml"), "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print(f"{len(BROKEN)} broken rules written; manifest has {sum(1 for l in lines if l.startswith('  - name'))} cases")


if __name__ == "__main__":
    main()
