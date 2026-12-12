"""Write one review page per spot-check article to research/case2/spotcheck/ (gitignored).

    python3 tools/spotcheck.py              # the five picks in the README
    python3 tools/spotcheck.py 4d76f46be6   # any other article

Each page links the saved article text and its URL, then lists the labeled
behaviors with their quotes and the acceptable techniques with reasons.
"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
CASE2 = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(CASE2))  # "Agentic DaC"
PICKS = ["eb9de4818a", "9327bd5edc", "32fe209d75", "0bc0d6cc25", "29de21c8d6"]

out_dir = os.path.join(CASE2, "spotcheck")
os.makedirs(out_dir, exist_ok=True)
for key in sys.argv[1:] or PICKS:
    d = json.load(open(os.path.join(CASE2, "labels", f"{key}.json"), encoding="utf-8"))
    text = os.path.relpath(os.path.join(ROOT, d["text_from"]), out_dir)
    L = [f"# {d['title']}", "",
         f"- Article: [saved text]({text}) · [original]({d['url']})",
         f"- Set: {d['set']} · Source: {d['source']} · Date: {d['article_date']}",
         f"- Actor or campaign: {d['actor_or_campaign'] or 'none'}"]
    if d["notes"]:
        L.append(f"- Notes: {d['notes']}")
    L += ["", f"## Labeled behaviors ({len(d['behaviors'])})", "",
          "Check: should each be here? Is a clear behavior missing?", ""]
    for b in d["behaviors"]:
        L.append(f"- **{b['technique']} {b['name']}** ({b['confidence']})")
        L += [f"  > {q}" for q in b["quotes"]]
    L += ["", f"## Acceptable ({len(d['acceptable'])})", "",
          "Not required, not wrong. Check: should any be a label, or be dropped?", ""]
    L += [f"- {a['technique']} {a['name']}: {a['reason']}" for a in d["acceptable"]]
    path = os.path.join(out_dir, f"{key}.md")
    open(path, "w", encoding="utf-8").write("\n".join(L) + "\n")
    print(os.path.relpath(path, ROOT))
