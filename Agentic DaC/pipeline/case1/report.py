"""Write a Markdown report of what the collector has processed, from the ledger.

    python -m case1.report                              # print to the terminal
    python -m case1.report --out case1/results/live_run.md    # save as Markdown

Lists fetch results, articles with IoCs, and every IoC with a short context.
Live runs are not labeled, so this shows what was found, not whether it is right.
"""
from __future__ import annotations

import argparse
import os
from datetime import date

from .ledger import DEFAULT_DB, Ledger


def build(ledger: Ledger) -> str:
    db = ledger.db
    status = dict(db.execute("SELECT fetch_status, COUNT(*) FROM articles GROUP BY 1").fetchall())
    total = sum(status.values())
    first, last = db.execute("SELECT MIN(published), MAX(published) FROM articles").fetchone()
    by_type = db.execute("SELECT type, COUNT(*), SUM(defanged) FROM iocs GROUP BY 1 ORDER BY 2 DESC").fetchall()
    n_iocs = sum(r[1] for r in by_type)
    with_iocs = db.execute(
        "SELECT a.url_norm, a.source, a.title, a.url, COUNT(i.value) n FROM articles a JOIN iocs i USING(url_norm) "
        "GROUP BY a.url_norm ORDER BY n DESC").fetchall()
    failed = db.execute("SELECT source, url, error FROM articles WHERE fetch_status IN ('failed','empty')").fetchall()
    hidden = db.execute("SELECT COALESCE(SUM(hidden_emails),0), COUNT(*) FROM articles WHERE hidden_emails>0").fetchone()

    out = [
        f"# Case 1 live run report ({date.today().isoformat()})", "",
        f"From the ledger (`case1/data/case1.db`). Made by `python -m case1.report`. "
        "Live runs are not labeled: this lists what the extractor returned, not whether each value is right.", "",
        "## Summary", "",
        "| | |", "| --- | --- |",
        f"| Links in the ledger | {total} (published {(first or '')[:10]} to {(last or '')[:10]}) |",
        f"| Fetched | {status.get('ok', 0)} |",
        f"| Failed or empty | {status.get('failed', 0) + status.get('empty', 0)} |",
        f"| Values unhidden from Cloudflare email protection | {hidden[0]} on {hidden[1]} pages |",
        f"| Articles with IoCs | {len(with_iocs)} |",
        f"| IoCs | {n_iocs} |", "",
        "| Type | IoCs | Defanged in the article |", "| --- | --- | --- |",
        *[f"| {t} | {n} | {d} |" for t, n, d in by_type], "",
        "## Articles with IoCs", "",
        "| IoCs | Source | Title |", "| --- | --- | --- |",
        *[f"| {r['n']} | {r['source']} | [{r['title'].replace('|', '/')}]({r['url']}) |" for r in with_iocs], "",
    ]
    if failed:
        out += ["## Not fetched", "", "| Source | URL | Error |", "| --- | --- | --- |",
                *[f"| {s} | {u} | {(e or 'no text extracted')[:80]} |" for s, u, e in failed], ""]
    out += ["## All IoCs", ""]
    for r in with_iocs:
        out += [f"### {r['source']}: {r['title']}", "", "| Type | Value | Context |", "| --- | --- | --- |"]
        for t, v, c in db.execute("SELECT type, value, context FROM iocs WHERE url_norm=? ORDER BY type, value",
                                  (r["url_norm"],)):
            ctx = (c or "").replace("|", "/").replace("\n", " ")
            out.append(f"| {t} | `{v}` | {ctx[:100]}{'…' if len(ctx) > 100 else ''} |")
        out.append("")
    return "\n".join(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=DEFAULT_DB)
    ap.add_argument("--out", metavar="PATH", help="write the report to this Markdown file")
    args = ap.parse_args()
    ledger = Ledger(args.db)
    text = build(ledger)
    ledger.close()
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        open(args.out, "w", encoding="utf-8").write(text)
        print(f"report written to {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
