# Benign event sets

Normal activity, one JSON event per line, one file per log source
(`<product>_<category>.jsonl`). The false-positive stage runs every rule on the set
for its log source; a rule that matches more than its level allows is blocked.

These sets are small and written by hand, with deliberate near misses (an admin running
`sudo -l`, ASP.NET compiling pages under w3wp.exe, a RunOnce value in ProgramData).
Some are expected false positives that a rule's level allows (a Chocolatey task and
an NVIDIA Run value in ProgramData match the two medium-level ProgramData rules).
They are a floor, not a baseline: a captured baseline from a real environment would
replace them.
