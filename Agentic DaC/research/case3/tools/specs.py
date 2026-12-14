# Case 3 story labels. Written 2026-12-14 by reading every article's title and
# opening (and more of the text where the opening didn't settle it), before any
# grouping code existed.
#
# A story is one real-world event or piece of research, however many articles
# retell it. Articles not listed in any story are stories of their own.
#
# STORY(set, key, title, articles, maybe=(), note=""):
#   articles: must be grouped together (pairs count for recall and precision)
#   maybe:    borderline members; their pairs with the story are neutral
# RELATED(set, a, b, note): distinct stories so close that grouping them is not
#   wrong; every pair across the two stories is neutral.
# ROUNDUP(set, article, note): a digest of many stories; every pair with it is neutral.

# ======================= MAIN SET (published 2026-11-23 to 2026-12-07) =======================
# Nov 23-30 articles come from the 2026-12-04 pull of every feed (research/phase1),
# added 2026-12-14 because Dec 1-7 alone had only 3 same-story pairs.

STORY("main", "cairn-zero-day", "AI agents on Cairn found and exploited a zero-day at an East Asian university (Amazon Threat Intelligence)",
      ["c76177176e", "44bd775b8f", "3c37bc151c"])
STORY("main", "nviso-artex-zqagent", "NVISO: ARTEX intrusions leading to the ZQAgent backdoor",
      ["fa285f542d", "1cc8bace5d"], note="The same post in German and English")
STORY("main", "microsoft-artex", "Microsoft Threat Intelligence analysis of ARTEX abuse",
      ["ae6a9e994b"], maybe=["68115d20ac"],
      note="The Perception post is product material built on that analysis")
STORY("main", "aikido-artex-attacks", "Aikido: what the ARTEX attacks tell defenders", ["7c9e31b0cd"])
STORY("main", "aikido-artex-benchmark", "Aikido: benchmarking ARTEX internally", ["20e788c983"])
STORY("main", "onyphe-offensive-ai", "Onyphe: mapping exposed offensive AI frameworks", ["61177e0404"])
STORY("main", "november-outages", "The week of major outages in November (FAA, Microsoft, banks, NSA)",
      ["683351efe7", "a89cd84775"], maybe=["1a7c66caa5"],
      note="Schneier's Guardian essay is an expanded version of his round-table piece; "
           "Dark Reading covers the same outages a week later")
STORY("main", "ai-crypto-rumors", "Rumors that a frontier AI model broke widely used cryptography",
      ["894575d813", "a1df05dafe"])
STORY("main", "troy-hunt-disclosure", "Troy Hunt's analysis of hundreds of breach-disclosure emails",
      ["10e352f3af", "277f8119d8"])
STORY("main", "drupal-fail2install", "Drupal installer flaw CVE-2026-132165 (Fail2Install) exploited, plus a follow-up flaw",
      ["3760cd9a61", "6615e25125"])
STORY("main", "elastic-9-6", "Elastic Security 9.6 release",
      ["eec2146ec1", "ef1015af77"], maybe=["186559d215", "d4f470647d"],
      note="AlertZero and the prompt-injection models are features announced with 9.6")
STORY("main", "vcenter-123890", "VMware vCenter SRP authentication bypass CVE-2026-123890 (VMSA-2026-0009)", ["b85cc8d3d3"])
STORY("main", "vcenter-123903", "VMware Directory Service authentication bypass CVE-2026-123903 (VMSA-2026-0011)", ["09e91f27f3"])
STORY("main", "hh-logging-1", "Hunt and Hackett evidence-based logging series, part 1", ["1953f4c522"])
STORY("main", "hh-logging-2", "Hunt and Hackett evidence-based logging series, part 2", ["9d07293365"])
STORY("main", "icsscanner", "Bishop Fox icsScanner release", ["a23ae8db4c"])
STORY("main", "icsscanner-detections", "Bishop Fox detection-gen from icsScanner checks", ["0f94450008"])
STORY("main", "rapid7-predictions-grading", "Rapid7 grades its 2026 predictions", ["deac99d838"])
STORY("main", "rapid7-predictions-webinar", "Rapid7 2027 predictions webinar", ["174fd8cfd9"])

STORY("main", "cyberstrikeai-isp", "AI-assisted (CyberStrikeAI) intrusion at an ISP, Microsoft research",
      ["e3f5cd8e94", "e9bf1d3244"])
STORY("main", "nsa-pqc", "NSA tells operators to move to post-quantum cryptography now (Dec 2)",
      ["5e85d368ec", "1ff7a1373c"],
      maybe=["4d7ff68d6f", "b7bcbd7541"],
      note="Leviathan's PQC guide was prompted by the NSA release but is general advice; "
           "Cloudflare's 2027 plan doesn't mention the NSA, though Aikido ties the CEO's comments to it")
STORY("main", "gartner-isoc-mq", "Gartner's first Magic Quadrant for Integrated SOC Systems",
      ["54b29de65c", "eb167ba5c7"])
STORY("main", "us-agency-breaches", "Breaches at US federal agencies",
      ["c9b8609191"],
      maybe=["440e28fa76"],
      note="Dark Reading's video leads with 1Password but also covers the agency breaches")

STORY("main", "accurasofthire", "StepSecurity: the AccuraSoftHire and HuntRole fake-interview campaign", ["2d9b527583"])
STORY("main", "polinrider-prs", "StepSecurity: PolinRider loader force-pushed into open source pull requests", ["5d3b81260c"])
RELATED("main", "accurasofthire", "polinrider-prs", "added 2026-12-14 after the first grouping run: the PolinRider post says "
        "the same operator runs the fake interviews, and both list the same server IPs. Missed when labeling")
RELATED("main", "microsoft-artex", "aikido-artex-attacks", "Aikido's post discusses the same ARTEX attack reports")
RELATED("main", "aikido-artex-attacks", "aikido-artex-benchmark", "the benchmark post is Aikido's follow-up")
RELATED("main", "ai-crypto-rumors", "nsa-pqc", "the NSA cited AI-disclosed discoveries; the rumors are about the same")
RELATED("main", "vcenter-123890", "vcenter-123903", "same component; Rapid7's second post contrasts the two CVEs")
RELATED("main", "hh-logging-1", "hh-logging-2", "parts of one series")
RELATED("main", "icsscanner", "icsscanner-detections", "the second post builds on the first")
RELATED("main", "rapid7-predictions-grading", "rapid7-predictions-webinar", "both promote the Dec 10 webinar")
ROUNDUP("main", "7021c91431", "Malwarebytes' weekly digest")
ROUNDUP("main", "eb31485a6c", "Rosecurify's weekly link list")

# ======================= HELD-OUT SET (published 2026-12-08 to 2026-12-10) =======================

STORY("holdout", "nemesiis", "NemesIIS (CVE-2026-142748) ASP.NET/IIS RCE: disclosure and mass exploitation",
      ["c5dae380a5", "68f3839161", "63254804f9", "168422577c", "4e4d466cf7", "5ce71165df",
       "73fb1886a0", "f505ca9afe", "a7de4049d7", "2e28d4a22d", "7b9e032ce2", "74f57cc377",
       "c9cbe8a2c9", "bb433345ca", "2eff0a4518", "c0d91ec868"],
      maybe=["f012440ab6"],
      note="SANS's Cloudflare GraphQL hunting diary uses NemesIIS as its example")
STORY("holdout", "patch-tuesday-2026-12", "Microsoft December 2026 Patch Tuesday",
      ["12d2b5d182", "91c5e620f1", "dd726f606f", "3e52e58bd0", "13201af30e", "466f8486f4",
       "84f11d4a2f", "2f3689627a"])
STORY("holdout", "iis-oob-105519", "Out-of-band IIS patch for exploited CVE-2026-105519 (Dec 10)",
      ["4601a15917"])
STORY("holdout", "mops-stealer-github", "Mops Stealer campaign through 3,500+ GitHub repositories (Socket research)",
      ["209339f61b", "d0c18a1b78"])
STORY("holdout", "microsoft-ai-safety", "Microsoft's call for government rules on frontier AI (Brad Smith)",
      ["c5d2b7d692"],
      maybe=["0161bfa98f"],
      note="Malwarebytes pairs it with Anthropic's new encryption rule")
STORY("holdout", "vapor-panda-artex", "VAPOR PANDA's ARTEX campaign (CrowdStrike)",
      ["b2b515ad29"],
      maybe=["d643e29738"],
      note="Microsoft's Perception post refers to its own ARTEX analysis, not CrowdStrike's")

RELATED("holdout", "nemesiis", "patch-tuesday-2026-12", "NemesIIS was fixed in that Patch Tuesday; several Patch Tuesday posts lead with it")
RELATED("holdout", "nemesiis", "iis-oob-105519", "follow-up IIS patch covered in NemesIIS updates")
RELATED("holdout", "patch-tuesday-2026-12", "iis-oob-105519", "ZDI's Patch Tuesday review was updated with the OOB patch")
