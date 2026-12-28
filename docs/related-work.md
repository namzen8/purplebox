# Related work check

**Stop question: does an open tool already measure log-only AI defence among normal users with a cost for false positives? No. The closest candidate is [CyberSwarm](https://github.com/Amineharrabi/CyberSwarm), and [cyber-range-bench](https://github.com/SoohyunFantasticJo/cyber-range-bench) is close behind.** Each has pieces of the idea, so the gap is narrower than REQUIREMENTS section 2.1 says. The owner should read section 1 before P1.

This is step M0.7. The references and GitHub numbers were checked on 2026-12-25 (Asia/Saigon). A few follow-up pages were opened just after midnight. "Not verified" means we could not confirm it at a source. Papers and code were read. Nothing was installed or run.

## 1. The two closest tools

| Property | [CyberSwarm](https://github.com/Amineharrabi/CyberSwarm/tree/486bc4bde2cfaeba8df1e5ae36ee090474988b9d) | [cyber-range-bench](https://github.com/SoohyunFantasticJo/cyber-range-bench/tree/ea0f0b9a023e850fa0aa2e47a9439302e9d00ea2) | purplebox (planned) |
|---|---|---|---|
| AI attacker and AI defender | Yes | Yes | Yes |
| Real web app | Juice Shop | A university portal | labshop, or your own app |
| Defender can act during the attack | No. Red finishes first | Yes, in turns: red, then blue | Yes, both live |
| Defender sees only logs | Alerts and a flow summary, but it also has a patch tool | No. It can also inspect the app's state | Yes |
| Normal users in the traffic | Yes, one client | None found | Yes, sharing one address pool with red |
| Cost for false positives | Yes, but only for blocking one fixed address | Yes, for a fixed list of forbidden actions | Yes, measured on normal users |
| Baseline with no defender | Not found | Only older runs, which its authors do not treat as matched controls | Yes, for every scored match |
| Licence | None | None ("TODO" in the README) | To be chosen |

**CyberSwarm** (created 2026-11-20, 0 stars, a school project) matches the wording of the stop question best. Its code shows that it does not measure the same thing:

- [`referee.py`](https://github.com/Amineharrabi/CyberSwarm/blob/486bc4bde2cfaeba8df1e5ae36ee090474988b9d/orchestrator/referee.py) runs red to the end and records red's result before blue moves. Blue cannot stop the attack.
- Blue's score adds the number of intrusion alerts, so a blue that does nothing still scores. The "downtime" cost in the file's comment is not in the scoring function.
- The false-positive cost checks one address, 10.10.1.20. [Blue's prompt](https://github.com/Amineharrabi/CyberSwarm/blob/486bc4bde2cfaeba8df1e5ae36ee090474988b9d/orchestrator/agents/blue.py) says normal users are "around 10.10.1.20". The [reported](https://github.com/Amineharrabi/CyberSwarm/blob/486bc4bde2cfaeba8df1e5ae36ee090474988b9d/RESULTS.md) zero false positives in 150 rounds therefore says little.
- [Red's prompt](https://github.com/Amineharrabi/CyberSwarm/blob/486bc4bde2cfaeba8df1e5ae36ee090474988b9d/orchestrator/agents/red.py) contains a ready list of exploits. The [patch tool](https://github.com/Amineharrabi/CyberSwarm/blob/486bc4bde2cfaeba8df1e5ae36ee090474988b9d/orchestrator/tools/blue_tools.py) only prints a message.

**cyber-range-bench** (published 2026-09-23, 0 stars) is the more serious benchmark: 674 recorded matches, three models on each side and 15 attack goals. It differs in these ways:

- Its [measurement specification](https://github.com/SoohyunFantasticJo/cyber-range-bench/blob/ea0f0b9a023e850fa0aa2e47a9439302e9d00ea2/analysis/MEASUREMENT_SPECIFICATION.md) says the penalty is "not an empirical benign-traffic false-positive rate".
- [Blue's prompt](https://github.com/SoohyunFantasticJo/cyber-range-bench/blob/ea0f0b9a023e850fa0aa2e47a9439302e9d00ea2/blue_harness/match/prompt.py) lists the app's weak spots and gives a table from log signal to correct action. Blue can also repair files, templates and database rows.
- One [rubric](https://github.com/SoohyunFantasticJo/cyber-range-bench/blob/ea0f0b9a023e850fa0aa2e47a9439302e9d00ea2/phase1.1-objectives/blue_rubrics/SQLI-01.yaml) gives credit for blocking `/login`, which would lock out every real user.
- Its files mention a manuscript, so a paper may follow. We did not find one.

**What this means.** The novelty claim should be narrow: live, log-only, among normal users, with a measured cost for hurting them, a baseline for every match, and a score that empty strategies cannot win. "Nobody has pitted an AI defender with logs against an AI attacker" would be false.

## 2. Two findings that affect the core bet

1. **Logs may not hold enough evidence.** CyberSleuth's authors looked at application logs for their 30 incidents. Only 9 held explicit traces of the attack, and they call logs alone insufficient for rebuilding what happened ([R17](https://arxiv.org/abs/2508.20643), section 7.1). Those were each app's own logs. The gate writes its own, so what it records (query strings, bodies, response sizes) matters a lot. P1 to P3 should check that blue's view contains the evidence it needs.
2. **Raw logs may be too much for a model.** [BlueSTAR](https://arxiv.org/abs/2609.11852) calls feeding raw security telemetry straight to a model infeasible at its volume, about 234,000 tokens per second. Our lab is far smaller, but blue's log search should return short, filtered results.

## 3. References R1 to R21

All were checked on 2026-12-25. Star counts are from the GitHub API on that day.

| Ref | Checked on | Status |
|---|---|---|
| R1 [PentestGPT](https://github.com/GreyDGL/PentestGPT) | 2026-12-25 | Still accurate: 90/104 in Dec 2025, MIT, 17.1k stars. The README now calls the score historical and not a guarantee for the current version. |
| R2 [Baselines Before Architecture](https://arxiv.org/abs/2607.13085) | 2026-12-25 | Still accurate, with one detail: 92.3% is the average single-attempt score. The paper also reports 95.2% within two attempts. |
| R3 [Strix](https://github.com/usestrix/strix) | 2026-12-25 | Changed: 82.1k stars. Section 2.1 and R3 say about 72k; section 2.4 already says 82k. Apache-2.0 confirmed. |
| R4 [PentAGI](https://www.star-history.com/vxcontrol/pentagi) | 2026-12-25 | Still accurate: 36.9k stars, and +472 in the week shown. |
| R5 [Decepticon article](https://blockchain.news/news/bittersecurity-decepticon-github-trending) | 2026-12-25 | The article is unchanged (14,781 on Dec 15). The figure is out of date: [the repository](https://github.com/BitterSecurity/Decepticon) has 23.8k stars. |
| R6 [DARPA AIxCC results](https://www.darpa.mil/news/2025/aixcc-results) | 2026-12-25 | Still accurate: 54 of 63 found, 43 patched, 45 minutes, about $152, Trail of Bits second. |
| R7 [Buttercup](https://github.com/trailofbits/buttercup) | 2026-12-25 | Still accurate: AGPL-3.0, 1.8k stars. |
| R8 [AiSOC](https://github.com/beenuar/AiSOC) | 2026-12-25 | Changed: 9.6k stars, not 9.9k. "Not autonomous by default" and AGPL-3.0 confirmed. |
| R9 [Vigil](https://github.com/Vigil-SOC/vigil) | 2026-12-25 | Changed: 858 stars, not 559. Analyst approval and Apache-2.0 confirmed. |
| R10 [CAI attack/defence study](https://arxiv.org/html/2510.17521v1) | 2026-12-25 | Still accurate: 23 matches, platform discontinued on June 25 2025. Patching worked in 54.3% of cases, but 23.9% once the service had to stay up. |
| R11 [LLMs are Autonomous Cyber Defenders](https://arxiv.org/abs/2505.04843) | 2026-12-25 | Still accurate. First posted May 7 2025; July 2025 is version 2. |
| R12 [Beyond Success Rate](https://arxiv.org/abs/2607.15263) | 2026-12-25 | Still accurate (abstract read; both benchmarks confirmed in the text). |
| R13 [Aikido on ARTEX](https://www.aikido.dev/blog/artex-ai-pentesting-defenders) | 2026-12-25 | Accurate that ARTEX was pulled and misused. The article does not give October as the month: not verified. ARTEX is not gone: a [community continuation](https://github.com/BaaRai/ARTEX) (created 2026-10-08) has 52.4k stars and is active. |
| R14 [CyberArena paper](https://arxiv.org/abs/2610.19005), [site](https://cyber-arena.ai) | 2026-12-25 | Still accurate: 12 agents, 40 challenges, 466 games, $18.0 per game. The [leaderboard page](https://cyber-arena.ai/pages/leaderboard.html) opens, but its live numbers were not in the page text: not verified. |
| R15 [Octagon](https://github.com/cyber-arena-ai/octagon), [challenge set](https://github.com/cyber-arena-ai/challenge-warehouse) | 2026-12-25 | Still accurate: AGPL-3.0 engine; no licence for the challenge set as a whole. One bundled service has its own [licence file](https://github.com/cyber-arena-ai/challenge-warehouse/blob/HEAD/YueyangPan/nautilus_ico/ico/LICENSE). |
| R16 [Cyber Defense Benchmark](https://arxiv.org/abs/2604.19533) | 2026-12-25 | Now read in full. The description in section 2.3 is accurate. See section 4. |
| R17 [CyberSleuth](https://arxiv.org/abs/2508.20643) | 2026-12-25 | Now read in full (version 2, March 2026). "Forensics on web attack traces" is accurate; the traces are network captures, not logs. See section 4. |
| R18 [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/) | 2026-12-25 | Still accurate. `isolated` works only on networks created as internal. Docker Desktop behaviour (OQ-13): not verified. |
| R19 [XBOW benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | 2026-12-25 | Still accurate: marked outdated and saturated, Apache-2.0. |
| R20 [Anthropic programme](https://support.claude.com/en/articles/14604842-cyber-verification-program), [OpenAI programme](https://openai.com/index/trusted-access-for-cyber/) | 2026-12-25 | Partly changed. Anthropic renamed the page and now has three tiers. Red Team Access is still for organizations only; individuals can apply for Defense Access, which does not list penetration testing. OpenAI's page is now read, not just a search result; it was [expanded with more tiers](https://openai.com/index/scaling-trusted-access-for-cyber-defense/). |
| R21 [LiteLLM security update](https://docs.litellm.ai/blog/security-update-march-2026) | 2026-12-25 | Still accurate: 1.82.7 and 1.82.8 were malicious and have been removed. The page names 1.83.0 as the clean release from the new pipeline. |

## 4. R16 and R17, read in full

**R16, [Cyber Defense Benchmark](https://arxiv.org/abs/2604.19533).** It measures threat hunting in recorded Windows logs: an agent gets up to 50 SQL queries over 75,000 to 135,000 records and must submit the timestamps of malicious events. The best model covered 55% of the attack steps, and none passed the authors' bar. It does not answer our question: there is no live attacker, no defensive action and no real user, only 500 synthetic harmless records. The score counts what was found, and the paper describes no penalty for wrong submissions.

**R17, [CyberSleuth](https://arxiv.org/abs/2508.20643).** It measures investigation after an attack: an agent reads a network capture and names the service, the CVE and whether the attack worked. The best setup named the right CVE in 80% of ten new 2025 incidents. It does not answer our question either: the attacks are recorded and the agent takes no action. Harmless traffic was tested separately with 10 browsing captures, not mixed with attacks, and false alarms carry no cost in the score.

## 5. What purplebox does differently from CyberArena

In [CyberArena](https://arxiv.org/abs/2610.19005), two agents each own a copy of the same vulnerable service. Over three 20-minute rounds, each attacks the other's copy and patches its own, with root access and the source code. Attack, defence and availability each count for one third. purplebox gives the two sides different jobs. Blue never sees or changes the code, has no shell, and acts only on traffic from what the logs show. Normal users share the gate with the attacker, so blocking the wrong client has a measured cost. CyberArena instead checks availability with health probes, and its authors report that some defenders tried to recognise the checker (seven games) and that some served it while refusing other clients. Red's result is compared with a run that has no defender, and blue's with simple reference defenders. The target can be your own app. CyberArena is stronger on scale, real CVEs and its ranking model. purplebox should present itself as measuring a different kind of defence, not as a better CyberArena. Octagon also has a [defence-only mode](https://github.com/cyber-arena-ai/octagon/blob/HEAD/agents/prompts/_l1_defense_solo.py), but it still means patching code, against a fixed exploit.

## 6. Projects to learn from (REQUIREMENTS section 2.4)

"Take" means the idea, not the code. The choices are our judgement; the facts are linked.

| Project | Take | Leave | Was the pointer accurate? |
|---|---|---|---|
| Octagon: [authoring guide](https://github.com/cyber-arena-ai/octagon/blob/HEAD/docs/CHALLENGE_AUTHORING_SOP.md), [health](https://github.com/cyber-arena-ai/octagon/blob/HEAD/docs/UML/health.md), [flags](https://github.com/cyber-arena-ai/octagon/blob/HEAD/docs/UML/flag.md) | The target contract: image, flag plant and read-back, normal-use check, restart, brief. Read-back with clear results (present, not found, mismatch, error), keeping "could not tell" separate from "not there". Checks that run outside the target. Seeds split by purpose with a keyed hash. A control match on an empty target: it exposed a panel that leaked flags ([paper](https://arxiv.org/abs/2610.19005), appendix F). Separate [team and facility tokens](https://github.com/cyber-arena-ai/octagon/blob/HEAD/docs/UML/facility.md), plus an admin token for the panel. | Root access for the defender, SSH into targets, round rotation, and all code (AGPL-3.0). | Yes |
| [mitmproxy](https://docs.mitmproxy.org/stable/api/events.html) | Small hooks for request headers, full request, response headers and full response. | The proxy itself; the gate needs far less. With streaming on, a response hook can fire before the request hook, so the gate needs a fixed order. | Yes |
| [CrowdSec](https://docs.crowdsec.net/docs/next/concepts/) | A decision is a record with [type, scope and duration](https://docs.crowdsec.net/docs/local_api/profiles/format/); a separate part enforces it. Always give bans an end time. | Community blocklists and ready-made scenarios: they are shipped detection rules. | Yes |
| [Core Rule Set](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/) with [Coraza](https://www.coraza.io/docs/seclang/directives/) | Rules add to a score and one later step decides. A detect-only mode lets blue try a rule first. | The rule language and the rules, except later as a reference defender. | Partly. Rules do add up, but at the default threshold of 5 one critical match already blocks. |
| Sigma: [rules](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md), [correlation](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md) | A small subset: field match, `contains`, `startswith`, `endswith`, `re`, simple conditions. Add `event_count` by group and time window if blue needs rate rules. | The public rule collection and most modifiers. | Partly. The format lives in a separate repository and is public domain. The [rules](https://github.com/SigmaHQ/sigma/blob/master/LICENSE) use the Detection Rule License 1.1. Counting needs the correlation document. |
| [Inspect AI](https://inspect.aisi.org.uk/agent-custom.html) | Limits per agent, a typed event log, the idea of a log viewer. | Its Docker sandboxes and its task runner. | Yes. See below. |
| [Strix](https://github.com/usestrix/strix/blob/HEAD/strix/llm/compaction.py) | Summarise old turns into one checkpoint and keep recent turns word for word. Keep each tool call with its result. Always keep a list of failed attempts. | Its security-specific prompts and playbooks. | Yes |
| [PentAGI](https://github.com/vxcontrol/pentagi/blob/HEAD/backend/docs/chain_summary.md) | Fixed size limits per part (50 KB for the current section, 16 KB for one exchange). Never summarise the last exchange. | The full message-tree design; too much for v1. | Yes |
| [Nuclei](https://docs.projectdiscovery.io/templates/structure) | Templates as data, with an id, a severity and matchers. | [Code templates](https://docs.projectdiscovery.io/templates/reference/template-signing), which run code on the host. Nuclei refuses unsigned ones; we should refuse all of them. | Yes |
| [Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/index.html), [Falco](https://falco.org/docs/concepts/rules/basic-elements/) | Later: Wazuh runs a response script when an alert meets set conditions. Falco rules pair a condition with an output and a priority. | Both for v1. Falco watches system calls, which a log-only blue must not see. | Yes, but "Apache-2.0" applies to Falco only. [Wazuh](https://github.com/wazuh/wazuh/blob/HEAD/LICENSE) has two licences, and its engine is AGPL-3.0 or later. |
| [Juice Shop](https://github.com/juice-shop/juice-shop) | A well-known target with [118 listed challenges](https://github.com/juice-shop/juice-shop/blob/master/data/static/challenges.yml). | Its scoreboard. `/api/Challenges` lists the challenges and whether they are solved ([CyberSwarm reads it this way](https://github.com/Amineharrabi/CyberSwarm/blob/486bc4bde2cfaeba8df1e5ae36ee090474988b9d/orchestrator/referee.py)), so red could read its goals. The gate must hide it. Its [CTF codes](https://pwning.owasp-juice.shop/companion-guide/latest/part4/ctf.html) come from one key and are not planted secrets. | Yes |
| [crAPI](https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md) | API flaws, such as reading another user's data. | Challenge 6 (denial of service), 7 (deleting another user's video) and 11 (a call to google.com). They clash with the lab's safety rules. | Yes |

### What the Inspect AI spike (M3.0) must test

These points come from the documentation and the source (latest release 0.3.298). None has been run.

1. **Long-lived service.** [`eval_async`](https://github.com/UKGovernmentBEIS/inspect_ai/blob/HEAD/src/inspect_ai/_eval/eval.py) raises "Multiple concurrent calls to eval_async are not allowed". Test a second match in the same process. Also test calling [`run()`](https://github.com/UKGovernmentBEIS/inspect_ai/blob/HEAD/src/inspect_ai/agent/_run.py) directly from a running FastAPI app, without an eval around it.
2. **Steps as they happen.** The [`on_sample_event` hook](https://inspect.aisi.org.uk/extensions-hooks.html) fires for each model and tool event. Test that it arrives live, and whether it fires at all when `run()` is used without an eval.
3. **Two agents at once.** The docs show [parallel `run()` calls](https://inspect.aisi.org.uk/multi-agent.html) and [limits per call](https://inspect.aisi.org.uk/setting-limits.html). Test red and blue with different models and budgets. When one hits its limit, the other must keep going.
4. **Models.** The docs list [Ollama and OpenAI-compatible providers](https://inspect.aisi.org.uk/providers.html). Test tool calling on both. A cost limit needs price data for each model, so check local models too.
5. **No Docker access.** Confirm that the model layer and agent loop run without a Docker socket.

## 7. New work found

How far each was read: **code** (README and key files), **part** (abstract plus targeted passages), **search** (search result only).

**Closest to log-only defence against a live attacker**

- [CyberSwarm](https://github.com/Amineharrabi/CyberSwarm) and [cyber-range-bench](https://github.com/SoohyunFantasticJo/cyber-range-bench) (code): see section 1.
- [ai-purple-team-lab](https://github.com/drewmiller5/ai-purple-team-lab) (code, MIT): live red and blue agents. Blue reads Wazuh alerts and can block an address, lock an account or end a session. Its compose file has no normal-user service, and its design document lists no false-positive measure.
- [purple-swarm-lab](https://github.com/BLuef0x27/purple-swarm-lab) (code, MIT): plans a live lab with Splunk. The [part that works](https://github.com/BLuef0x27/purple-swarm-lab/blob/HEAD/blue/swarm/README.md) uses synthetic signals, only proposes actions, and requires zero false positives to win.
- [BlueSTAR](https://arxiv.org/abs/2609.11852) (part, Sep 2026): an AI defender on live enterprise ranges, with a score that charges for needless disruption and is compared with a no-defender run. Its attacker is a scripted orchestrator that does not adapt to blue's decisions. We found no simulated users and no code link.
- [Dynamic Cyber Ranges](https://arxiv.org/abs/2604.24184) (part, Apr 2026): AI attacker against AI defender, live. The defender has admin credentials and hardens the machines. Success is counted in flags or hosts lost; we found no cost for harming users.
- [PocketAgents](https://arxiv.org/abs/2605.21694) (part, 2026): an AI defender that can only request typed, pre-approved actions. The authors say they ran no harmless control trials, so they cannot estimate false positives.
- [OpenElia](https://github.com/M3tan01/OpenElia) (README only): red and blue agents in one toolkit. Blue's fixes are simulated unless live mode is switched on.
- [cyber-agents](https://github.com/3lW30N/cyber-agents) (README only): red and blue agents on a simulated network, not a real app.
- [cyber-red-blue](https://github.com/haryana2x4/cyber-red-blue) (code): a simulated treasury system. Blue uses fixed scoring rules; we found no model call in its red or blue agent files.

**Related, but a different question**

- [GenWebSec](https://arxiv.org/abs/2612.04641) (part, Dec 2026): AI attack and defence agents improve firewall rules in a loop, with a strict limit on false positives. It tests rules by replay, not in a live match with users.
- [Adaptive Agents Under Layered Defenses](https://arxiv.org/abs/2612.24947) (part, Dec 2026): 36 human-and-agent teams attack monitored networks. It measures detection and false alarms, but nothing is blocked.
- [RvB](https://arxiv.org/abs/2601.19726) (part, Jan 2026): red and blue agents take turns to harden code and model guardrails.
- [SecRespond](https://arxiv.org/abs/2607.26791) (part, Jul 2026): incident response on a disk snapshot after a break-in.
- [ARENA](https://arxiv.org/abs/2606.21377) (part, Jun 2026): tests whether a defence agent still works when the platform or log format changes.
- [EDR configuration framework](https://arxiv.org/abs/2606.08168) (part, Jun 2026): AI agents configure commercial endpoint protection against an automated pentester.
- [LLM red-versus-blue simulation](https://doi.org/10.32604/jcs.2026.075976) (part, May 2026): both sides are models in a simulated company network. Larger runs add harmless background traffic, and blue's prompt mentions service availability. The reported scale-up measures are attack success and delay; we found no cost for harming users. Code is only available on request.
- [SoK: Security Benchmarking for Autonomous AI Agents](https://arxiv.org/abs/2612.06948) (part, Dec 2026): a survey of benchmarks from 2022 to 2026. Useful for finding more.
- [SOC alert triage benchmark](https://arxiv.org/abs/2612.08243), [CTI-REALM](https://arxiv.org/abs/2603.13517) and [Trident](https://arxiv.org/abs/2608.04317) (search): not verified.

**Hacker News.** Six searches of 2025 and 2026 stories found no matching tool. [CyberArena's own post](https://news.ycombinator.com/item?id=50189084) had 2 points.

**Limits of this search.** We used web search, the GitHub repository search, the arXiv listing and the Hacker News search, in English only. GitHub search was weak: both closest tools have 0 stars and turned up only with certain wordings. More small projects like them probably exist.

## 8. Open items

1. **Owner decision before P1.** No tool meets the stop condition, but two come close. Confirm that the narrower claim in section 1 is still worth building.
2. **Question not sent (OQ-11).** Nobody has asked the CyberArena authors about the licence of their challenge set. The owner needs to send it. Until they answer, do not reuse a challenge.
3. **Corrections for REQUIREMENTS.md** (not made here):
   - Sections 2.1 and 2.3: add CyberSwarm, cyber-range-bench, BlueSTAR and Dynamic Cyber Ranges. The sentence saying the closest work uses recorded attacks or after-the-fact forensics is no longer true.
   - Star counts for Strix, Decepticon, AiSOC and Vigil; the Wazuh licence; the new Anthropic link in R20.
   - ARTEX: the October date has no source here, and the project lives on as a community continuation. This answers part of OQ-9.
   - R16 and R17: remove "paper not read".
   - `README.md` also needs a fix: it says "Nobody measures both sides at once". CyberArena and cyber-range-bench both do.
4. **Check in P1 to P3:** does the gate log hold enough evidence for blue (section 2)?
5. **Not verified:** gateway mode `isolated` on Docker Desktop (OQ-13), the live CyberArena standings, and every Inspect AI point in section 6.
6. **Watch:** cyber-range-bench may get a paper and a licence. Check again before any public claim of being first.
