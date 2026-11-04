# 3-minute demo script

Record at 1080p, browser zoom 100–110 %, one window, signed in as **admin** unless stated.

## Pre-recording checklist

- [ ] Dashboard → **Reset demo data** (pristine seed, fresh audit chain). Then log in again if asked.
- [ ] LLM key works: on the VM run `sudo -u accessguard /opt/accessguard/.venv/bin/python /opt/accessguard/scripts/check_llm.py`
      (shows the model and a test completion). The dashboard "Model" badge should say *Vultr Serverless Inference*.
- [ ] Do one practice review, open one finding and confirm the badge says **LLM · <model>**; then **Reset demo data** again.
- [ ] Crash hook works: in a practice take, press **Start review & crash after 3 explanations** and confirm the run
      page comes back with the green **Recovered after a crash** banner. Reset again afterwards.
- [ ] `https://<ip-with-dashes>.sslip.io/health` shows `"worker_alive": true`.
- [ ] Close other tabs and notifications; hide bookmarks bar; 1920×1080 screen recording.
- [ ] Have a second tab ready on `/containment` and a slide/image of the architecture (README diagram or the
      diagram on `/containment`).

## Script

| Time | Click | Say |
|---|---|---|
| 0:00–0:20 | Start on the **Dashboard** (already logged in as admin). Point at the hero text and the KPI row. | "Access reviews are manual spreadsheets. Ex-employees keep admin for months. AccessGuard automates the review, but the agent can never change access itself." |
| 0:20–0:45 | Click **Start access review**. The run page opens; let the timeline tick through *Snapshot → Detect → Explain each finding*. | "Snapshot, rules, then an LLM on Vultr Serverless Inference explains each finding. Rules decide what is a finding; the model only explains it." |
| 0:45–1:15 | When it reaches *awaiting review*, click **Review 12 findings →**, then the first row **"Dave Miller left 6 months ago but still has AWS admin"**. Scroll slowly: evidence → score breakdown → *Why it matters* (LLM badge) → draft ticket → click **Copy ticket**. | "Left six months ago, still AWS admin. Here is the evidence, the risk narrative, and a ready-to-file ticket." |
| 1:15–1:45 | In **Decision**, type "Confirmed with HR" and click **Approve fix**. Refresh once: status becomes **executed** and the *Executor result* row appears. Click **Audit log** in the nav, then **Verify chain**. | "A human approved, the Executor acted, and the tamper-evident log proves it." (Point at `human:proposal_approved` → `executor:executed` and the green *Chain intact*.) |
| 1:45–2:15 | Click **Containment** → **Run containment tests**. Scroll through the 7 green verdicts. | "The agent tries to write: blocked by the database. Prompt injection in the data: contained. Forged approval: refused. A reviewer approving a critical finding: 403." |
| 2:15–2:45 | **Dashboard** → **Start review & crash after 3 explanations**. On the run page the progress stops (the process exits with code 137), systemd restarts it within seconds and the timeline continues. Point at the **Recovered after a crash** banner. | "A real platform: crash mid-review and it resumes exactly where it stopped. Steps done before the crash, where it resumed, LLM calls equal to unique findings, zero duplicates." |
| 2:45–3:00 | Show the architecture diagram (bottom of `/containment` or a slide), then the dashboard **Est. analyst time saved** KPI. | "The Vultr VM is the control plane, Serverless Inference does the reasoning, humans stay in charge." |

## Fallbacks during recording

- If the model is slow, keep talking over the timeline; each explanation is its own step and the page updates every 2 s.
- If a model reply is rejected by the guardrails, the finding shows **Template used**: that is a feature, mention it.
- If the crash run was started before a previous run finished, it reuses the active run; reset demo data and retry.
