# Deploying AccessGuard on Vultr

This guide assumes no prior Vultr experience. You end with AccessGuard on its own HTTPS URL
(`https://<your-ip-with-dashes>.sslip.io`) backed by one Vultr Cloud Compute VM, using Vultr
Serverless Inference for the LLM. Total hands-on time is about 20 minutes.

> Vultr's console changes over time. If a button name differs from what is written here, look for the
> closest equivalent; the steps stay the same.

## 1. Redeem the hackathon credit

1. Sign in at <https://my.vultr.com>.
2. Open **Billing** and find the gift code / promo code step. Enter the code from the hackathon.
3. Check that **Remaining Credit** shows **$200**. Do this before creating anything.

## 2. Create the VM (one instance only)

1. **Deploy** → **Cloud Compute**.
2. Type: a shared-CPU **Cloud Compute** plan. Pick the **smallest plan with at least 1 GB RAM**
   (2 GB gives more headroom). AccessGuard is one Python process with two SQLite files; it does not need a
   GPU, a managed database or extra block storage. Read the current hourly/monthly price on the
   [Vultr pricing page](https://www.vultr.com/pricing/) before you click deploy.
3. Location: any region near you or your judges.
4. Image: **Ubuntu 24.04 LTS x64**.
5. SSH key: add your public key (recommended) or use the root password Vultr shows you.
6. Hostname/label: `accessguard`. Deploy, then wait until the status is **Running** and copy the
   **public IPv4 address** (for example `203.0.113.10`).

## 3. Get a Serverless Inference API key

1. In the Vultr console open **Serverless Inference** (listed under Products / Serverless).
2. Create (subscribe to) an inference instance if it asks you to, then copy the **API key**.
3. Note the chat models listed in the console's model selector / Prompt tab. You can leave `VULTR_MODEL`
   empty (AccessGuard picks a chat model automatically from `GET /models`) or set it to one of them.
4. Check on the **Billing** page whether Serverless Inference usage is charged against the hackathon
   credit or as a separate subscription, and note what you see (see "What this costs" below).

Never paste the key into chat, tickets or git. It only goes into `/opt/accessguard/.env` on the VM.

## 4. Install AccessGuard

SSH in (replace the IP):

```bash
ssh root@203.0.113.10
```

Download and run the setup script (it is idempotent, so re-running it is safe):

```bash
curl -fsSL https://raw.githubusercontent.com/areeba-khaliq/accessguard/main/deploy/setup_vm.sh -o setup_vm.sh
```

```bash
sudo bash setup_vm.sh
```

If your repository URL or branch differ, pass them in: `sudo REPO_URL=https://github.com/<you>/accessguard.git BRANCH=main bash setup_vm.sh`.

The script:

- installs `python3-venv`, `git`, `ufw`, `curl` and Caddy (from Caddy's official apt repository);
- creates the non-root system user `accessguard`;
- clones the repo into `/opt/accessguard` (or pulls if it is already there), creates `.venv`, installs
  `requirements.txt`;
- creates `/opt/accessguard/data` owned by `accessguard` (the only writable path for the service);
- creates `/opt/accessguard/.env` from `.env.example` if missing, with a random `SECRET_KEY`, a random
  `DEMO_PASSWORD`, `COOKIE_SECURE=1` and `DATA_DIR=/opt/accessguard/data`;
- installs and starts the hardened systemd unit `deploy/accessguard.service`
  (`NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/opt/accessguard/data`, `PrivateTmp`,
  `Restart=always`, `RestartSec=2`, one uvicorn worker on 127.0.0.1:8000);
- writes `/etc/caddy/Caddyfile` for `<ip-with-dashes>.sslip.io` and restarts Caddy (automatic HTTPS);
- configures `ufw` to allow only 22, 80 and 443.

### How the HTTPS hostname is built

[sslip.io](https://sslip.io) resolves any hostname that embeds an IP address to that address, so you do not
need to own a domain. Replace the dots in your VM's IP with dashes and append `.sslip.io`:

| VM IP | Hostname |
|---|---|
| `203.0.113.10` | `203-0-113-10.sslip.io` |
| `45.76.12.200` | `45-76-12-200.sslip.io` |

Caddy requests a Let's Encrypt certificate for that name on first start (ports 80 and 443 must be
reachable). To use your own domain instead, point its DNS A record at the VM and run
`sudo APP_HOST=review.example.com bash setup_vm.sh`.

## 5. Add the API key and start

```bash
sudo nano /opt/accessguard/.env
```

Set `VULTR_INFERENCE_API_KEY=` to your key (optionally `VULTR_MODEL=`), save, then:

```bash
sudo systemctl restart accessguard
```

Check the key and the chosen model (prints model ids and one tiny test completion; never prints the key):

```bash
sudo -u accessguard /opt/accessguard/.venv/bin/python /opt/accessguard/scripts/check_llm.py
```

Find the demo password for the `admin`, `reviewer` and `auditor` users:

```bash
sudo grep '^DEMO_PASSWORD=' /opt/accessguard/.env
```

## 6. Verify

Health (should show `"db_ok": true` and `"worker_alive": true`):

```bash
curl -s https://203-0-113-10.sslip.io/health
```

End-to-end smoke test from your laptop (or the VM). It logs in, starts a review, approves one fix,
waits for the Executor and verifies the audit chain:

```bash
python3 -m pip install httpx
```

```bash
python3 scripts/smoke_test.py --base-url https://203-0-113-10.sslip.io --password 'YOUR_DEMO_PASSWORD'
```

The smoke test approves one (simulated) fix. Afterwards sign in as `admin` and press
**Reset demo data** on the dashboard to return to the pristine seeded state.

Open the URL in an **incognito window** on your phone and laptop to confirm judges can reach it.

## 7. Updating

```bash
sudo bash /opt/accessguard/deploy/update.sh
```

(`git pull`, `pip install -r requirements.txt`, reinstall the unit, restart, health check.)

## 8. Troubleshooting

| Symptom | What to run / check |
|---|---|
| App not responding | `sudo journalctl -u accessguard -f` (live logs), `sudo systemctl status accessguard` |
| Is uvicorn listening? | `sudo ss -ltnp \| grep 8000` and `curl -s http://127.0.0.1:8000/health` on the VM |
| HTTPS not working / certificate errors | `sudo journalctl -u caddy -n 100`; make sure ports 80 and 443 are open: `sudo ufw status`; also check any Vultr **Firewall** group attached to the instance allows 80/443; confirm the hostname in `/etc/caddy/Caddyfile` matches your IP with dashes |
| Let's Encrypt rate limit | Wait an hour, or use your own domain with `APP_HOST=` |
| Every explanation says "Template used" | Key missing or wrong: run `scripts/check_llm.py`; see the reason on the finding page and the `llm_calls` errors on the dashboard |
| "LLM budget exhausted" in the audit log | `MAX_LLM_CALLS_PER_RUN` / `MAX_RUNS_PER_HOUR` reached (cost guardrail). Wait an hour or raise them in `.env` |
| Crash demo does not come back | The process must run under systemd (`Restart=always`). Check `journalctl -u accessguard` for `exited with code 137` followed by a restart |
| Forgot the demo password | `sudo grep '^DEMO_PASSWORD=' /opt/accessguard/.env`; changing it requires **Reset demo data** (or deleting `/opt/accessguard/data/*.db` and restarting) because user hashes are created at seed time |
| Start from scratch | `sudo systemctl stop accessguard && sudo rm -f /opt/accessguard/data/*.db* && sudo systemctl start accessguard` |

## 9. Vultr credits and what this costs

The application code itself never "spends credits". Only the Vultr resources it runs on do:

- **(a) The one Cloud Compute VM**, which hosts the web app, the workflow worker, the executor, both SQLite
  files and Caddy. It is billed by the hour, up to a monthly cap, **for as long as the instance exists**,
  whether it is running or stopped.
- **(b) Serverless Inference usage** from the agent's model calls. Check the Billing page to see whether this
  draws down the hackathon credit or is billed separately, and write down what you observe:
  `Observed on <date>: ______________________________`.

### Expected footprint

One small VM plus a few dozen short model calls per review run. With the seeded data a run makes
**one call per finding (12) plus one executive summary = 13 calls**. Explanation and ticket come back in a
single JSON reply, so it is one call per finding, not two. Re-running a review on unchanged data reuses
explanations cached by finding fingerprint (only the summary is regenerated). Ask AccessGuard and the
containment page add one call per use when a key is configured. The dashboard shows "LLM calls (this run / budget)"
and total tokens from the `llm_calls` table.

### What this costs

| Item | Cost | How to check |
|---|---|---|
| Cloud Compute VM | Smallest plan that runs the app (≥ 1 GB RAM), billed hourly up to a monthly cap | Read the current price on the [Vultr pricing page](https://www.vultr.com/pricing/); this guide deliberately quotes no number |
| Serverless Inference | Per run: tokens from `llm_calls` × the per-token price | `.venv/bin/python scripts/estimate_run_cost.py` (set `INFERENCE_PRICE_PER_1M_INPUT` / `INFERENCE_PRICE_PER_1M_OUTPUT` from Vultr's pricing page to get dollars) |
| Everything else | $0 | No managed database, no Kubernetes, no GPU, no extra block storage, no load balancer |

Example (on the VM):

```bash
cd /opt/accessguard && sudo -u accessguard INFERENCE_PRICE_PER_1M_INPUT=<from pricing page> INFERENCE_PRICE_PER_1M_OUTPUT=<from pricing page> .venv/bin/python scripts/estimate_run_cost.py
```

### Guardrails against bill surprises

| Setting (`.env`) | Default | Effect when exceeded |
|---|---|---|
| `MAX_LLM_CALLS_PER_RUN` | 120 | Remaining findings use template text; `system:llm_budget_exhausted` is audited |
| `MAX_RUNS_PER_HOUR` | 6 | Further runs that hour use templates only; `system:llm_budget_exhausted` is audited |

Other built-in limits: one repair retry only for malformed model output, never for security rejections;
`max_retries=2` on transient HTTP errors; 30 s timeout; rate limits on `/login`, `/ask` and `/containment/run`.

### Cost checklist

1. After applying the gift code, confirm **Remaining Credit** shows **$200**.
2. Create **only one** instance. Do not add block storage, managed databases, load balancers or GPUs.
3. Keep the instance running until the judging period ends. A **stopped** Vultr instance is still billed;
   only **destroying** it stops charges, so destroy it only when judging is over and you no longer need the
   demo URL.
4. Set up a billing alert / notification in the Billing section if one is available.
5. If you want the demo to stay online after the credit runs out or expires, add a payment method in
   Billing; otherwise the account may be suspended and the demo will go down.
6. Re-check the credit balance after the first review run and again after a day, and compare with
   `scripts/estimate_run_cost.py`.
