# 03 – Google Cloud & `@evercursion.ai` Google Workspace Setup Guide

This guide walks through setting up the **Local Dev Stack** (`docker-compose.dev.yml`) and the **Google Cloud Production & Staging Infrastructure** (`evercursion-dev` and `evercursion-prod`), including dynamic philosopher email routing (`Gotthard014@evercursion.ai`) on Google Workspace.

---

## 1. Local Development Environment (`dev`)

In `dev`, you can test the entire system locally without touching Google Cloud:

```bash
# 1. Start local Neo4j 5.26 (with Graph Data Science plugin) and Mailpit SMTP/WebUI:
docker compose -f docker-compose.dev.yml up -d

# 2. Verify services:
#    - Neo4j Browser: http://127.0.0.1:7474  (Bolt: bolt://127.0.0.1:7687)
#    - Mailpit WebUI: http://127.0.0.1:8025  (SMTP: 127.0.0.1:1025)

# 3. Run the pre-commit security, AST, Karpathy Wiki & pytest gate:
python3 tools/pre_commit_gate.py
```

---

## 2. Configuring `@evercursion.ai` in Google Workspace for Dynamic AI Addresses

Because every confirmed AI configuration has its own email address (`Gotthard014@evercursion.ai`, `Georg014@evercursion.ai`, `Heinz014@evercursion.ai`, `Emmy014@evercursion.ai`, `Niklas014@evercursion.ai`), we use a **Google Workspace Catch-All / Pattern Routing Gateway** so you never have to create manual mailboxes for every persona version:

### Step 2.1: Create One Central Gateway Mailbox
1. Open [Google Admin Console](https://admin.google.com) for `evercursion.ai`.
2. Go to **Directory -> Users** and create one service user:
   - **`gateway@evercursion.ai`**

### Step 2.2: Configure Pattern-Match Catch-All Routing to `gateway@evercursion.ai`
1. In Google Admin Console, navigate to **Apps -> Google Workspace -> Gmail -> Default routing**.
2. Click **Configure** or **Add another rule**:
   - **1. Specify envelope recipients to match:** Select **Pattern match** and enter the regular expression:
     ```regex
     ^[A-Za-z]{2,24}[0-9]{3}@evercursion\.ai$
     ```
   - **2. If the envelope recipient matches the above, do the following:**
     - Under **Headers**, check **Add X-Gm-Original-To header** (Google Workspace also preserves `Delivered-To` / `To`, which `EmailChannelAdapter.parse_raw_mime_email` inspects automatically).
     - Under **Envelope recipient**, select **Change envelope recipient -> Replace recipient** and enter `gateway@evercursion.ai`.
   - **3. Options:** Select **Perform this action on non-recognized and recognized addresses**.
3. Save the rule. Now any email sent to `Gotthard014@evercursion.ai` or `Georg014@evercursion.ai` arrives immediately in `gateway@evercursion.ai` with the exact persona target intact!

### Step 2.3: Enable Outbound Sending as `<Persona>@evercursion.ai`
1. In **Apps -> Google Workspace -> Gmail -> End User Access**, enable **Allow per-user outbound gateways** or configure **SMTP relay service** (`smtp-relay.gmail.com`) restricted to your GCP Cloud Run Service Account / NAT IP, allowing any sender address in `@evercursion.ai`.
2. Ensure **SPF**, **DKIM** (`Apps -> Gmail -> Authenticate email`), and **DMARC** DNS TXT records are active on `evercursion.ai`.

---

## 3. Provisioning Google Cloud (`evercursion-dev` & `evercursion-prod`)

Run the automated provisioning script for both environments so `dev` and `prod` remain strictly isolated:

```bash
chmod +x infra/gcp/setup_gcp_infrastructure.sh

# Provision Staging / Dev project:
./infra/gcp/setup_gcp_infrastructure.sh evercursion-dev europe-west1

# Provision Production project:
./infra/gcp/setup_gcp_infrastructure.sh evercursion-prod europe-west1
```

### Connecting Gmail Push Notifications (`users.watch`) to Cloud Pub/Sub
Once `gateway@evercursion.ai` is active and `infra/gcp/setup_gcp_infrastructure.sh` has granted `gmail-api-push@system.gserviceaccount.com` publisher rights on `projects/<PROJECT_ID>/topics/gmail-inbound`:
1. Create a Cloud Pub/Sub Push Subscription pointing to your Cloud Run service URL:
   `https://<CLOUD_RUN_URL>/v1/pubsub/gmail-inbound`
2. Call the Gmail API `users.watch` endpoint on `gateway@evercursion.ai` with `topicName: "projects/<PROJECT_ID>/topics/gmail-inbound"`. Every incoming email triggers `WebhookRequestHandler.handle_pubsub_push` (`src/evercursion/app/webhook_server.py`) in real time.

---

## 4. Neo4j 5.26 + GDS in Production

`TelosMetroStore` requires Neo4j 5.26 with the **Graph Data Science (GDS)** plugin (`gds.hits.stream` for `remembering` and `gds.randomWalk.stream` for `association`). On Google Cloud, you have two clean options:
1. **Neo4j AuraDB Professional / AuraDS (Managed GCP):** Provision an instance in `europe-west1` and store `NEO4J_URI` and `NEO4J_PASSWORD` in GCP Secret Manager.
2. **Dedicated GCE Container VM:** Run `docker-compose.dev.yml` (only the `neo4j` service with a persistent SSD disk attached to `/data`) on a private VPC GCE instance reachable from Cloud Run via Serverless VPC Access.
