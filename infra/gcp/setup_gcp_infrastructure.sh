#!/usr/bin/env bash
# Provisioning Script for Evercursion Google Cloud Infrastructure (dev & prod)
# Usage:
#   ./infra/gcp/setup_gcp_infrastructure.sh evercursion-dev europe-west1
#   ./infra/gcp/setup_gcp_infrastructure.sh evercursion-prod europe-west1

set -euo pipefail

PROJECT_ID="${1:-evercursion-dev}"
REGION="${2:-europe-west1}"
VAULT_BUCKET="${PROJECT_ID}-tenant-vaults"
PUBSUB_TOPIC="gmail-inbound"
SERVICE_ACCOUNT_NAME="evercursion-worker-sa"

echo "=== Configuring GCP Project: ${PROJECT_ID} (Region: ${REGION}) ==="
gcloud config set project "${PROJECT_ID}"

echo "1. Enabling required Google Cloud APIs..."
gcloud services enable \
  run.googleapis.com \
  pubsub.googleapis.com \
  gmail.googleapis.com \
  storage.googleapis.com \
  secretmanager.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com

echo "2. Creating dedicated least-privilege Service Account..."
gcloud iam service-accounts create "${SERVICE_ACCOUNT_NAME}" \
  --display-name="Evercursion Co-Recursion Worker Service Account" || true

echo "3. Creating GDPR-isolated Cloud Storage bucket (${VAULT_BUCKET}) in ${REGION}..."
gcloud storage buckets create "gs://${VAULT_BUCKET}" \
  --location="${REGION}" \
  --uniform-bucket-level-access \
  --public-access-prevention || true

echo "4. Creating Cloud Pub/Sub topic for Gmail Push notifications..."
gcloud pubsub topics create "${PUBSUB_TOPIC}" || true

echo "5. Granting Gmail API Push Service Account publisher rights on ${PUBSUB_TOPIC}..."
gcloud pubsub topics add-iam-policy-binding "${PUBSUB_TOPIC}" \
  --member="serviceAccount:gmail-api-push@system.gserviceaccount.com" \
  --role="roles/pubsub.publisher"

echo "6. Creating Secret Manager placeholders (populate values via gcloud secrets versions add)..."
for SECRET_NAME in EVERCURSION_MASTER_SECRET_HEX EVERCURSION_AUDIT_SIGNING_KEY_HEX OPENAI_API_KEY GEMINI_API_KEY NEO4J_PASSWORD; do
  gcloud secrets create "${SECRET_NAME}" --replication-policy="user-managed" --locations="${REGION}" || true
done

echo "=== GCP Base Provisioning Complete for ${PROJECT_ID} ==="
