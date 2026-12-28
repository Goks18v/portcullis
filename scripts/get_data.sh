#!/usr/bin/env bash
# Download the public datasets at fixed revisions. Needed only for retraining.
set -euo pipefail
cd "$(dirname "$0")/.."; mkdir -p data/raw
H=https://huggingface.co/datasets
D=$H/deepset/prompt-injections/resolve/4f61ecb038e9c3fb77e21034b22511b523772cdd/data
J=$H/jackhhao/jailbreak-classification/resolve/2f2ceeb39658696fd3f462403562b6eea5306287/default
curl -fsSL -o data/raw/deepset_train.parquet "$D/train-00000-of-00001-9564e8b05b4757ab.parquet"
curl -fsSL -o data/raw/deepset_test.parquet "$D/test-00000-of-00001-701d16158af87368.parquet"
curl -fsSL -o data/raw/jailbreak_train.csv "$J/jailbreak_dataset_train.csv"
curl -fsSL -o data/raw/jailbreak_test.csv "$J/jailbreak_dataset_test.csv"
# Everyday checker: reported scam texts (CC BY 4.0), personal texts (CC BY 4.0), emails, links (CC BY 4.0), company emails.
curl -fsSL -o data/raw/smishing_reports.csv https://raw.githubusercontent.com/reportsmishing/Smishing-Dataset-IMC25/a6175560b57387199871e51fbef6bc523d2516b4/dataset/final_dataset_output.csv
curl -fsSL -o data/raw/uci_sms.parquet "$H/ucirvine/sms_spam/resolve/cae486f927c250fe1d4a5b55f11357964ed1646c/plain_text/train-00000-of-00001.parquet"
curl -fsSL -o data/raw/texts.json "$H/ealvaradob/phishing-dataset/resolve/55caf9af01ae498d68ff44886ff69a4b165eb54b/texts.json"
P=$H/pirocheto/phishing-url/resolve/1375d450d4540205ac11781b807249c9509739cd/data
A=$H/Tamarillo/agent-phishing-scam-2026/resolve/db21eb67b81249abffd3a98b42c516c70e03c689/data
curl -fsSL -o data/raw/url_train.parquet "$P/train.parquet"; curl -fsSL -o data/raw/url_test.parquet "$P/test.parquet"
curl -fsSL -o data/raw/scam2026_train.jsonl "$A/train.jsonl"; curl -fsSL -o data/raw/scam2026_val.jsonl "$A/validation.jsonl"
