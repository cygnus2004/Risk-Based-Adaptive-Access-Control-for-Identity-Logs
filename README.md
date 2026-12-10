# Cloud IAM Risk-Based Adaptive Access Control

Hybrid threat-detection and adaptive Policy Decision Point (PDP) for AWS CloudTrail identity logs, combining:
- **Deterministic IAM rules** ([rules.py](rules.py))
- **Unsupervised anomaly detection** (`IsolationForest` in [anomaly.py](anomaly.py))
- **Threat-intel IP/CIDR blocklists** ([threat_intel.py](threat_intel.py))
- **Adaptive PDP** with severity floors (`RULE_DENY_FLOOR = 30`, `THREAT_DENY_FLOOR = 80`) and rolling windowed percentile recalibration ([pdp.py](pdp.py), [pipeline.py](pipeline.py))
- **Explainable enforcement logging** ([pep.py](pep.py) → `incident_log.csv`)

---

## Dataset Attribution & Setup

This project uses the public **flaws.cloud** AWS CloudTrail dataset published by **Summit Route** (Scott Piper):
- Source: <https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/>

Raw CloudTrail CSVs (`flaws_cloudtrail00.csv`–`19.csv`), `demodata.csv`, `model_state.joblib`, `live_state.joblib`, `threat_feed_cache.txt`, and `practical_dataset.csv` are excluded from Git via `.gitignore`.
1. Place `flaws_cloudtrail00_refined.csv`–`19_refined.csv` in `../flaws_cloudtrail_logs/` (or refine raw CSVs using `../exeldataselector.py`).
2. Copy or link `flaws_cloudtrail00_refined.csv` as `demodata.csv` inside `iam-threat-detector/` for single-file demo/validation scripts.

---

## Running with Docker (Recommended Cross-Platform)

```powershell
# Build image
cd "iam-threat-detector"
docker build -t iam-threat-detector .

# Run unit tests
docker run --rm -v "${PWD}:/app" iam-threat-detector python -m unittest -v

# Run full 80:20 training (00-15 train, 16-19 test) and practical benchmark
docker run --rm -v "D:\Minor Project 1:/workspace" -w /workspace/iam-threat-detector iam-threat-detector python train_full.py
docker run --rm -v "D:\Minor Project 1:/workspace" -w /workspace/iam-threat-detector iam-threat-detector python run_practical.py
```

---

## Running Locally (Python 3.13)

```powershell
pip install -r requirements.txt

# Unit tests (27 tests)
python -m unittest -v

# Core pipeline & live stream simulation (measures ms/event and persists live_state.joblib)
python main.py
python run_batch.py
python run_live.py

# Evaluation, ablation & sensitivity studies (evaluated on synthetic/injected scenarios)
python validation.py
python ablation.py
python weight_sensitivity.py

# Full 80:20 training & practical benchmark
python train_full.py
python generate_practical_dataset.py
python run_practical.py

# Refresh remote threat-intel feed cache (FireHOL level1)
python threat_intel.py --refresh
```
