# Model Card — `tm-logreg-tfidf-1.0.0`

> [!WARNING]
> **Synthetic Benchmark Only.** All metrics below were measured on the built-in sanitized **synthetic** multi-family corpus (`ml/corpus.json`, 78 samples). They **must NOT** be interpreted as real-world production phishing accuracy.

## Overview
- **Model ID:** `tm-logreg-tfidf-1.0.0` (`logistic-regression-l2-tfidf-hybrid`)
- **Dataset version:** `synthetic-multifamily-v1.0.0` (`36` phishing, `30` legitimate, `12` general non-phishing spam)
- **Feature schema:** `fs-1.0.0` — TF-IDF unigrams/bigrams (`minDf=2`, L2-normalized) + 7 structured forensic features (`replyMismatch`, `authFailCount`, `hasCredentialReq`, `hasUrgency`, `hasObscuredUrl`, `hasActiveAttachment`, `externalLinkRatio`)
- **Artifact:** `ml/model.json` (`3,016` bytes, SHA-256 `6952976383fc48097af0cfb400ae9a669c0c769a0d66972e9021370610e352ad`)
- **Calibrated probabilities:** `false` (`phishingProbability` is intentionally returned as `null`)
- **Training command:** `npm.cmd run ml:train` (deterministic seed)

## Split & Leakage Prevention
- Deduplicated exact text (`78 → 78`).
- **Campaign-group-aware split:** `train=42` (`7` groups), `val=12` (`2` groups), `test=24` (`4` groups). Zero campaign group overlap across splits.
- General spam is labelled `0` (non-phishing) to avoid conflating marketing mail with phishing.

## Held-Out Test Metrics (n = 24, threshold = 0.5)
| Model | Accuracy | Precision | Recall | F1 | FPR | FNR | PR-AUC | Avg Latency |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Legacy Inline NB (36 phrases) | 0.7500 | 1.0000 | 0.5000 | 0.6667 | 0.0000 | 0.5000 | 0.8856 | 0.0122 ms |
| Multinomial NB (retrained) | 0.8333 | 0.8333 | 0.8333 | 0.8333 | 0.1667 | 0.1667 | 0.9091 | 0.0292 ms |
| **Logistic Regression Hybrid** | **0.9583** | **0.9231** | **1.0000** | **0.9600** | **0.0833** | **0.0000** | **1.0000** | **0.0157 ms** |

Confusion matrix (Logistic Regression Hybrid, test set): `TP=12, FP=1, TN=11, FN=0`.

## Documented Failure Modes
- **False positive (`syn-051`, score `0.6044`):** `"Urgent team update today meeting moved from 3pm to 4pm in conference room B"` — triggered by urgency token combined with simulated transient auth failure.
- **Limitations:** English-only, small synthetic corpus, uncalibrated raw sigmoid score. Cannot generalize to adversarial obfuscation, QR phishing, or non-English lures without retraining on large, legally licensed public datasets (SpamAssassin, Enron, Nazario).

## Replacing With Licensed Datasets
Populate `ml/corpus.json` with preprocessed records matching `[{ id, group, kind: "phishing"|"legitimate"|"spam", text, features }]`, remove raw private corpora from Git, and run `npm.cmd run ml:train` + `npm.cmd test`.
