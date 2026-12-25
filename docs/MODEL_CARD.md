# Model Card — `tm-logreg-tfidf-2.0.0-real`

> [!IMPORTANT]
> **Real-World Public Corpora — With Explicit Era/Source Caveat.** This model was trained and evaluated on **`7,587` unique real emails** from the **Jose Nazario Phishing Corpus (`CC-BY-4.0`)** and the **Apache SpamAssassin Public Corpus**. Because SpamAssassin ham/spam are from `2002–2003` while Nazario phishing spans `2005` and `2021–2025`, real-world false-positive rates on modern corporate email **must** be re-evaluated once a modern licensed legitimate corpus is available. Probabilities remain **uncalibrated (`calibrated: false`, `phishingProbability: null`)**.

## Active Model Overview
- **Model version:** `tm-logreg-tfidf-2.0.0-real` (replaced baseline `tm-logreg-tfidf-1.0.0`, backed up at `ml/baseline/model.json`)
- **Algorithm:** L2-regularized Logistic Regression (SGD, class-weighted) on L2-normalized TF-IDF unigrams/bigrams (`minDf=10`, max `1,200` terms) + 7 structured forensic features
- **Tokenizer:** `v2-stop-3to20` (self-describing metadata + `stopWords` embedded in artifact for exact training ↔ browser/Outlook parity)
- **Feature schema:** `fs-1.0.0` (`replyMismatch`, `authFailCount`, `hasCredentialReq`, `hasUrgency`, `hasObscuredUrl`, `hasActiveAttachment`, `externalLinkRatio`)
- **Artifact size:** **`35,475` bytes** (baseline: `3,016` bytes)
- **Average inference latency:** **`0.0709 ms/msg`** (Node benchmark; local Web Worker/browser inference runs offline)
- **Validation-tuned standalone threshold:** `0.325` (tuned on `2024` validation set only, FPR ≤ `0.05`)
- **Calibration:** `calibrated: false` — raw sigmoid output and TraceMail's heuristic score (`0–100`) are **never** presented as phishing probabilities

## Datasets, Usage Rights & Storage
All raw datasets were downloaded strictly **outside Git and OneDrive** (`%LOCALAPPDATA%\tracemail-ml-data\`). No Outlook inbox, personal email, or cloud vault data was accessed. No links were opened and no attachments were executed.

| Source | Rights / License | Era | Raw | Parsed | With Headers | With Links | With Attachments | Label |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| Nazario `phishing1.mbox` | `CC-BY-4.0` (attrib. Jose Nazario) | 2005 | 456 | 453 | 453 | 450 | 27 | `phishing` (`1`) |
| Nazario `phishing-2021` | `CC-BY-4.0` | 2021 | 101 | 101 | 101 | 89 | 20 | `phishing` (`1`) |
| Nazario `phishing-2022` | `CC-BY-4.0` | 2022 | 245 | 244 | 244 | 226 | 20 | `phishing` (`1`) |
| Nazario `phishing-2023` | `CC-BY-4.0` | 2023 | 419 | 417 | 417 | 398 | 39 | `phishing` (`1`) |
| Nazario `phishing-2024` | `CC-BY-4.0` | 2024 | 403 | 403 | 403 | 366 | 55 | `phishing` (`1`) |
| Nazario `phishing-2025` | `CC-BY-4.0` | 2025 | 481 | 479 | 479 | 416 | 75 | `phishing` (`1`) |
| SpamAssassin `easy_ham` + `easy_ham_2` | Public corpus (academic use; no live-system replay) | 2002–03 | 3,900 | 3,900 | 3,900 | 3,361 | 22 | `easy_ham` (`0`) |
| SpamAssassin `hard_ham` | Public corpus | 2002–03 | 250 | 250 | 250 | 241 | 5 | `hard_ham` (`0`) |
| SpamAssassin `spam` + `spam_2` | Public corpus | 2002–03 | 1,897 | 1,878 | 1,878 | 1,544 | 21 | `spam` (`0`, kept separate) |
| **Total (after dedup: `7,587` unique)** | | | **8,152** | **8,125** | **8,125** | **7,101** | **284** | **`1,788` phishing / `4,091` legit / `1,708` spam** |

## Deduplication, Shortcut Audit & Split Design
- **Parsed through TraceMail's actual `SIH26106/engine.js` `analyze()`** (body, links, auth headers, and structured features match production).
- **Shortcut stripping:** Removed `X-Spam-*`, `X-Razor*`, `X-Pyzor*`, `X-DCC*`, `X-Virus*`, `X-Bogofilter*`, `X-Mailman*`, `List-*`, `Delivered-To`, `Return-Path`, `Received`, `Status`, years (`20xx`), raw URLs/emails, mailing-list tags (`[ILUG]`, `[Razor-users]`, etc.), and HTML formatting words.
- **Shortcut caught & fixed during audit:** Initial run learned `jose` (`+5.67`), `exmh` (`-1.54`), `cvs` (`-1.69`), and `url_date` (`-1.96`). All were added to `SHORTCUT_PATTERNS` / `STOP` and retrained.
- **Campaign-group & temporal split (zero campaign leakage):**
  - `TRAIN` (`4,221`): `824` phishing (`2005`, `2021–2023`), `2,206` `easy_ham`, `129` `hard_ham`, `1,062` `spam`
  - `VAL` (`1,624`): `358` phishing (**`2024`**), `903` `easy_ham`, `40` `hard_ham`, `323` `spam`
  - `TEST (in-time)` (`1,303`): `167` phishing (`2005`, `2021–2023`), `734` `easy_ham`, `79` `hard_ham`, `323` `spam`
  - `TEST (out-of-time 2025)` (`1,575`): **`439` phishing (`2025`)**, `734` `easy_ham`, `79` `hard_ham`, `323` `spam`
- Vocab & IDF fitted strictly on **`TRAIN` only**; threshold tuned on **`VAL` only**.

## Before-and-After Results (`TEST` Out-Of-Time `2025`, `n = 1,575`)

### Standalone Classifier
| System | Thr | Prec | Recall | F1 | FPR | FNR | PR-AUC | `easy_ham` FP | `hard_ham` FP | `spam` FP | `phish` Caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline Synthetic (`1.0.0`) | `0.65` | `0.6887` | `0.1663` | `0.2679` | `0.0290` | `0.8337` | `0.5125` | `1.63%` | `7.59%` | `4.64%` | `16.63%` (`73/439`) |
| Rules-only (Review `≥ 25`) | `0.25` | `0.2463` | `0.1503` | `0.1867` | `0.1778` | `0.8497` | `0.3184` | `19.35%` | `20.25%` | `13.62%` | `15.03%` (`66/439`) |
| Rules-only (High `≥ 65`) | `0.65` | `0.0000` | `0.0000` | `0.0000` | `0.0000` | `1.0000` | `0.3184` | `0.00%` | `0.00%` | `0.00%` | `0.00%` (`0/439`) |
| **Candidate Real (`2.0.0-real`)** | **`0.325`** | **`0.9634`** | **`0.9590`** | **`0.9612`** | **`0.0141`** | **`0.0410`** | **`0.9934`** | **`0.54%` (`4/734`)** | **`5.06%` (`4/79`)** | **`2.48%` (`8/323`)** | **`95.90%` (`421/439`)** |

Confusion matrix (Candidate `2.0.0-real`, `n = 1,575`): `TP = 421`, `FP = 16`, `TN = 1,120`, `FN = 18`.
In-time test (`n = 1,303`): Precision `0.9086`, Recall `0.9521`, F1 `0.9298`, FPR `0.0141`, PR-AUC `0.9890`.

### Final Combined TraceMail Score (`fuseEvidenceScores`)
| System | Prec | Recall | F1 | FPR | FNR | `easy_ham` FP | `hard_ham` FP | `spam` FP | `phish` Caught |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline Combined (Review `≥ 25`) | `0.2601` | `0.1617` | `0.1994` | `0.1778` | `0.8383` | `19.35%` | `20.25%` | `13.62%` | `16.17%` |
| **Candidate Combined (Review `≥ 25`)** | **`0.4795`** | **`0.4260`** | **`0.4511`** | **`0.1787`** | **`0.5740`** | `19.35%` | `21.52%` | `13.62%` | **`42.60%`** |
| Baseline Combined (High `≥ 65`) | `0.5000` | `0.0023` | `0.0045` | `0.0009` | `0.9977` | `0.00%` | `1.27%` | `0.00%` | `0.23%` |
| Candidate Combined (High `≥ 65`) | `1.0000` | `0.0023` | `0.0045` | `0.0000` | `0.9977` | `0.00%` | `0.00%` | `0.00%` | `0.23%` |

## Top Learned Weights (Shortcut Audit)
- **Top phishing tokens:** `ebay (+4.42)`, `attached (+3.78)`, `bank (+3.76)`, `banking (+3.73)`, `billing (+3.62)`, `password (+3.48)`, `image (+3.38)`, `online_banking (+3.38)`, `notification (+3.36)`, `mailbox (+3.20)`
- **Top legit tokens:** `supplied (-2.61)`, `mortgage (-2.21)`, `link_discuss (-1.90)`, `opt (-1.74)`, `remove_subject (-1.63)`, `fax (-1.62)`, `subject_line (-1.62)`, `root (-1.54)`, `claim (-1.51)`, `bill (-1.46)`
- **Structured weights:** `authFailCount (+1.4511)`, `hasObscuredUrl (+0.1174)`, `hasUrgency (+0.1054)`, `hasCredentialReq (+0.1052)`, `replyMismatch (-0.2396)`, `externalLinkRatio (-0.0118)`, `hasActiveAttachment (0)`

## Remaining Gaps & Limitations
1. **Era/source shift:** Modern (`2024–2025`) legitimate corporate email was not available publicly without privacy risk; SpamAssassin (`2002–2003`) remains the negative class. Expect higher real-world FPR on modern HTML newsletters until modern licensed ham is added.
2. **Legacy `replyMismatch` bias:** Older mailing lists often rewrite `Reply-To:`, yielding a slightly negative structured weight (`-0.2396`).
3. **Uncalibrated scores:** Keep `calibrated: false` and `phishingProbability: null` until Platt/isotonic calibration is validated on modern in-domain data.
4. **English-heavy corpus:** Non-English phishing and QR/image-only lures remain underrepresented.
5. **Bounded fusion cap:** Because `mlContribution` is capped at `+12` points, many ML-detected phishing emails with minimal header rules score `< 25` (`42.6%` combined Review recall vs `95.9%` standalone). Widening ML fusion weight is an explicit product decision left untouched here.

## Reproduction Steps
```powershell
npm.cmd run ml:train-real   # downloads to %LOCALAPPDATA%\tracemail-ml-data, writes ml/candidate/
npm.cmd test                # verifies integrity, inference, rules, DKIM/SPF/DMARC, DB RLS
npm.cmd run build           # copies ml/model.json -> public/ml-model.json & builds out/
node outlook/test.cjs       # verifies Outlook add-in loads the active model
```
