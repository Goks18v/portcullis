# Measuring it honestly

A security tool without measurements is an opinion. A bad measurement is worse, because people trust it.

## The two numbers that matter

- **Recall:** of all attacks, how many were blocked? Low recall means attackers get in.
- **False positive rate:** of all normal messages, how many were blocked? High means customers suffer and someone switches the tool off.

They pull against each other. Blocking everything gives perfect recall and a useless product.

**Why not accuracy?** If 1 message in 1,000 is an attack, a filter that does nothing is 99.9% accurate.

## Data

| Set | Used for | Licence |
|---|---|---|
| `deepset/prompt-injections` | Training and test | Apache-2.0 |
| `jackhhao/jailbreak-classification` | Training and test | Apache-2.0 |

Both are fixed to an exact revision, so the result can be repeated.

## Rules we followed

1. **Separate test data.** 514 prompts were kept apart and used only for reporting.
2. **No leakage.** 13 training prompts that also appear in the test set were removed. Otherwise the model could simply remember them.
3. **Thresholds from training data only.** The blocking point comes from 5-fold cross-validation, aiming at 1% false alarms. Choosing it on the test set would flatter the result.
4. **Compare with something simple.** Signatures alone are the baseline.

## Results on unseen prompts

| | Attacks blocked | Normal blocked |
|---|---|---|
| Signatures only | 70 of 199 (35.2%) | 0 of 315 |
| Classifier only | 176 of 199 (88.4%) | 1 of 315 (0.3%) |
| All text layers | 177 of 199 (88.9%) | 1 of 315 (0.3%) |

On the harder deepset part, the text layers blocked 42 of 60 (70%). Those attacks are short and often look like ordinary sentences.

**ROC curve and AUC.** Moving the threshold trades one number for the other, and the ROC curve draws every option. The area under it is 0.98 here. 1.0 is perfect and 0.5 is guessing.

## What this does not prove

- The test prompts come from the **same collections** as the training prompts. Attacks from elsewhere will do better against the gate. This is **distribution shift**.
- 315 normal prompts is a small sample. One false alarm in 315 is consistent with a true rate anywhere from about 0.01% to 1.8% (95% interval).
- The labels were made by other people and contain mistakes.
- Nobody here was adapting to the filter. A real attacker tries again until something works.

## Two different tests

The **Red team** page is something else. Its 30 attacks were written by the author of the rules, and the target is a script that obeys everything. It answers "did a change break a defence?", which is **regression testing**. It is not evidence about real attackers, so its perfect score should never be quoted as one.
