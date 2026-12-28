# The everyday tools

Two tools for people who are not security experts. Both run entirely inside the page.

- **Check a message:** paste a text, email, link or QR code picture. It answers "looks like a scam", "be careful" or "no warning signs found", and says why.
- **Hide private details:** paste text before you give it to an AI. Names, cards, phone numbers and addresses become labels such as `[NAME 1]`. Paste the AI's answer back and the real values return.

## Why it exists

The gateway protects a company's AI system, so only a developer can use it. The same ideas help anyone: find the trick, explain it, and keep private data from leaving. **Phishing** means tricking someone into giving away a password or money by pretending to be a trusted sender. By text message it is called **smishing**.

## Why everything runs on the device

People paste their most private messages here. If they went to a server, that server would become a target, and users would have to trust us. With no server there is nothing to steal. This is **data minimisation**: the safest data is data you never collect. You can check it yourself: switch off the internet and the page still works.

## How the checker decides

1. **Clean the text.** Remove invisible characters and note look-alike letters, such as a Cyrillic "а" in "paypal".
2. **Read the links.** Only the end of the host name shows the owner. `paypal.com.account-check.top` belongs to `account-check.top`. This part is the **registrable domain**. We compare it with the real domains of about 50 companies.
3. **Look for the story.** 17 rules in English and Japanese cover parcels, blocked accounts, prizes, new numbers, gift cards and so on.
4. **Compare the wording.** One model learned from 20,447 messages, another from 4,264 links.
5. **Add it up.** Each sign has a strength from 0 to 1, combined with **noisy-OR**: `1 - (1-a)(1-b)...`. From 0.45 the answer is "be careful". From 0.75 it can be "looks like a scam".

### Why the models may not decide alone

Public data has scam messages from banks and couriers, but almost no genuine ones. A model trained on it learns "bank message = scam". In our first test the message model flagged 39% of genuine service messages. This is **dataset bias**. So a model can add weight, but "looks like a scam" always needs a sign that we can explain to the user.

### Why it never says "safe"

A missed scam costs far more than an extra warning, and people act on the word "safe". The honest answer is "no warning signs found".

## Results

Measured by `scripts/eval_everyday.mjs`, which runs the same file that people use. "Warned" means either of the two warnings.

| Test set | Messages | Warned | Of these, "looks like a scam" |
|---|---|---|---|
| Reported scam texts, English | 3,963 | 77.4% | 32.6% of all |
| Reported scam texts, Japanese | 81 | 50.6% | 7.4% of all |
| Phishing links | 1,886 | 67.6% | 10.2% of all |
| Junk and scam emails, mostly 2000s | 957 | 53.1% | 6.8% of all |
| Personal texts (should be 0) | 1,357 | 0.1% | 0% |
| Ordinary emails (should be 0) | 1,594 | 7.3% | 0.6% |
| Normal links (should be 0) | 1,886 | 1.3% | 0.1% |
| Computer-written genuine company emails (should be 0) | 457 | 93.2% | 10.7% |

### How we kept the test fair

- **No shared templates.** Scammers send one text with small changes. Messages with the same opening words were kept on one side of the split. Otherwise the model would be tested on what it had memorised.
- **No giveaways.** The reports contain placeholders such as `<URL>` that real messages never have. We replaced them, or the model would have learned "placeholder = scam".
- **No shared websites.** Sites in the link test were removed from link training.
- **Rules written on one half.** Japanese rules were written by reading one half of the reports and measured on the other.

### What the numbers do not show

- Company email that asks you to log in is nearly always flagged, genuine or not.
- Some reported "scams" are really harmless adverts, so 100% is not possible.
- Personal texts are British and Singaporean messages from the 2000s. Today's messages may give more false alarms.
- The 36 English and 25 Japanese genuine service messages in `redteam/genuine.yaml` were written for this project and looked at while tuning. They are a regression test, not evidence.
- We looked at the test totals several times while improving the rules, so expect new messages to score a little lower.

## How hiding works

Patterns find the candidates and checksums remove false ones: **Luhn** for cards, the check digit for My Number, **mod 97** for IBAN bank accounts. The same value always gets the same label, so the AI can still follow the text. Replacing a value with a label that can be reversed is called **pseudonymisation**. It is weaker than anonymisation: the rest of the text may still show who you are.

Names have no fixed pattern, so we look for clues ("my name is", "Dear", 様, さん) and let the user list their own words.

## Files

| File | Purpose |
|---|---|
| `web/everyday/engine.js` | The checker. No page access, so tests and page share it |
| `web/everyday/brands.js` | Company names and their real domains |
| `web/everyday/hide.js` | Hide and restore |
| `web/everyday/strings.js` | All text, English and Japanese |
| `Portcullis.html` | The whole app in one file. Double-click to open |
| `scripts/train_everyday.py`, `scripts/train_links.py` | Train the models |
| `tests/everyday.test.mjs` | Tests |

## Interview questions

**Why not ask a large language model?** It would mean sending private messages to a server, it costs money per check, and the message itself could try to instruct the model. Small local models are free, private, and can be measured.

**A test found a slow input. What happened?** The text `a.a.a.a...` made a link pattern take 2.8 seconds, because it retried from every position. That is **ReDoS**: a denial of service through a regular expression. We limited the number of repeats and kept the test.

**What would you do next?** Check how old a domain is, collect genuine bank and courier messages with permission, and get more Japanese examples.
