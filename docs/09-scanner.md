# The code scanner

Portcullis Scan reads a Python AI project and shows how untrusted data can reach a dangerous call, line by line, across files. It never runs the code.

```
portcullis demo               # a vulnerable shop app, then its fixed version
portcullis scan path/to/code  # exit code 1 when something high or critical is found
portcullis selftest           # 61 small programs with known answers
portcullis serve              # the web workspace
```

## From a link to a fix: the whole flow

Paste a folder path, `owner/project`, or a github.com or gitlab.com address. Branch and subfolder links work too. For a private project, clone it and paste the folder path.

| Step | What happens | Why | How |
|---|---|---|---|
| 1. Read | Python files, notebooks and MCP settings are loaded | Reading is safe, running unknown code is not | A folder is read in place. A git project is downloaded as a zip and kept in memory |
| 2. Understand | Files, classes and functions are linked | Problems often cross files | Python's own parser makes a syntax tree |
| 3. Mark entries | Model replies, tool arguments, web requests and fetched pages are marked | Only data that someone else controls is a risk | Known library calls in `catalog.py` |
| 4. Mark risky calls | Calls that run code, open files, query databases and so on | These are where harm can happen | Matched by their real name, not by text |
| 5. Follow | Data is followed from 3 to 4 | A risky call that nobody can reach is not a problem | Function summaries, repeated until stable |
| 6. Decide | Findings are sorted and grouped by cause | You need to know what to fix first | A level per rule, lowered when a check exists |
| 7. Fix and prove | You edit, it scans again, and you try the attack yourself | An unchecked fix is a guess | Each finding has code before and after, and a small test |

The **Overview** page shows these steps with the real numbers of your project. The map on top shows which outside data gets through the gate.

**Simple or Expert:** the switch at the top changes the depth, not the results. Simple uses everyday words. Expert adds rule numbers, CWE and OWASP references, every place that was looked at, and the comment that accepts a finding.

**After the scan:** *Save report* gives a document for someone who has never seen the tool. SARIF is for GitHub. In a terminal, `portcullis explain PC101` prints one lesson, and `portcullis scan . -f report -o report.md` writes the report.

**Keep your fix:** edits in the page never touch your real files. *Save my changes* downloads `portcullis.patch`, and `git apply portcullis.patch` in your project's top folder applies it. A **patch** is a text file that lists changed lines, so you can read it before you apply it.

**Can you trust the examples?** A test scans all 20 lessons. Each "before" must be reported and each "after" must come out clean.

## The problem it solves

An AI app treats a model's reply like its own data. But anyone who can put text in front of the model, through a chat box, a web page or an email, can influence that reply. If the reply then reaches `exec`, a shell or a database, that person controls your server.

Reading one line does not show this. `exec(code)` is only dangerous if `code` came from outside, and that may have happened three files earlier. So the scanner follows the data.

## Words you need

- **Source:** where untrusted data enters. Portcullis knows four: a model's reply, an argument the model chose for a tool, a web request, and a fetched page.
- **Sink:** a call that is dangerous with untrusted data, such as `exec`, `subprocess.run(shell=True)` or `cursor.execute`.
- **Taint:** the mark that a value came from a source. It spreads when the value is copied, joined or returned.
- **Sanitizer:** something that makes the value safe *for one kind of sink*. `html.escape` protects a web page. It does nothing for a shell.
- **AST (abstract syntax tree):** the code as a tree of statements, made by Python's own parser. Reading it runs nothing.
- **Static analysis:** learning about a program without running it. **Dynamic analysis** runs it and watches.
- **CWE:** a public list of weakness types. CWE-94 is code injection. **CVE:** one published hole in one product.
- **SARIF:** the standard file format for scanner results. GitHub reads it and shows findings on the changed lines.
- **False positive:** a warning about safe code. **False negative:** a real hole with no warning.

## How it works

1. **Read** every file into a tree. Notebooks are joined cell by cell. A broken file is reported, and the rest still runs.
2. **Summarise each function:** which parameters reach its return value, and which reach a sink. This is a **function summary**. With summaries, a function is not read again for every caller.
3. **Repeat until nothing changes.** A summary depends on the functions it calls, so the rounds continue until they are stable. This is a **fixpoint**. There is a limit of 8 rounds.
4. **Follow objects:** values stored on `self`, methods replaced in a subclass, functions kept in a variable, and names re-exported by a package.
5. **Look for safeguards.** An allow-list (`if x in ALLOWED`) clears the value. A deny-list (`if "rm" in x`) does not, because an attacker only needs one word you forgot. A function named like a check, which can raise an error, lowers the severity by two levels and adds a note, because the tool cannot know if the check is good.
6. **Check settings:** MCP servers without a fixed version, keys in files, a whole disk given to a tool, and tool descriptions that contain orders for the model.

## Everyday use in a team

| You want to | Use | Why it works this way |
|---|---|---|
| See only what your branch added | `portcullis scan . --since main` | It scans the project twice: now, and as it was where your branch left `main`. It then compares finding IDs. So it also catches a change in one file that opens a path in another, and changes that others made to `main` are not blamed on you |
| Leave out examples or generated code | `--exclude examples`, or settings in `pyproject.toml` | The result always says how many files were skipped, so nothing goes missing silently |
| Start on an old project | `--write-baseline`, then `--baseline` | Works without git. Use `--since` if you have git |

```
[tool.portcullis]
exclude = ["examples", "*_generated.py"]
fail-on = "high"
include-tests = false
```

A misspelt setting stops the scan. If it were ignored, you would think a rule was active when it wasn't. Options on the command line win over the file, and `--no-config` ignores the file. An excluded file is not read at all, so a path that runs through it is lost too.

## Design decisions

- **Why not just search for `exec`?** A text search reports safe uses too, and people stop reading. The path is also what you need to fix the problem.
- **Why not ask an LLM to review the code?** The answer changes between runs, costs money, sends your code away, and a comment in the code could steer it. This scanner gives the same answer every time.
- **Why only the standard library?** A security tool runs with access to your code. Each dependency is another party you have to trust. The scanner itself has none.
- **Why does the finding ID ignore line numbers?** So a baseline still matches after someone adds a line above.
- **Why a baseline?** An old project may have 50 findings. Nobody fixes 50 today, but everyone can stop adding number 51.
- **Why are web fetches only "low" when the address came from an API?** The author chose that API, so this is rarely an attack.

## How well does it work?

### Published holes

I wrote down 16 CVEs in AI libraries, downloaded the affected releases (719,314 lines) and ran the scanner.

| | Found |
|---|---|
| First run, before any change | 12 of 16 |
| After general improvements | 15 of 16 |

**12 of 16 is the fairer number.** The second one was reached after looking at the misses. I improved general abilities (typed class fields, functions stored on objects, graph databases), not rules for one package.

What the numbers hide:

- The CVEs are well-known ones that I already knew, mostly "model output reaches exec". That is the kind of hole this tool was built for.
- Three of them end at the same `exec` line, so they are not independent.
- For three, the severity shown is only medium, because the library had a check that attackers could avoid.
- The miss is `pandasai` (CVE-2024-12366). It builds its steps as a list while running, so the path is not visible in the code.
- The 11 releases gave 197 findings in total: 27 critical, 74 high, 14 medium, 82 low. I read only a sample. Some are features working as designed, such as a tool whose purpose is to run Python.

Repeat it: `uv run python scripts/eval_cves.py` (about 30 seconds after the first download).

### Labelled cases

All 61 are correct: 35 dangerous ones reported on the exact line, 26 safe look-alikes silent. I wrote them together with the scanner, so this is a **regression test**. It shows that nothing broke, not how the tool does on your code.

### Current public projects

In 7 current projects it reported 12 critical or high findings. I read each path, and all 12 exist in the code. That does not make them 12 vulnerabilities: most are tools meant to run code or read files.

If you find a real hole in someone's project, tell the maintainers privately first. This is **responsible disclosure**. Never test it on a system that isn't yours.

## What it cannot see

- Languages other than Python, and libraries it has no rule for.
- Code chosen while running: plugin lists, pipelines, `getattr` with a computed name.
- Single fields. If one key of a dictionary is untrusted, the whole dictionary counts as untrusted. This causes some false positives.
- Whether a check is good. It only sees that one exists.
- Missing login, weak permissions, and business logic.

No findings means that no known path was found. It does not mean the code is safe.

## Protecting the scanner itself

It reads hostile code, so it is a target too.

- **A project can't hide itself in the web page.** The page ignores the project's own `exclude` settings. On the command line they count, because there it is your project. If you scan a stranger's code there, add `--no-config`.
- **`--since` starts nothing.** A project's git settings can name programs to run. Portcullis reads old files straight from git's store, with no checkout, filters or downloads. A test sets such traps and checks that none goes off.
- **Files it couldn't read are listed**, including files that are too large.

- **It never imports or runs the project.** A test proves this with a file that would leave a mark.
- **Limits** on file size, file count, download size and rounds. A small zip that expands to gigabytes (a **zip bomb**) is stopped while reading.
- **Git download** goes to two fixed hosts, GitHub and GitLab, and refuses redirects, so it cannot be used to reach your internal network (**SSRF**).
- **Pasted folder paths** work only when the server listens on your own computer. Otherwise a visitor could read your files.
- **Terminal output** removes control characters, so a file name cannot rewrite your screen.
- **The web page** escapes all code and blocks inline scripts.
- **Found keys are shortened** in every report.
- **The GitHub Action** pins its steps to exact commits and passes inputs as environment variables, so a branch name cannot become a command.

## Use it in GitHub

`.github/workflows/ci.yml` tests this project itself on every push. The workflow for scanning your own projects is on the **Command line and CI** page. `action.yml` and `.pre-commit-hooks.yaml` are in this folder. The project's own tests have passed on GitHub. The scan action's script was tested on a local computer, but the action has not run in a pull request yet.

## Scanner and gateway together

The scanner finds holes before release. The gateway limits damage while the app runs. Neither replaces the other: this is **defence in depth**.
