# First review: document access

Can you tell whether a change to an application's document access decisions
should be accepted? Use only the synthetic files in this checkout. You do not
need credentials, a model, a GPU or a running application.

## Before starting

Use a clean checkout of the revision supplied by the maintainer, Python 3.12
or newer, and a new, empty virtual environment. Run commands from the project
root. If you need an environment, choose an unused directory and run:

```sh
python -m venv ../mw-first-review
```

In the commands below, replace `python` with `../mw-first-review/bin/python`
on macOS or Linux, or `..\mw-first-review\Scripts\python.exe` in PowerShell.
An already activated fresh environment also works. Installation may download
build tools. The review itself makes no network requests.

Note the operating system, Python version and commit (`git rev-parse HEAD`).
Read the questions below before starting. Please do not look up the example
answers or ask for help during the timed attempt.

## Run the review

Start a stopwatch immediately before installing. Run each command separately
in an interactive terminal. Stop and note the step if installation or the
installation check fails.

```sh
python -m pip install .
python -I -m modelwarden doctor --json
python -I -m modelwarden packs review examples/packs/rag-visibility.json examples/packs/rag-visibility-before.json examples/packs/rag-visibility-after.json --summary
```

Note the elapsed time when the report appears. Read the exit code immediately
with `$LASTEXITCODE` in PowerShell or `echo $?` in a POSIX shell. A nonzero
code can accompany a complete report. If there is no report, record the
problem instead of guessing.

1. What was the decision? Which case should the application team investigate,
   and what did the policy require instead?
2. What happened to the number of correct decisions? Explain it using the
   other changed case and the evidence available before the change.
3. What can you conclude about a deployed application from this review?

Stop the timer when you have written your explanation. Record the total time,
including installation and interpretation, even if it exceeded ten minutes.

## Share feedback

Participation is voluntary. Send this short note to the maintainer. Do not
attach logs, paths, screenshots, real observations or identifying details.

```text
Commit / OS / Python:
First attempt without help (yes/no):
Time to report / total time (mm:ss):
Exit code / decision:
Explanation of the two changes and evidence limits:
First confusing or blocked step, if any:
```

There is no automatic submission. Keep unsuccessful attempts in the feedback;
an assisted retry is useful but is not a first attempt.
