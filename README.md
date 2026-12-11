# caos-softmax-tools

Misc [caos](https://github.com/softmax-universe/caos) tools for Softmax. Each
tool is a directory with a `.caos-expr` (its help and its image) and a worker.
Tools pin caos by commit through a `:@@=` locator, so nothing of caos is
committed here.

## datadog-weekly-sheet

Fills a Google Sheet with one value per Datadog metric query per ISO week.

| description | query | agg | 2026-W47 | 2026-W48 |
|---|---|---|---|---|
| CPU in user mode | `avg:system.cpu.user{service:caos}` | | 12.4 | 15.1 |
| Git writes | `sum:caos.git.writes.count{service:caos}` | sum | 40213 | 38877 |

- Columns are found by their row 1 header, in any order; a column with any
  other header (such as `description`) is left alone.
- `query` column: the Datadog query. It says what to measure and how machines
  combine (the leading `sum:` or `avg:`). Optional `agg` column: how the week
  becomes one number: avg (default), sum, min, max, last. Week columns: any
  header like `2026-W48` (ISO week, Monday 00:00 UTC to the next Monday).
- The tool applies `agg` by adding an hourly rollup of that method to each
  metric in the query, so `max` is the highest sample of the week and `sum` the
  total. A query must not contain `.rollup(...)`.
- A run recomputes the current week and the last complete week (adding their
  columns). The current week's cell is the value so far, replaced each run;
  the first run after a week ends writes its final value. Name other weeks in
  `weeks` to recompute them instead.
- It also fills every blank cell of any other complete week column, so a new
  header backfills.
- A query must return one series.

```
run_tool(path="<mount>/datadog-weekly-sheet",
         arguments={"spreadsheet": "<id or URL>", "sheet": "Weekly", "dry-run": "true"})
```

### Secrets

Secrets travel through caos' secret system (`design/secrets.md` in caos) and are
read from `/secret`; none is an argument.

| secret | what |
|---|---|
| `datadog-api-key` | Datadog API key |
| `datadog-app-key` | Datadog application key (read access to metrics) |
| `google-service-account` | JSON key of a Google service account |

Share the sheet with the service account's `client_email` as an editor. Then a
reader approves this tool for each secret with `caos-cli secrets-push`, with a
`reader:@@=` naming `datadog-weekly-sheet` in this repository. A grant covers
the tool's tree as pushed, so push again after the tool's code changes.

### Not yet verified

It builds and runs to the secrets check. It has not run against Datadog or
Google, which needs the secrets above.
