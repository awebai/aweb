## Changed

- **`aweb-org.yaml` takes `report-automations` under `rules:`.** `true` or `false`,
  absent is `false`. The definition that `org-definition` prints has it as
  `reportAutomations`; it counts only beside `reportAgents: true`. A kernel before
  this one refuses a file with the line.
