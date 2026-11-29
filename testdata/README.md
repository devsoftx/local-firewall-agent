Synthetic pcaps, golden event files, and fixture feeds for tests. Test helpers generate them. Never download pcaps from the internet, and never commit secrets here (SPEC sections 16 and 18).

- `sensor/`: synthetic pcaps and the events the sensor emits for them (`go test ./internal/sensor -run 'TestFixtures|TestGolden' -update`).
- `inventory/`: those events enriched by the inventory, and the devices stored (`go test ./internal/inventory -update`).
- `rules/`: the verdicts the seed rules give for the enriched streams and for hand-built cases, and the seed versions guard (`go test ./internal/rules -update`).
