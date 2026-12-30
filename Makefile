.PHONY: demo-snapshot kit-snapshot scenario-catalog

# Re-run the local and MCP engines for the demo agents and refresh the dashboard snapshot.
demo-snapshot:
	python -m veyrix.demo_snapshot

# Re-run veyrix scan for the public red-team kit fallback.
kit-snapshot:
	python -m veyrix.kit_snapshot

# Refresh apps/web/demo/scenarios.json from veyrix.engine.catalog. Do not edit it by hand.
scenario-catalog:
	python -m veyrix.scenario_catalog
