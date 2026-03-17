#!/usr/bin/env python3
"""
Main entry point for the Aegis security automation system.

This script runs the Orchestrator agent which processes security scan results
and dispatches them to the appropriate domain clusters.
"""

import asyncio
import sys

from aegis.orchestration.main import Orchestrator
from aegis.config import validate_all_configs, aegis_config
from aegis.exceptions import AegisError


async def main():
    """Main entry point."""
    # Validate configuration
    issues = validate_all_configs()
    if issues:
        print("Configuration issues detected:")
        for issue in issues:
            print(f"  - {issue}")
        print("\nPlease fix the configuration and try again.")
        sys.exit(1)

    # Check for required command line arguments
    if len(sys.argv) < 2:
        print("Usage: python -m aegis.main <pipeline_id>")
        print("       python -m aegis.main <pipeline_id> <mr_iid>")
        sys.exit(1)

    pipeline_id = sys.argv[1]
    mr_iid = sys.argv[2] if len(sys.argv) > 2 else None

    print(f"Aegis Orchestrator starting...")
    print(f"Pipeline ID: {pipeline_id}")
    print(f"MR IID: {mr_iid or 'not specified'}")
    print("-" * 50)

    orchestrator = Orchestrator()

    try:
        results = await orchestrator.process_pipeline(pipeline_id, mr_iid or "")

        print("\nOrchestration complete!")
        print(f"Total findings: {len(results['findings'])}")
        print(f"Dispatch manifest: {results['dispatch_manifest']}")

        if results.get("dedup_report"):
            print(f"Dedup report: {results['dedup_report']}")

        if results.get("scan_coverage"):
            print(f"Scan coverage: {results['scan_coverage']}")

    except AegisError as e:
        print(f"Aegis error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}")
        sys.exit(1)
    finally:
        await orchestrator.close()


if __name__ == "__main__":
    asyncio.run(main())
