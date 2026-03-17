"""CLI entry point for Aegis."""

from aegis.main import main

if __name__ == "__main__":
    import sys
    import asyncio

    # Run the main function
    asyncio.run(main())
