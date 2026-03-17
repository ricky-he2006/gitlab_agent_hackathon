# Development server for testing Aegis agents

"""
Run individual Aegis agents for development and testing.
"""

import asyncio
import sys
import argparse

from aegis.config import validate_all_configs, redis_config
from aegis.exceptions import AegisError
from aegis.queue import RedisQueue


async def run_agent(agent_name: str):
    """Run a specific agent."""
    if agent_name == "orchestrator":
        from aegis.orchestration.main import Orchestrator
        orchestrator = Orchestrator()
        print("Orchestrator is not meant to run continuously")
        print("Use: aegis <pipeline_id> [mr_iid]")
    elif agent_name == "sast-triage":
        from aegis.sast.triage import SASTTriageAgent
        agent = SASTTriageAgent()
        await agent.run()
    elif agent_name == "sast-fix":
        from aegis.sast.fix import SASTFixAgent
        agent = SASTFixAgent()
        await agent.run()
    elif agent_name == "sast-validate":
        from aegis.sast.validate import SASTValidateAgent
        agent = SASTValidateAgent()
        await agent.run()
    elif agent_name == "dast-triage":
        from aegis.dast.triage import DASTTriageAgent
        agent = DASTTriageAgent()
        await agent.run()
    elif agent_name == "dast-fix":
        from aegis.dast.fix import DASTFixAgent
        agent = DASTFixAgent()
        await agent.run()
    elif agent_name == "dast-validate":
        from aegis.dast.validate import DASTValidateAgent
        agent = DASTValidateAgent()
        await agent.run()
    elif agent_name == "sca-triage":
        from aegis.sca.triage import SCATriageAgent
        agent = SCATriageAgent()
        await agent.run()
    elif agent_name == "sca-fix":
        from aegis.sca.fix import SCAFixAgent
        agent = SCAFixAgent()
        await agent.run()
    elif agent_name == "sca-validate":
        from aegis.sca.validate import SCAValidateAgent
        agent = SCAValidateAgent()
        await agent.run()
    elif agent_name == "secrets-triage":
        from aegis.secrets.triage import SecretsTriageAgent
        agent = SecretsTriageAgent()
        await agent.run()
    elif agent_name == "secrets-fix":
        from aegis.secrets.fix import SecretsFixAgent
        agent = SecretsFixAgent()
        await agent.run()
    elif agent_name == "secrets-validate":
        from aegis.secrets.validate import SecretsValidateAgent
        agent = SecretsValidateAgent()
        await agent.run()
    elif agent_name == "iac-triage":
        from aegis.iac.triage import IaCTriageAgent
        agent = IaCTriageAgent()
        await agent.run()
    elif agent_name == "iac-fix":
        from aegis.iac.fix import IaCFixAgent
        agent = IaCFixAgent()
        await agent.run()
    elif agent_name == "iac-validate":
        from aegis.iac.validate import IaCValidateAgent
        agent = IaCValidateAgent()
        await agent.run()
    elif agent_name == "escalation":
        from aegis.shared.escalation import EscalationAgent
        agent = EscalationAgent()
        await agent.run()
    elif agent_name == "applier":
        from aegis.shared.applier import ApplierAgent
        agent = ApplierAgent()
        await agent.run()
    elif agent_name == "learning":
        from aegis.shared.learning import LearningAgent
        agent = LearningAgent()
        await agent.run()
    else:
        print(f"Unknown agent: {agent_name}")
        print("Available agents: orchestrator, sast-triage, sast-fix, sast-validate,")
        print("                  dast-triage, dast-fix, dast-validate,")
        print("                  sca-triage, sca-fix, sca-validate,")
        print("                  secrets-triage, secrets-fix, secrets-validate,")
        print("                  iac-triage, iac-fix, iac-validate,")
        print("                  escalation, applier, learning")
        return 1

    return 0


async def main():
    """Main entry point for agent runner."""
    parser = argparse.ArgumentParser(description="Run Aegis agents")
    parser.add_argument("agent", help="Agent to run")
    args = parser.parse_args()

    # Validate configuration
    issues = validate_all_configs()
    if issues:
        print("Configuration issues detected:")
        for issue in issues:
            print(f"  - {issue}")
        return 1

    return await run_agent(args.agent)


if __name__ == "__main__":
    import sys
    sys.exit(asyncio.run(main()))
