from .orchestrator import SecurityOrchestrator


def scan_contract(contract_source: str):
    result = SecurityOrchestrator().run(contract_source)
    return {
        "contract_name": result["contract_name"],
        "scan_summary": result["scan_summary"],
        "findings": result["findings"],
        "agents": result.get("agents", []),
        "workflow": result.get("workflow", []),
    }
