import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentic_vuln_detector import scan_contract
from agentic_vuln_detector.cli import main
from agentic_vuln_detector.dashboard import build_dashboard_html
from agentic_vuln_detector.live import BlockchainRPCClient, LiveContractValidator
from agentic_vuln_detector.orchestrator import SecurityOrchestrator
from agentic_vuln_detector.agents.base import AgentContext
from agentic_vuln_detector.agents.agreement import LLMAgreementAgent
from agentic_vuln_detector.models import Finding


def _start_test_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def test_blockchain_rpc_client_builds_jsonrpc_requests():
    client = BlockchainRPCClient("https://example.com/rpc")
    payload = client.build_request("eth_getCode", ["0xabc", "latest"])

    assert payload["jsonrpc"] == "2.0"
    assert payload["method"] == "eth_getCode"
    assert payload["params"] == ["0xabc", "latest"]


def test_gpt_6_1_sol_uses_compatible_openai_parameters():
    from agentic_vuln_detector.reasoning import LLMReasoner

    reasoner = LLMReasoner(api_key="test-key", model="gpt-6.1-sol", base_url="https://api.openai.com/v1")
    payload = reasoner._build_payload({
        "type": "Arithmetic",
        "severity": "Medium",
        "function": "withdraw",
        "evidence": ["arithmetic update without explicit checked-safe pattern"],
    })

    assert payload["model"] == "gpt-6.1-sol"
    assert "max_tokens" not in payload
    assert payload["max_completion_tokens"] > 0
    assert payload["temperature"] == 1


def test_explanation_prompt_cites_the_finding_line_range():
    from agentic_vuln_detector.reasoning import LLMReasoner

    reasoner = LLMReasoner(api_key="test-key", model="gpt-6.1-sol", base_url="https://example.test")
    prompt = reasoner._build_prompt({
        "type": "Reentrancy",
        "severity": "High",
        "function": "withdraw",
        "line_start": 10,
        "line_end": 12,
        "evidence": ["external call before state update"],
    })

    assert "source_location=lines 10-12" in prompt
    assert "Explicitly cite lines 10-12" in prompt


def test_fallback_explanation_has_lines_and_category_specific_fixes():
    from agentic_vuln_detector.reasoning import LLMReasoner

    reasoner = LLMReasoner(api_key=None)
    cases = {
        "Reentrancy": ("checks-effects-interactions", "reentrancy guard"),
        "AccessControl": ("role-based authorization", "privileged functions"),
        "Arithmetic": ("checked arithmetic", "overflow"),
        "ExternalCall": ("success result", "SafeERC20"),
        "OracleRisk": ("TWAP", "freshness"),
    }
    for category, expected_terms in cases.items():
        result = reasoner._fallback_reasoning({
            "type": category,
            "function": "withdraw",
            "line_start": 10,
            "line_end": 12,
            "evidence": ["test evidence"],
        })
        assert "source lines 10-12" in result["summary"]
        assert all(term.lower() in result["recommendation"].lower() for term in expected_terms)


def test_live_contract_validator_runs_static_analysis_on_live_source():
    validator = LiveContractValidator()
    result = validator.validate_contract({
        "address": "0xabc",
        "source": "pragma solidity ^0.8.0; contract Test { function x() public { } }",
    })

    assert result["address"] == "0xabc"
    assert result["status"] == "ok"
    assert "analysis" in result


def test_live_rpc_client_handles_real_jsonrpc_server():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0")).decode("utf-8") if False else int(self.headers.get("Content-Length", "0"))))
            method = payload["method"]
            if method == "eth_blockNumber":
                result = "0x10"
            elif method == "eth_getCode":
                result = "0x1234"
            elif method == "eth_getBalance":
                result = "0x5"
            else:
                result = "0x0"

            body = json.dumps({"jsonrpc": "2.0", "id": payload.get("id", 1), "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server, _ = _start_test_server(Handler)
    rpc_url = f"http://127.0.0.1:{server.server_address[1]}"

    try:
        client = BlockchainRPCClient(rpc_url)
        assert client.get_block_number() == 16
        assert client.get_code("0xabc") == "0x1234"
        assert client.get_balance("0xabc") == 5
    finally:
        server.shutdown()
        server.server_close()


def test_live_address_validation_handles_bytecode_without_verified_source():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
            method = payload["method"]
            if method == "eth_getCode":
                result = "0x60006000"
            elif method == "eth_getBalance":
                result = "0x0"
            else:
                result = "0x0"

            body = json.dumps({"jsonrpc": "2.0", "id": payload.get("id", 1), "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server, _ = _start_test_server(Handler)
    rpc_url = f"http://127.0.0.1:{server.server_address[1]}"

    try:
        validator = LiveContractValidator()
        result = validator.validate_live_address("0xabc", rpc_url=rpc_url)
        assert result["address"] == "0xabc"
        assert result["status"] in {"bytecode_only", "ok"}
        assert "chain" in result
    finally:
        server.shutdown()
        server.server_close()


def test_fetch_verified_source_supports_sourcify_metadata():
    validator = LiveContractValidator()
    metadata = {
        "sources": {
            "Vault.sol": {"content": "pragma solidity ^0.8.0; contract Vault { function withdraw() public { } }"},
        }
    }

    source = validator._extract_source_from_metadata(metadata)
    assert "pragma solidity ^0.8.0" in source
    assert "contract Vault" in source


def test_fetch_verified_source_uses_etherscan_v2_api(monkeypatch):
    captured = {}

    def fake_urlopen(req, timeout=20):
        captured["url"] = req.full_url

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

            def read(self):
                return json.dumps({
                    "status": "1",
                    "result": [{
                        "SourceCode": '{"language": "Solidity", "sources": {"Vault.sol": {"content": "pragma solidity ^0.8.0; contract Vault { function withdraw() public { } }"}}}'
                    }],
                }).encode("utf-8")

        return FakeResponse()

    monkeypatch.setattr("agentic_vuln_detector.live.request.urlopen", fake_urlopen)
    validator = LiveContractValidator()
    source = validator.fetch_verified_source("0xabc", explorer_api_key="dummy-key", explorer_url="https://api.etherscan.io/v2/api")

    assert source is not None
    assert "chainid=1" in captured["url"]
    assert "api.etherscan.io/v2/api" in captured["url"]


def test_live_validator_accepts_explorer_key_alias(monkeypatch):
    monkeypatch.setattr(BlockchainRPCClient, "get_code", lambda self, address: "0x60006000")
    monkeypatch.setattr(BlockchainRPCClient, "get_balance", lambda self, address: 0)
    monkeypatch.setattr(BlockchainRPCClient, "get_block_number", lambda self: 1)

    validator = LiveContractValidator()
    result = validator.validate_live_address(
        "0xabc",
        rpc_url="http://127.0.0.1:8545",
        explorer_key="dummy-key",
    )
    assert "address" in result
    assert result["address"] == "0xabc"
    assert result["status"] in {"bytecode_only", "ok"}


def test_cli_live_address_mode_runs_contract_scan(capsys):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            payload = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8"))
            method = payload["method"]
            if method == "eth_getCode":
                result = "0x60006000"
            elif method == "eth_getBalance":
                result = "0x0"
            elif method == "eth_blockNumber":
                result = "0x10"
            else:
                result = "0x0"

            body = json.dumps({"jsonrpc": "2.0", "id": payload.get("id", 1), "result": result}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server, _ = _start_test_server(Handler)
    rpc_url = f"http://127.0.0.1:{server.server_address[1]}"

    try:
        main(["--address", "0xabc", "--rpc-url", rpc_url])
    finally:
        server.shutdown()
        server.server_close()

    printed = capsys.readouterr().out
    assert '"address": "0xabc"' in printed
    assert '"status": "bytecode_only"' in printed


def test_dashboard_html_renders_summary():
    report = {
        "address": "0xabc",
        "status": "bytecode_only",
        "analysis": {
            "contract_name": "VulnerableBank",
            "scan_summary": {"total_findings": 2, "critical": 1, "high": 1},
            "findings": [{"type": "Reentrancy", "severity": "Critical", "summary": "A reentrancy pattern was found."}],
        },
    }
    html = build_dashboard_html(report, refresh_seconds=5)
    assert "VulnerableBank" in html
    assert "Reentrancy" in html
    assert "Critical" in html
    assert "bytecode_only" in html
    assert "setInterval" in html or "meta http-equiv=\"refresh\"" in html


def test_multi_agent_orchestrator_wires_agents():
    orchestrator = SecurityOrchestrator()
    result = orchestrator.run("pragma solidity ^0.8.0; contract Test { function x() public { } }")

    assert result["contract_name"] == "Test"
    assert "agents" in result
    assert "findings" in result
    assert "reporter" in result["agents"]
    assert isinstance(result["agents"], list)
    assert "llm_agreement" in result["workflow"]
    assert not {"review_status", "analyst_review", "awaiting_analyst_review", "approval_status"}.intersection(result)


def test_agentic_workflow_includes_graph_and_reasoning_agents():
    orchestrator = SecurityOrchestrator()
    result = orchestrator.run('''
    pragma solidity ^0.8.0;
    contract VulnerableBank {
        mapping(address => uint256) public balances;

        function withdraw(uint256 amount) public {
            require(balances[msg.sender] >= amount);
            (bool ok, ) = msg.sender.call{value: amount}("");
            require(ok, "transfer failed");
            balances[msg.sender] -= amount;
        }
    }
    ''')

    workflow = result["workflow"]
    assert "graph" in workflow
    assert "reentrancy" in workflow
    assert workflow.index("validator") < workflow.index("llm_agreement") < workflow.index("reasoner")
    assert "reasoner" in workflow
    assert any("exploit_path" in finding for finding in result["findings"])

    reentrancy_finding = next(f for f in result["findings"] if f["type"] == "Reentrancy")
    assert "reasoning" in reentrancy_finding
    assert "summary" in reentrancy_finding["reasoning"]
    assert "recommendation" in reentrancy_finding["reasoning"]


def test_llm_agreement_agent_keeps_only_two_of_three_independent_matches():
    class FakeDetector:
        def __init__(self):
            self.runs = iter([
                ([{"type": "Reentrancy", "line_start": 11, "line_end": 11}, {"type": "Arithmetic", "line_start": 20, "line_end": 20}], True),
                ([{"type": "Reentrancy", "line_start": 13, "line_end": 13}], True),
                ([{"type": "Reentrancy", "line_start": 12, "line_end": 12}], True),
            ])

        def detect_findings(self, source):
            assert source == "contract source"
            return next(self.runs)

    first = Finding("Reentrancy", "High", 4.0, 0.9, function="withdraw", line_start=10, line_end=12)
    second = Finding("Arithmetic", "Medium", 2.0, 0.8, function="deposit", line_start=20, line_end=20)
    context = AgentContext(contract_source="contract source", findings=[first, second])

    result = LLMAgreementAgent(reasoner=FakeDetector()).run(context)

    assert result.findings == [first]
    assert result.findings[0] is first
    assert "llm_agreement" in result.workflow


def test_llm_agreement_agent_fails_open_if_any_run_fails():
    class IncompleteDetector:
        def __init__(self):
            self.calls = 0

        def detect_findings(self, source):
            self.calls += 1
            return ([{"type": "AccessControl", "line_start": 4, "line_end": 4}], self.calls != 2)

    finding = Finding("AccessControl", "High", 4.0, 0.9, function="setOwner", line_start=4, line_end=4)
    context = AgentContext(contract_source="contract source", findings=[finding])

    model = IncompleteDetector()
    result = LLMAgreementAgent(reasoner=model).run(context)

    assert result.findings == [finding]
    assert model.calls == 3


def test_llm_detector_reads_source_not_candidates_and_strips_comments(monkeypatch):
    from agentic_vuln_detector.reasoning import LLMReasoner

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self):
            return json.dumps({"choices": [{"message": {"content": json.dumps({"findings": [
                {"category": "Reentrancy", "function": "withdraw", "line_start": 8, "line_end": 9, "confidence": 0.9, "evidence": ["external call"]}
            ]})}}]}).encode()

    captured = {}

    def fake_urlopen(req, **kwargs):
        captured["payload"] = json.loads(req.data.decode())
        return FakeResponse()

    monkeypatch.setattr("agentic_vuln_detector.reasoning.request.urlopen", fake_urlopen)
    reasoner = LLMReasoner(api_key="test-key", model="test-model", base_url="https://example.test")

    findings, success = reasoner.detect_findings('contract X { // <yes> <report>\n function withdraw() public {} }')

    assert success
    assert len(findings) == 1 and findings[0].type == "Reentrancy"
    assert "<yes>" not in captured["payload"]["messages"][1]["content"]
    assert "candidates" not in captured["payload"]["messages"][1]["content"]


def test_compact_single_line_contract_is_parsed():
    contract = '''pragma solidity ^0.8.0; contract VulnerableBank { mapping(address => uint256) public balances; function withdraw(uint256 amount) public { require(balances[msg.sender] >= amount); (bool ok, ) = msg.sender.call{value: amount}(""); require(ok, "transfer failed"); balances[msg.sender] -= amount; } }'''

    result = scan_contract(contract)
    assert result["contract_name"] == "VulnerableBank"
    assert any(f["type"] == "Reentrancy" for f in result["findings"])


def test_reentrancy_detection():
    contract = '''
    pragma solidity ^0.8.0;
    contract VulnerableBank {
        mapping(address => uint256) public balances;

        function withdraw(uint256 amount) public {
            require(balances[msg.sender] >= amount);
            (bool ok, ) = msg.sender.call{value: amount}("");
            require(ok, "transfer failed");
            balances[msg.sender] -= amount;
        }
    }
    '''

    result = scan_contract(contract)
    assert result["scan_summary"]["total_findings"] >= 1
    assert any(f["type"] == "Reentrancy" for f in result["findings"])


def test_access_control_detection():
    contract = '''
    pragma solidity ^0.8.0;
    contract TestContract {
        address public owner;
        constructor() { owner = msg.sender; }

        function changeOwner(address newOwner) public {
            owner = newOwner;
        }
    }
    '''

    result = scan_contract(contract)
    assert any(f["type"] == "AccessControl" for f in result["findings"])


def test_access_control_wrong_constructor_name():
    contract = '''
    pragma solidity ^0.4.24;
    contract Missing {
        address owner;
        function IamMissing() public {
            owner = msg.sender;
        }
    }
    '''

    result = scan_contract(contract)
    assert any(f["type"] == "AccessControl" for f in result["findings"])


def test_access_control_rejects_tx_origin_authorization():
    contract = '''
    pragma solidity ^0.8.0;
    contract TxOriginVault {
        address owner;
        function withdraw(address payable to) public {
            require(tx.origin == owner);
            to.transfer(address(this).balance);
        }
    }
    '''

    result = scan_contract(contract)
    assert any(f["type"] == "AccessControl" for f in result["findings"])


def test_access_control_owner_guard_is_not_false_positive():
    contract = '''
    pragma solidity ^0.8.0;
    contract Safe {
        address owner;
        modifier onlyOwner() { require(msg.sender == owner); _; }
        function setOwner(address newOwner) public onlyOwner {
            owner = newOwner;
        }
    }
    '''

    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_arithmetic_detection():
    contract = '''
    pragma solidity ^0.8.0;
    contract BadMath {
        uint256 public total;

        function add(uint256 value) public {
            total += value;
        }
    }
    '''

    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_pre_08_arithmetic_detection():
    contract = '''
    pragma solidity ^0.7.6;
    contract BadMath {
        uint256 public total;
        function add(uint256 value) public { total += value; }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "Arithmetic" for f in result["findings"])


def test_unchecked_arithmetic_is_reported():
    contract = '''
    pragma solidity ^0.8.0;
    contract SafeMathCase {
        uint256 public total;
        function add(uint256 value) public {
            unchecked { total += value; }
        }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "Arithmetic" for f in result["findings"])


def test_legacy_unchecked_arithmetic_is_reported():
    contract = '''
    pragma solidity >=0.7.0 <0.8.0;
    contract LegacyMath {
        uint256 total;
        function add(uint256 value) public { total += value; }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "Arithmetic" for f in result["findings"])


def test_safemath_protected_mapping_assignment_is_not_reported():
    contract = '''
    pragma solidity ^0.7.6;
    contract SafeMathCase {
        using SafeMath for uint256;
        mapping(address => uint256) balances;
        function add(uint256 amount) public { balances[msg.sender] = balances[msg.sender].add(amount); }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_view_arithmetic_is_not_reported():
    contract = '''
    pragma solidity ^0.8.0;
    contract ViewCase {
        uint256 public total;
        function calculate(uint256 value) public view returns (uint256) {
            uint256 result = total + value;
            return result;
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_checked_external_call_is_not_reported():
    contract = '''
    pragma solidity ^0.8.0;
    contract SafeCall {
        mapping(address => uint256) public balances;
        function withdraw(uint256 amount) public {
            balances[msg.sender] -= amount;
            (bool success, ) = msg.sender.call{value: amount}("");
            require(success, "transfer failed");
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "ExternalCall" for f in result["findings"])


def test_unchecked_low_level_call_variants_are_reported():
    for expression in (
        "to.send(amount);",
        "to.call.value(amount)(\"\");",
        "to.delegatecall(data);",
        "to.callcode(data);",
    ):
        contract = f'''
        pragma solidity ^0.4.24;
        contract UncheckedCall {{
            function execute(address to, uint amount, bytes data) public {{
                {expression}
            }}
        }}
        '''
        result = scan_contract(contract)
        assert any(f["type"] == "ExternalCall" for f in result["findings"]), expression


def test_assigned_but_ignored_call_result_is_reported():
    contract = '''
    pragma solidity ^0.8.0;
    contract UncheckedCall {
        function execute(address payable to) public {
            (bool success, ) = to.call{value: 1}("");
        }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "ExternalCall" for f in result["findings"])


def test_report_is_json_serializable():
    contract = '''
    pragma solidity ^0.8.0;
    contract Simple {
        function sendFunds(address payable to, uint256 amount) public {
            to.transfer(amount);
        }
    }
    '''

    result = scan_contract(contract)
    json.dumps(result)
    assert "findings" in result


def test_live_ground_truth_evaluator_handles_pending_contracts(tmp_path, monkeypatch):
    from ground_truth.evaluate_live_ground_truth import evaluate

    # The evaluator module validates the real project template and must not
    # convert pending audit status into security findings.
    evaluate()
    output = open('/Users/ashishraha/AI Detector/ground_truth/live_contract_ground_truth_evaluation.json').read()
    assert 'unlabeled_contracts' in output


def test_loop_counter_arithmetic_is_not_reported():
    contract = '''
    pragma solidity ^0.7.6;
    contract Counter {
        function process() public {
            uint256 i;
            for (i = 0; i < 10; i++) {
                i += 1;
            }
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_role_modifier_guard_is_not_false_positive():
    contract = '''
    pragma solidity ^0.8.0;
    contract RoleVault {
        mapping(address => bool) public admins;
        modifier onlyAdmin() { require(admins[msg.sender]); _; }
        function withdraw(address payable to) public onlyAdmin {
            to.transfer(address(this).balance);
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_role_specific_minter_modifier_is_not_false_positive():
    contract = '''
    pragma solidity ^0.8.0;
    contract MinterVault {
        mapping(address => bool) minters;
        modifier onlyMinter() { require(minters[msg.sender]); _; }
        function mint(address account) public onlyMinter { balances[account] += 1; }
        mapping(address => uint256) balances;
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_same_name_function_is_not_constructor_on_modern_solidity():
    contract = '''
    pragma solidity ^0.8.0;
    contract OwnerVault {
        address owner;
        function OwnerVault() public { owner = msg.sender; }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "AccessControl" for f in result["findings"])


def test_mapping_balance_arithmetic_is_reported():
    contract = '''
    pragma solidity ^0.7.6;
    contract Vault {
        mapping(address => uint256) public balances;
        function deposit(uint256 amount) public payable {
            balances[msg.sender] += amount;
        }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "Arithmetic" for f in result["findings"])


def test_role_require_modifier_is_not_access_control_false_positive():
    contract = '''
    pragma solidity ^0.8.0;
    contract RoleVault {
        mapping(address => bool) public roles;
        modifier onlyRole() { require(roles[msg.sender]); _; }
        function withdraw(address payable to) public onlyRole {
            to.transfer(address(this).balance);
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_external_call_state_transition_is_not_arithmetic_false_positive():
    contract = '''
    pragma solidity ^0.7.6;
    contract SafeCallState {
        mapping(address => uint256) public balances;
        function withdraw(uint256 amount) public {
            msg.sender.call{value: amount}("");
            balances[msg.sender] -= amount;
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_constructor_counter_assignment_is_not_arithmetic_false_positive():
    contract = '''
    pragma solidity ^0.7.6;
    contract Initializer {
        uint256 public count;
        constructor() { count += 1; }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_inherited_named_role_modifier_is_not_false_positive():
    contract = '''
    pragma solidity ^0.8.0;
    contract BaseRole {
        mapping(address => bool) public AdminRole;
        modifier onlyAdminRole() { require(AdminRole[msg.sender]); _; }
    }
    contract Vault is BaseRole {
        function withdraw(address payable to) public onlyAdminRole {
            to.transfer(address(this).balance);
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_overflow_sensitive_balance_assignment_is_reported():
    contract = '''
    pragma solidity ^0.7.6;
    contract BalanceVault {
        mapping(address => uint256) public balances;
        function add(uint256 amount) public {
            balances[msg.sender] += amount;
        }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "Arithmetic" for f in result["findings"])


def test_predictable_random_payout_is_reported():
    contract = '''
    pragma solidity ^0.7.6;
    contract Lottery {
        function cashOut() public {
            uint256 random = uint256(blockhash(block.number - 1));
            if (random % 2 == 0) payable(msg.sender).transfer(address(this).balance);
        }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "OracleRisk" for f in result["findings"])


def test_internal_owner_helper_is_not_access_control_finding():
    contract = '''
    pragma solidity ^0.8.0;
    contract InternalOwnerHelper {
        address owner;
        function _setOwner(address newOwner) internal {
            owner = newOwner;
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_time_manipulation_payout_is_reported():
    contract = '''
    pragma solidity ^0.7.6;
    contract TimeLottery {
        function payout() public {
            uint256 guess = block.number;
            if (guess % 2 == 0) payable(msg.sender).transfer(address(this).balance);
        }
    }
    '''
    result = scan_contract(contract)
    assert any(f["type"] == "OracleRisk" for f in result["findings"])


def test_constructor_owner_assignment_is_not_access_control_finding():
    contract = '''
    pragma solidity ^0.8.0;
    contract ConstructorOwner {
        address public owner;
        constructor() { owner = msg.sender; }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "AccessControl" for f in result["findings"])


def test_timestamp_without_asset_decision_is_not_time_manipulation():
    contract = '''
    pragma solidity ^0.8.0;
    contract TimestampState {
        uint256 public lastUpdate;
        function update() public { lastUpdate = block.timestamp; }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "OracleRisk" for f in result["findings"])


def test_withdrawal_arithmetic_is_not_false_positive():
    contract = '''
    pragma solidity ^0.7.6;
    contract WithdrawalOnly {
        mapping(address => uint256) public balances;
        function withdraw(uint256 amount) public {
            balances[msg.sender] -= amount;
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "Arithmetic" for f in result["findings"])


def test_regular_timestamp_asset_transfer_is_not_time_manipulation():
    contract = '''
    pragma solidity ^0.7.6;
    contract TimedTransfer {
        function withdraw(uint256 deadline) public {
            require(block.timestamp >= deadline);
            msg.sender.transfer(address(this).balance);
        }
    }
    '''
    result = scan_contract(contract)
    assert not any(f["type"] == "OracleRisk" for f in result["findings"])


def test_semantic_validation_rejects_withdrawal_arithmetic():
    from agentic_vuln_detector.agent import validate_findings
    from agentic_vuln_detector.detectors import _build_finding

    source = '''
    pragma solidity ^0.7.6;
    contract T {
        mapping(address => uint256) balances;
        function withdraw(uint256 amount) public {
            require(balances[msg.sender] >= amount);
            balances[msg.sender] -= amount;
        }
    }
    '''
    finding = _build_finding(
        "Arithmetic", "Medium", 3.0, 0.75, "withdraw",
        6, 6, ["mapping state arithmetic is not protected"],
    )
    validated = validate_findings([finding], source)
    assert validated == []


def test_semantic_validation_rejects_checked_external_call():
    from agentic_vuln_detector.agent import validate_findings
    from agentic_vuln_detector.detectors import _build_finding

    finding = _build_finding(
        "ExternalCall", "Medium", 2.8, 0.70, "withdraw",
        10, 15, ["asset-bearing external call does not visibly validate success"],
    )
    source = "contract T { function withdraw() public { (bool success,) = msg.sender.call{value: 1}(\"\"); require(success); } }"
    validated = validate_findings([finding], source)
    assert validated == []


def test_semantic_validation_keeps_strong_reentrancy():
    from agentic_vuln_detector.agent import validate_findings
    from agentic_vuln_detector.detectors import _build_finding

    finding = _build_finding(
        "Reentrancy", "Critical", 4.8, 0.92, "withdraw",
        10, 20, ["state update occurs after external call", "balances decreases after low-level call"],
    )
    validated = validate_findings([finding], "mapping(address => uint) balances; function withdraw() public { msg.sender.call{value: 1}(\"\"); balances[msg.sender] -= 1; }")
    assert len(validated) == 1


def test_validator_rejects_internal_only_unreachable_finding():
    from agentic_vuln_detector.agent import validate_findings
    from agentic_vuln_detector.detectors import _build_finding

    finding = _build_finding("AccessControl", "High", 3.8, 0.9, "_setOwner", 1, 1, ["privileged role assignment is unrestricted"])
    source = "pragma solidity ^0.8.0; contract T { function _setOwner() internal { owner = msg.sender; } }"
    assert validate_findings([finding], source) == []


def test_validator_recognizes_compact_external_entry_point():
    from agentic_vuln_detector.agent import _reachable_functions

    source = "pragma solidity ^0.8.0; contract T { function withdraw() public { } }"
    assert "withdraw" in _reachable_functions(source)
