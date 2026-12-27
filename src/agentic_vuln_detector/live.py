from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional
from urllib import parse, request

from .orchestrator import SecurityOrchestrator


class BlockchainRPCClient:
    def __init__(self, rpc_url: Optional[str] = None, timeout: int = 20):
        self.rpc_url = rpc_url or os.getenv("BLOCKCHAIN_RPC_URL", "http://localhost:8545")
        self.timeout = timeout

    def build_request(self, method: str, params: List[Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "method": method, "params": params, "id": 1}

    def call(self, method: str, params: Optional[List[Any]] = None) -> Dict[str, Any]:
        params = params or []
        payload = self.build_request(method, params)
        data = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (compatible; AgenticVulnDetector/1.0; +https://github.com)",
        }
        req = request.Request(self.rpc_url, data=data, headers=headers, method="POST")
        with request.urlopen(req, timeout=self.timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    def get_block_number(self) -> int:
        result = self.call("eth_blockNumber")
        result_value = result.get("result", "0x0")
        return int(result_value, 16) if isinstance(result_value, str) and result_value.startswith("0x") else int(result_value)

    def get_code(self, address: str) -> str:
        result = self.call("eth_getCode", [address, "latest"])
        return str(result.get("result", "0x"))

    def get_balance(self, address: str) -> int:
        result = self.call("eth_getBalance", [address, "latest"])
        result_value = result.get("result", "0x0")
        return int(result_value, 16) if isinstance(result_value, str) and result_value.startswith("0x") else int(result_value)


class LiveContractValidator:
    def __init__(self, orchestrator: Optional[SecurityOrchestrator] = None):
        self.orchestrator = orchestrator or SecurityOrchestrator()

    def _extract_source_from_metadata(self, payload: Dict[str, Any]) -> Optional[str]:
        sources = payload.get("sources") or {}
        if not isinstance(sources, dict) or not sources:
            return None

        blocks: List[str] = []
        for file_name, data in sources.items():
            if not isinstance(data, dict):
                continue
            content = data.get("content")
            if isinstance(content, str) and content.strip():
                blocks.append(f"// File: {file_name}\n{content.strip()}")

        if blocks:
            return "\n\n".join(blocks)

        return None

    def fetch_verified_source(
        self,
        address: str,
        explorer_api_key: Optional[str] = None,
        explorer_url: Optional[str] = None,
        chain_id: int = 1,
        **kwargs: Any,
    ) -> Optional[str]:
        if explorer_api_key is None:
            explorer_api_key = kwargs.get("explorer_key")
        key = explorer_api_key or os.getenv("ETHERSCAN_API_KEY")
        api_url = explorer_url or os.getenv("ETHERSCAN_API_URL", "https://api.etherscan.io/v2/api")
        if "/api" in api_url and "/v2/" not in api_url:
            api_url = "https://api.etherscan.io/v2/api"

        if key:
            params = {
                "module": "contract",
                "action": "getsourcecode",
                "address": address,
                "apikey": key,
            }
            if "/v2/" in api_url:
                params["chainid"] = str(chain_id)
            req = request.Request(f"{api_url}?{parse.urlencode(params)}", method="GET")
            try:
                with request.urlopen(req, timeout=20) as response:
                    payload = json.loads(response.read().decode("utf-8"))
            except Exception:
                payload = {}

            results = payload.get("result") or []
            if isinstance(results, list) and results:
                raw_source = results[0].get("SourceCode")
                if raw_source:
                    if isinstance(raw_source, str) and raw_source.startswith("{{"):
                        try:
                            # Etherscan serializes Standard JSON input/output
                            # with one extra brace pair around the JSON object.
                            parsed = json.loads(raw_source[1:-1])
                            if isinstance(parsed, dict) and parsed.get("sources"):
                                source = self._extract_source_from_metadata(parsed)
                                if source:
                                    return source
                        except Exception:
                            pass
                    if isinstance(raw_source, str):
                        source = raw_source.strip()
                        if source:
                            return source

        sourcify_urls = [
            f"https://repo.sourcify.dev/contracts/full_match/{chain_id}/{address}/metadata.json",
            f"https://repo.sourcify.dev/contracts/partial_match/{chain_id}/{address}/metadata.json",
            f"https://repo.sourcify.dev/contracts/{chain_id}/{address}/metadata.json",
        ]
        for sourcify_url in sourcify_urls:
            try:
                req = request.Request(sourcify_url, method="GET")
                with request.urlopen(req, timeout=20) as response:
                    payload = json.loads(response.read().decode("utf-8"))
            except Exception:
                continue

            source = self._extract_source_from_metadata(payload)
            if source:
                return source

        return None

    def validate_contract(self, contract_payload: Dict[str, Any]) -> Dict[str, Any]:
        address = contract_payload.get("address", "unknown")
        source = contract_payload.get("source", "")

        if not source:
            return {
                "address": address,
                "status": "missing_source",
                "analysis": {"contract_name": "UnknownContract", "scan_summary": {"total_findings": 0}, "findings": []},
            }

        analysis = self.orchestrator.run(source)
        return {
            "address": address,
            "status": "ok",
            "analysis": analysis,
        }

    def validate_live_address(
        self,
        address: str,
        rpc_url: Optional[str] = None,
        explorer_api_key: Optional[str] = None,
        explorer_url: Optional[str] = None,
        chain_id: int = 1,
        **kwargs: Any,
    ) -> Dict[str, Any]:
        if explorer_api_key is None:
            explorer_api_key = kwargs.get("explorer_key")
        rpc_client = BlockchainRPCClient(rpc_url)
        code = rpc_client.get_code(address)
        balance = rpc_client.get_balance(address)
        block_number = rpc_client.get_block_number()

        chain_payload = {
            "rpc_url": rpc_client.rpc_url,
            "block_number": block_number,
            "balance_wei": balance,
            "bytecode_length": len(code) if isinstance(code, str) else 0,
        }

        if not code or code == "0x":
            return {
                "address": address,
                "status": "no_code",
                "chain": chain_payload,
                "analysis": {"contract_name": "UnknownContract", "scan_summary": {"total_findings": 0}, "findings": []},
            }

        source = self.fetch_verified_source(
            address,
            explorer_api_key=explorer_api_key,
            explorer_url=explorer_url,
            chain_id=chain_id,
        )
        if source:
            analysis = self.orchestrator.run(source)
            return {
                "address": address,
                "status": "ok",
                "chain": chain_payload,
                "source_status": "verified",
                "analysis": analysis,
            }

        return {
            "address": address,
            "status": "bytecode_only",
            "chain": chain_payload,
            "source_status": "not_verified",
            "analysis": {
                "contract_name": "UnknownContract",
                "scan_summary": {"total_findings": 0},
                "findings": [],
                "note": "Contract bytecode was found on-chain, but verified Solidity source was not available."
            },
        }


__all__ = ["BlockchainRPCClient", "LiveContractValidator"]
