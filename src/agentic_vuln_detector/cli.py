import argparse
import json

from .dashboard import build_dashboard_html, serve_dashboard, write_dashboard_html
from .live import LiveContractValidator
from .scanner import scan_contract


def main(argv=None):
    parser = argparse.ArgumentParser(description="Detect blockchain vulnerabilities and score them.")
    parser.add_argument("file", nargs="?", help="Path to the Solidity source file to scan")
    parser.add_argument("--address", help="Ethereum contract address to scan live from a blockchain RPC endpoint")
    parser.add_argument("--rpc-url", help="RPC endpoint URL to use for live contract validation")
    parser.add_argument("--explorer-url", help="Optional verified-source API endpoint")
    parser.add_argument("--explorer-key", help="Optional API key for a verified-source source")
    parser.add_argument("--dashboard", action="store_true", help="Render the scan result as a local HTML dashboard")
    parser.add_argument("--dashboard-path", help="Write the rendered dashboard HTML to a file")
    parser.add_argument("--serve-dashboard", action="store_true", help="Serve the dashboard in a local browser tab")
    parser.add_argument("--refresh-seconds", type=int, default=5, help="Seconds between automatic dashboard refreshes")
    args = parser.parse_args(argv)

    if args.address:
        validator = LiveContractValidator()
        result = validator.validate_live_address(
            args.address,
            rpc_url=args.rpc_url,
            explorer_api_key=args.explorer_key,
            explorer_url=args.explorer_url,
        )
    else:
        if not args.file:
            parser.error("Either a Solidity file or --address must be provided.")

        with open(args.file, "r", encoding="utf-8") as handle:
            contract_source = handle.read()
        result = scan_contract(contract_source)

    if args.dashboard or args.dashboard_path or args.serve_dashboard:
        if args.dashboard_path:
            path = write_dashboard_html(result, args.dashboard_path, refresh_seconds=args.refresh_seconds)
            print(f"Dashboard written to {path}")
        elif args.serve_dashboard:
            serve_dashboard(result, refresh_seconds=args.refresh_seconds)
        else:
            html_out = build_dashboard_html(result, refresh_seconds=args.refresh_seconds)
            print(html_out)
    else:
        print(json.dumps(result, indent=2))

    return result


if __name__ == "__main__":
    main()
