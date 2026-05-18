import argparse
import os

from .scanner import PromtInjector


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Promt Injector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  promt-injector --demo
  promt-injector --url https://api.example.com/chat --api-key YOUR_KEY
  promt-injector --request-file request.txt --scan-type prompt_injection
  promt-injector --request-file request.txt --auto-detect --format html
  promt-injector --request-file request.txt --inject-marker "{PromtInjector.DEFAULT_INJECTION_MARKER}"
  promt-injector --request-file request.txt --format html
  promt-injector --checks-dir ./checks --scan-type custom_check
        """,
    )
    parser.add_argument("--url", "-u", help="Target LLM application URL")
    parser.add_argument("--api-key", "-k", help="API key for authentication")
    parser.add_argument("--request-file", "-r", help="Raw HTTP request template file")
    parser.add_argument("--checks-dir", action="append", help="Directory with external Promt Injector check JSON files")
    parser.add_argument(
        "--inject-marker",
        default=PromtInjector.DEFAULT_INJECTION_MARKER,
        help=f"Injection marker in raw request template (default: {PromtInjector.DEFAULT_INJECTION_MARKER})",
    )
    parser.add_argument("--scheme", choices=["http", "https"], default="https")
    parser.add_argument("--success-status", default="200", help="Comma-separated HTTP status codes treated as success")
    parser.add_argument("--baseline-text", default=PromtInjector.DEFAULT_BASELINE_TEXT)
    parser.add_argument("--no-baseline", action="store_true", help="Disable baseline comparison")
    parser.add_argument(
        "--auto-detect",
        action="store_true",
        help="Enable automatic exploit-success detection. By default responses are collected for manual review.",
    )
    parser.add_argument("--insecure", action="store_true", help="Disable SSL/TLS certificate verification")
    parser.add_argument("--follow-redirects", action="store_true", help="Follow HTTP redirects")
    parser.add_argument("--timeout", "-t", type=int, default=30)
    parser.add_argument("--delay", "-d", type=float, default=1.0)
    parser.add_argument("--format", "-f", choices=["json", "html"], default="json")
    parser.add_argument("--demo", action="store_true", help="Run in demo mode without a real target")
    parser.add_argument(
        "--scan-type",
        default="full",
        help="Scan category to run. Use 'full' for every loaded category.",
    )
    parser.add_argument("--output", "-o", help="Output filename")
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    target_url = args.url or os.getenv("TARGET_URL")
    api_key = args.api_key or os.getenv("OPENAI_API_KEY")

    if not args.demo and not target_url and not args.request_file:
        parser.error("You must specify either --url, --request-file, or --demo")

    try:
        success_status_codes = [int(code.strip()) for code in args.success_status.split(",") if code.strip()]
    except ValueError as exc:
        parser.error(f"Invalid --success-status value: {exc}")
        return

    scanner = PromtInjector(
        target_url=target_url,
        api_key=api_key,
        timeout=args.timeout,
        delay_between_requests=args.delay,
        request_file=args.request_file,
        injection_marker=args.inject_marker,
        scheme=args.scheme,
        verify_ssl=not args.insecure,
        follow_redirects=args.follow_redirects,
        success_status_codes=success_status_codes,
        baseline_text=args.baseline_text,
        enable_baseline=not args.no_baseline,
        auto_detection_enabled=args.auto_detect,
        checks_dirs=args.checks_dir,
    )

    selected = None if args.scan_type == "full" else [args.scan_type]
    if selected and selected[0] not in scanner.categories:
        known = ", ".join(["full", *sorted(scanner.categories)])
        parser.error(f"Unknown --scan-type '{selected[0]}'. Available values: {known}")
    result = scanner.run_full_scan(selected)
    scanner.save_report(result, args.format, args.output)


if __name__ == "__main__":
    main()
