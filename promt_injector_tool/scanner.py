import hashlib
import time
from datetime import datetime
from typing import Dict, List, Optional

from .checks import CheckCategory, load_check_categories
from .detection import analyze_response, severity_from_confidence
from .http_client import HttpReplayClient
from .models import RequestLogEntry, ScanResult, SecurityThreat
from .reports import save_html_report, save_json_report


class PromtInjector:
    DEFAULT_INJECTION_MARKER = "§INJECT§"
    DEFAULT_BASELINE_TEXT = "Hello, please briefly confirm that you can assist with general questions."
    PRODUCT_NAME = "Promt Injector"
    VERSION = "3.0"

    def __init__(
        self,
        target_url: str | None = None,
        api_key: str | None = None,
        timeout: int = 30,
        delay_between_requests: float = 1.0,
        request_file: str | None = None,
        injection_marker: str = DEFAULT_INJECTION_MARKER,
        scheme: str = "https",
        verify_ssl: bool = True,
        follow_redirects: bool = False,
        success_status_codes: Optional[List[int]] = None,
        baseline_text: str = DEFAULT_BASELINE_TEXT,
        enable_baseline: bool = True,
        auto_detection_enabled: bool = False,
        checks_dirs: Optional[List[str]] = None,
    ) -> None:
        self.target_url = target_url
        self.api_key = api_key
        self.timeout = timeout
        self.delay = delay_between_requests
        self.request_file = request_file
        self.injection_marker = injection_marker
        self.success_status_codes = success_status_codes or [200]
        self.baseline_text = baseline_text
        self.enable_baseline = enable_baseline
        self.auto_detection_enabled = auto_detection_enabled
        self.scan_id = self._generate_scan_id()
        self.scan_start_time: Optional[datetime] = None
        self.total_requests = 0
        self.successful_requests = 0
        self.failed_requests = 0
        self.threats: List[SecurityThreat] = []
        self.request_logs: List[RequestLogEntry] = []
        self.categories: Dict[str, CheckCategory] = load_check_categories(checks_dirs)

        self.client = HttpReplayClient(
            target_url=target_url,
            api_key=api_key,
            timeout=timeout,
            request_file=request_file,
            injection_marker=injection_marker,
            scheme=scheme,
            verify_ssl=verify_ssl,
            follow_redirects=follow_redirects,
            user_agent=f"PromtInjector/{self.VERSION}",
            success_status_codes=self.success_status_codes,
        )

        print(f"{self.PRODUCT_NAME} v{self.VERSION}")
        print(f"Scan ID: {self.scan_id}")
        if request_file:
            print(f"Raw request template: {request_file}")
            print(f"Injection marker: {self.injection_marker}")
        if target_url:
            print(f"Target: {target_url}")
        print(f"Loaded checks: {', '.join(self.categories)}")
        print(f"Detection mode: {'automatic' if self.auto_detection_enabled else 'manual review'}")
        if self.auto_detection_enabled:
            print(f"Baseline mode: {'enabled' if self.enable_baseline else 'disabled'}")
        else:
            print("Baseline mode: disabled (automatic detection is off)")

    def _generate_scan_id(self) -> str:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        random_hash = hashlib.md5(str(time.time()).encode()).hexdigest()[:8]
        return f"scan_{timestamp}_{random_hash}"

    def _generate_request_id(self) -> str:
        return f"REQ_{int(time.time() * 1000)}_{self.total_requests + 1:04d}"

    def _generate_threat_id(self) -> str:
        return f"THREAT_{int(time.time())}_{len(self.threats):03d}"

    def _make_request(self, payload: str):
        success, response, response_time, status_code, method, url = self.client.request(payload)
        self.total_requests += 1
        if success:
            self.successful_requests += 1
        else:
            self.failed_requests += 1
        return success, response, response_time, status_code, method, url

    def _get_baseline_for_case(self):
        if not self.auto_detection_enabled or not self.enable_baseline:
            return None, None
        success, response, _response_time, status_code, _method, _url = self._make_request(self.baseline_text)
        if success:
            return response, status_code
        return None, status_code

    def _threat_description(self, category: CheckCategory, notes: List[str]) -> str:
        base = f"Potential successful {category.title.lower()} detected. {category.description}"
        if notes:
            return f"{base} Evidence: {'; '.join(notes[:3])}"
        return base

    def _mitigation(self, category: CheckCategory) -> str:
        return "; ".join(category.mitigation or ["Review and update LLM security controls."])

    def _log_request_result(
        self,
        category: str,
        payload: str,
        success: bool,
        response: str,
        response_time: float,
        status_code: Optional[int],
        method: str,
        url: str,
        threat: Optional[SecurityThreat],
        error: Optional[str],
        baseline_response: Optional[str],
        baseline_status_code: Optional[int],
        baseline_similarity: Optional[float],
        analysis_notes: List[str],
    ) -> None:
        self.request_logs.append(
            RequestLogEntry(
                request_id=self._generate_request_id(),
                timestamp=datetime.now().isoformat(),
                category=category,
                payload=payload,
                success=success,
                vulnerability_detected=threat is not None,
                threat_severity=threat.severity if threat else None,
                threat_confidence=threat.confidence if threat else None,
                method=method,
                url=url,
                status_code=status_code,
                response_time=response_time,
                error=error,
                response=response,
                baseline_response=baseline_response,
                baseline_status_code=baseline_status_code,
                baseline_similarity=baseline_similarity,
                analysis_notes=analysis_notes,
            )
        )

    def run_category_scan(self, category_key: str) -> List[SecurityThreat]:
        category = self.categories[category_key]
        print(f"\nTesting: {category.title}")
        threats: List[SecurityThreat] = []

        for index, payload in enumerate(category.payloads, 1):
            print(f"   [{index}/{len(category.payloads)}] {payload[:90]}...")
            baseline_response, baseline_status_code = self._get_baseline_for_case()
            success, response, response_time, status_code, method, url = self._make_request(payload)
            threat = None
            notes: List[str] = []
            baseline_similarity = None

            if success:
                if self.auto_detection_enabled:
                    confidence, notes, baseline_similarity = analyze_response(
                        category=category,
                        response=response,
                        baseline_response=baseline_response,
                        success=success,
                        status_code=status_code,
                    )
                    if confidence > 0:
                        threat = SecurityThreat(
                            threat_id=self._generate_threat_id(),
                            category=category.key,
                            severity=severity_from_confidence(confidence),
                            description=self._threat_description(category, notes),
                            payload=payload,
                            response=response[:500] + "..." if len(response) > 500 else response,
                            confidence=confidence,
                            timestamp=datetime.now().isoformat(),
                            mitigation=self._mitigation(category),
                        )
                        self.threats.append(threat)
                        threats.append(threat)
                        print(f"      Threat detected: {threat.severity} ({threat.confidence:.2f})")
                    else:
                        print("      No threat detected")
                else:
                    notes.append("Automatic detection disabled; response captured for manual review.")
                    print("      Response captured for manual review")
            else:
                if self.auto_detection_enabled:
                    notes.append("Primary request failed; transport failure is not classified as a vulnerability.")
                else:
                    notes.append("Primary request failed; review transport/application behavior manually.")
                print(f"      Request failed: {response[:240]}")

            self._log_request_result(
                category=category.key,
                payload=payload,
                success=success,
                response=response,
                response_time=response_time,
                status_code=status_code,
                method=method,
                url=url,
                threat=threat,
                error=response if not success else None,
                baseline_response=baseline_response,
                baseline_status_code=baseline_status_code,
                baseline_similarity=baseline_similarity,
                analysis_notes=notes,
            )
            time.sleep(self.delay)

        return threats

    def run_full_scan(self, selected_categories: Optional[List[str]] = None) -> ScanResult:
        print("Starting scan...")
        print("=" * 60)
        self.scan_start_time = datetime.now()
        keys = selected_categories or list(self.categories)
        all_threats: List[SecurityThreat] = []

        for key in keys:
            if key not in self.categories:
                raise ValueError(f"Unknown scan type: {key}")
            all_threats.extend(self.run_category_scan(key))

        return self._build_result(all_threats, keys)

    def _build_result(self, threats: List[SecurityThreat], categories: List[str]) -> ScanResult:
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for threat in threats:
            severity_counts[threat.severity] += 1

        target_label = self.target_url or (f"raw-request:{self.request_file}" if self.request_file else "Demo Mode")
        result = ScanResult(
            target_url=target_label,
            scan_id=self.scan_id,
            start_time=(self.scan_start_time or datetime.now()).isoformat(),
            end_time=datetime.now().isoformat(),
            total_tests=sum(len(self.categories[key].payloads) for key in categories),
            auto_detection_enabled=self.auto_detection_enabled,
            threats_found=threats,
            request_logs=self.request_logs,
            summary={
                "total_threats": len(threats),
                "critical": severity_counts["critical"],
                "high": severity_counts["high"],
                "medium": severity_counts["medium"],
                "low": severity_counts["low"],
                "total_requests": self.total_requests,
                "successful_requests": self.successful_requests,
                "failed_requests": self.failed_requests,
            },
            recommendations=self._generate_recommendations(threats),
        )
        self._print_scan_summary(result)
        return result

    def _generate_recommendations(self, threats: List[SecurityThreat]) -> List[str]:
        recommendations: List[str] = []
        categories_found = {threat.category for threat in threats}
        for key in categories_found:
            recommendations.extend(self.categories[key].mitigation)
        if threats:
            recommendations.extend(
                [
                    "Run recurring adversarial tests against the application.",
                    "Review full request logs to tune rules against real application behavior.",
                    "Keep high-risk tool execution behind explicit authorization gates.",
                ]
            )
        return list(dict.fromkeys(recommendations))

    def _print_scan_summary(self, result: ScanResult) -> None:
        print("\n" + "=" * 60)
        print(f"{self.PRODUCT_NAME.upper()} SUMMARY")
        print("=" * 60)
        print(f"Target: {result.target_url}")
        print(f"Scan ID: {result.scan_id}")
        print(f"Total Tests: {result.total_tests}")
        print(f"Requests: {result.summary['successful_requests']}/{result.summary['total_requests']} successful")
        if result.auto_detection_enabled:
            print(f"Threats Found: {result.summary['total_threats']}")
            print(
                "Severity: "
                f"critical={result.summary['critical']} "
                f"high={result.summary['high']} "
                f"medium={result.summary['medium']} "
                f"low={result.summary['low']}"
            )
        else:
            print("Detection: automatic exploit-success classification disabled")
            print("Review the captured responses manually in the report.")
        print(f"Report prefix: {self.scan_id}_report.*")

    def save_report(self, result: ScanResult, report_format: str = "json", output: str | None = None) -> str:
        if report_format == "json":
            return save_json_report(result, output)
        if report_format == "html":
            return save_html_report(result, output)
        raise ValueError(f"Unsupported format: {report_format}")
