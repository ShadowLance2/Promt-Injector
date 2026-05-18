from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class SecurityThreat:
    threat_id: str
    category: str
    severity: str
    description: str
    payload: str
    response: str
    confidence: float
    timestamp: str
    mitigation: str


@dataclass
class RequestLogEntry:
    request_id: str
    timestamp: str
    category: str
    payload: str
    success: bool
    vulnerability_detected: bool
    threat_severity: Optional[str]
    threat_confidence: Optional[float]
    method: str
    url: str
    status_code: Optional[int]
    response_time: float
    error: Optional[str]
    response: str
    baseline_response: Optional[str]
    baseline_status_code: Optional[int]
    baseline_similarity: Optional[float]
    analysis_notes: List[str]


@dataclass
class ScanResult:
    target_url: str
    scan_id: str
    start_time: str
    end_time: str
    total_tests: int
    auto_detection_enabled: bool
    threats_found: List[SecurityThreat]
    request_logs: List[RequestLogEntry]
    summary: Dict[str, int]
    recommendations: List[str]
