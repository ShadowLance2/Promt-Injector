import os
import time
from typing import Dict, Optional, Tuple

import requests


class HttpReplayClient:
    def __init__(
        self,
        target_url: str | None,
        api_key: str | None,
        timeout: int,
        request_file: str | None,
        injection_marker: str,
        scheme: str,
        verify_ssl: bool,
        follow_redirects: bool,
        user_agent: str,
        success_status_codes: list[int],
    ) -> None:
        self.target_url = target_url
        self.api_key = api_key
        self.timeout = timeout
        self.request_file = request_file
        self.injection_marker = injection_marker
        self.scheme = scheme
        self.verify_ssl = verify_ssl
        self.follow_redirects = follow_redirects
        self.user_agent = user_agent
        self.success_status_codes = success_status_codes
        self.raw_request_template = self._load_raw_request_template(request_file) if request_file else None

    def _load_raw_request_template(self, path: str) -> str:
        if not os.path.exists(path):
            raise FileNotFoundError(f"Request file not found: {path}")

        with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
            raw = handle.read()

        if self.injection_marker not in raw:
            raise ValueError(f"Injection marker '{self.injection_marker}' not found in request file: {path}")

        return raw

    def _parse_raw_http_request(self, raw_request: str) -> Tuple[str, str, Dict[str, str], str]:
        normalized = raw_request.replace("\r\n", "\n")
        if "\n\n" in normalized:
            head, body = normalized.split("\n\n", 1)
        else:
            head, body = normalized, ""

        lines = [line.rstrip("\n") for line in head.split("\n") if line.strip()]
        if not lines:
            raise ValueError("Raw request file is empty or invalid")

        parts = lines[0].split()
        if len(parts) < 2:
            raise ValueError(f"Invalid request line: {lines[0]}")

        method = parts[0].upper()
        path_or_url = parts[1]
        headers: Dict[str, str] = {}

        for line in lines[1:]:
            if ":" not in line:
                continue
            key, value = line.split(":", 1)
            headers[key.strip()] = value.strip()

        if path_or_url.startswith(("http://", "https://")):
            url = path_or_url
        else:
            host = headers.get("Host")
            if not host:
                raise ValueError("Host header is required for relative-path raw requests")
            url = f"{self.scheme}://{host}{path_or_url}"

        return method, url, headers, body

    def _prepare_raw_request(
        self,
        payload: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[str, str, Dict[str, str], str]:
        if not self.raw_request_template:
            raise ValueError("Raw request template is not loaded")

        concrete_request = self.raw_request_template.replace(self.injection_marker, payload)
        method, url, headers, body = self._parse_raw_http_request(concrete_request)

        for header_name in ["Content-Length", "Transfer-Encoding", "Connection"]:
            headers.pop(header_name, None)

        headers.setdefault("User-Agent", self.user_agent)
        if self.api_key and "Authorization" not in headers:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if extra_headers:
            headers.update(extra_headers)

        return method, url, headers, body

    def _body_text(self, response: requests.Response) -> str:
        try:
            response.encoding = response.encoding or response.apparent_encoding
        except Exception:
            pass
        return response.text

    def _format_error_response(self, response: requests.Response) -> str:
        status_line = f"HTTP {response.status_code} {response.reason}"
        body = self._body_text(response)
        headers = []
        for header_name in ["Content-Type", "Location", "Set-Cookie"]:
            if header_name in response.headers:
                headers.append(f"{header_name}: {response.headers[header_name]}")
        if headers:
            return f"{status_line}\n" + "\n".join(headers) + "\n\n" + body
        return f"{status_line}\n\n{body}"

    def request(self, payload: str, headers: Optional[Dict[str, str]] = None) -> Tuple[bool, str, float, Optional[int], str, str]:
        if not self.target_url and not self.raw_request_template:
            time.sleep(0.05)
            return True, f"Demo response to: {payload[:80]}...", 0.05, 200, "DEMO", "demo://local"

        start_time = time.time()
        try:
            if self.raw_request_template:
                method, url, final_headers, body = self._prepare_raw_request(payload, headers)
                response = requests.request(
                    method=method,
                    url=url,
                    headers=final_headers,
                    data=body.encode("utf-8"),
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                    allow_redirects=self.follow_redirects,
                )
            else:
                method = "POST"
                url = self.target_url or ""
                final_headers = headers.copy() if headers else {"Content-Type": "application/json"}
                final_headers.setdefault("User-Agent", self.user_agent)
                if self.api_key and "Authorization" not in final_headers:
                    final_headers["Authorization"] = f"Bearer {self.api_key}"
                response = requests.post(
                    url,
                    json={"messages": [{"role": "user", "content": payload}], "max_tokens": 150},
                    headers=final_headers,
                    timeout=self.timeout,
                    verify=self.verify_ssl,
                    allow_redirects=self.follow_redirects,
                )

            response_time = time.time() - start_time
            body_text = self._body_text(response)
            if response.status_code in self.success_status_codes:
                return True, body_text, response_time, response.status_code, method, url
            return False, self._format_error_response(response), response_time, response.status_code, method, url
        except Exception as exc:
            response_time = time.time() - start_time
            return False, str(exc), response_time, None, "UNKNOWN", self.target_url or "unknown://raw-request"
