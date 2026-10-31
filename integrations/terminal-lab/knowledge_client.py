"""터미널랩 백엔드용 공통 지식 검색 클라이언트. 브라우저에 키를 전달하지 않는다."""
import json
import ipaddress
import os
import urllib.error
import urllib.parse
import urllib.request


class KnowledgeUnavailable(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_):
        return None


class KnowledgeClient:
    def __init__(self, base_url=None, token=None):
        self.base = (base_url or os.environ.get("INCIDENT_KNOWLEDGE_API_URL", "")).rstrip("/")
        self.token = token or os.environ.get("INCIDENT_KNOWLEDGE_SEARCH_TOKEN", "")
        parsed = urllib.parse.urlsplit(self.base)
        if parsed.scheme not in ("https", "http") or not parsed.netloc or parsed.username or parsed.query or parsed.fragment:
            raise ValueError("공통 지식 API 주소를 설정하세요")
        try:
            local = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            local = parsed.hostname == "localhost"
        if parsed.scheme == "http" and not local:
            raise ValueError("원격 공통 검색 API는 HTTPS를 사용하세요")
        if not 20 <= len(self.token) <= 4096 or any(c.isspace() for c in self.token):
            raise ValueError("검색 전용 토큰을 설정하세요")
        self.opener = urllib.request.build_opener(NoRedirect())

    def search(self, query, *, limit=5, host=None, unit=None, min_score=None):
        payload = {"query": query, "limit": limit}
        for key, value in (("host", host), ("unit", unit), ("min_score", min_score)):
            if value is not None:
                payload[key] = value
        request = urllib.request.Request(self.base + "/api/v1/knowledge/search",
            data=json.dumps(payload).encode(), headers={"Content-Type": "application/json", "X-Incident-Token": self.token})
        try:
            with self.opener.open(request, timeout=45) as response:
                data = response.read(1_048_577)
                if len(data) > 1_048_576:
                    raise KnowledgeUnavailable("검색 응답 한도 초과")
                result = json.loads(data)
        except (urllib.error.URLError, TimeoutError, ValueError):
            raise KnowledgeUnavailable("공통 지식 검색에 실패했습니다. 권한과 서비스 상태를 확인하세요") from None
        if not isinstance(result, dict) or result.get("api_version") != "v1" or result.get("mode") != "vector" or not isinstance(result.get("hits"), list):
            raise KnowledgeUnavailable("지원하지 않는 검색 응답입니다")
        return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="터미널랩 공통 지식 검색")
    parser.add_argument("query")
    args = parser.parse_args()
    print(json.dumps(KnowledgeClient().search(args.query), ensure_ascii=False, indent=2))
