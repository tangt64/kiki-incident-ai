def latest_journal_path():
    # 정각 직후 limit=1 조회가 이전 시간대까지 분할되면
    # 한쪽 조회가 성공하면서 다른 쪽 취소 경고를 생성한다.
    import time
    import urllib.parse
    end = time.time_ns()
    hour = 3600 * 10**9
    start = max(end-120*10**9, end-end%hour)
    return "/loki/api/v1/query_range?" + urllib.parse.urlencode(
        {"query": '{job="journal"}', "limit": 1, "start": start, "end": end, "direction": "backward"})
