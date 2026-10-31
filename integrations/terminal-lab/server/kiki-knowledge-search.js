// 서버 전용: 연동 토큰·검색 결과를 공개 상태 위젯이나 브라우저에 자동 노출하지 않는다.
export class KnowledgeSearchError extends Error {
  constructor(code) { super('공통 지식 검색에 실패했습니다. 권한과 서비스 상태를 확인하세요.'); this.code = code; }
}

export function createKikiKnowledgeSearch({ baseUrl = process.env.INCIDENT_KNOWLEDGE_API_URL, token = process.env.INCIDENT_KNOWLEDGE_SEARCH_TOKEN } = {}) {
  let base; try { base = new URL(baseUrl); } catch { throw new KnowledgeSearchError('configuration'); }
  const local = ['127.0.0.1', 'localhost', '[::1]'].includes(base.hostname);
  if (!['https:', 'http:'].includes(base.protocol) || base.protocol === 'http:' && !local || base.username || base.password || base.search || base.hash || typeof token !== 'string' || token.length < 20 || token.length > 4096 || /\s/.test(token)) throw new KnowledgeSearchError('configuration');
  const endpoint = base.href.replace(/\/$/, '') + '/api/v1/knowledge/search';
  return async function search(input, { signal } = {}) {
    if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).some(k => !['query', 'limit', 'host', 'unit', 'min_score'].includes(k)) || typeof input.query !== 'string' || !input.query.trim() || [...input.query].length > 2000) throw new KnowledgeSearchError('invalid_query');
    const payload = { query: input.query.trim(), limit: input.limit ?? 5 };
    if (!Number.isInteger(payload.limit) || payload.limit < 1 || payload.limit > 20) throw new KnowledgeSearchError('invalid_query');
    for (const k of ['host', 'unit']) if (input[k] !== undefined) {
      if (typeof input[k] !== 'string' || Buffer.byteLength(input[k]) > 255) throw new KnowledgeSearchError('invalid_query');
      payload[k] = input[k];
    }
    if (input.min_score !== undefined) { if (!Number.isFinite(input.min_score) || input.min_score < -1 || input.min_score > 1) throw new KnowledgeSearchError('invalid_query'); payload.min_score = input.min_score; }
    let value;
    try {
      const response = await fetch(endpoint, { method: 'POST', redirect: 'error', headers: { 'Content-Type': 'application/json', 'X-Incident-Token': token }, body: JSON.stringify(payload), signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(45000)]) : AbortSignal.timeout(45000) });
      if (!response.ok) { await response.body?.cancel(); throw new KnowledgeSearchError(response.status === 401 || response.status === 403 ? 'authentication' : 'unavailable'); }
      const reader = response.body.getReader(), chunks = []; let size = 0;
      try { for (;;) { const { done, value: chunk } = await reader.read(); if (done) break; size += chunk.length; if (size > 262144) { await reader.cancel(); throw new KnowledgeSearchError('invalid_response'); } chunks.push(chunk); } }
      finally { reader.releaseLock(); }
      value = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch (error) { if (error instanceof KnowledgeSearchError) throw error; throw new KnowledgeSearchError(signal?.aborted ? 'cancelled' : 'unavailable'); }
    if (value?.api_version !== 'v1' || value.mode !== 'vector' || !Array.isArray(value.hits) || value.hits.length > payload.limit) throw new KnowledgeSearchError('invalid_response');
    const fields = ['id', 'incident_id', 'title', 'host', 'unit', 'excerpt', 'verified_at', 'source_url'];
    const hits = value.hits.map(h => {
      if (!h || !fields.every(k => typeof h[k] === 'string') || !Number.isInteger(h.version) || h.version < 1 || !Number.isFinite(h.score) || !h.source_url.startsWith('/?knowledge=') || !Number.isFinite(Date.parse(h.verified_at))) throw new KnowledgeSearchError('invalid_response');
      return Object.fromEntries([...fields, 'version', 'score'].map(k => [k, h[k]]));
    });
    return { api_version: 'v1', mode: 'vector', hits, caution: typeof value.caution === 'string' ? value.caution : '검색 결과는 참고 자료이며 실행 승인이 아닙니다.' };
  };
}
